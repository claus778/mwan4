//! 面向高通 NSS（`qca-nss-ecm`）与通用 OpenWrt 的极简 `nftables` 首包 `ct mark` 调度引擎。
//!
//! 设计原则（方案 C：零自定义 `.ko`、NSS 原生硬件加速友好、随时可安全停止/强杀 `mwan4`）：
//! 1. **纯用户态规则生成 + 单次原子 `nft -f -` 提交**：不依赖任何 out-of-tree 内核模块，
//!    跨 Linux 5.4 / 5.15 / 6.1 / 6.6 / 6.12 零 vermagic 维护负担，永不引起 Kernel Panic。
//! 2. **首包打标 + 单路径独立路由表（兼容高通 NSS/ECM）**：
//!    - 仅在 `inet mwan4 prerouting`（priority `-95`，DNAT 之后、路由查找之前）处理转发流量；
//!    - 新连接首包（`ct state new`）通过交错加权轮询（SWRR `numgen inc`）或无状态源+目的哈希
//!      写入 `ct mark` 与 `meta mark`；
//!    - 配套 `ip rule fwmark -> table 10000+slot` 命中唯一单路径默认路由，让 `qca-nss-ecm`
//!      在 `POST_ROUTING` 反查路由时得到确定且唯一的出口，顺利下发 NSS 硬件加速流表；
//!    - 一旦进入 NSS 硬件加速，后续数据包完全绕过 CPU 与 `nftables`。
//! 3. **不碰 `LOCAL_OUT`**：避免路由器本机服务（dnsmasq、代理、VPN）因 `ip_route_me_harder`
//!    导致的源 IP 错配与断流。
//! 4. **控制面与数据面解耦（安全退出）**：`table inet mwan4` 与 `ip rule` 驻留在内核中，
//!    即使 `mwan4` 被直接重启、`kill -9` 或正常停止（`remove_routes_on_exit = false`），
//!    既有连接不断流、新连接仍按最后一份健康表继续分流。

use crate::config::NftBalanceMode;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

/// `nftables` 表名（位于 `inet` 族，独立于 OpenWrt `fw4` 的 `inet fw4` 表）。
pub const NFT_TABLE_NAME: &str = "mwan4";

/// 专用 fwmark 掩码（bit 16..23），避开防火墙/SQM/WireGuard/NSS-IFB 常用的低 16 位与高 8 位。
pub const FWMARK_MASK: u32 = 0x00FF_0000;
pub const FWMARK_SHIFT: u32 = 16;

/// `vmap` 槽位上限：保持匿名 `vmap` 为离散精确键（不依赖 `flags interval`），兼容 nft 0.9+。
const MAX_VMAP_SLOTS: usize = 64;

/// 原子幂等删除 `table inet mwan4` 的脚本（表不存在也不会报错）。
const DELETE_TABLE_SCRIPT: &str = "table inet mwan4\ndelete table inet mwan4\n";

/// 为第 `slot` 条 WAN 分配唯一的非零 fwmark（槽位 0..=253）。
pub fn fwmark_for_slot(slot: usize) -> u32 {
    let id = ((slot as u32) + 1).min(254);
    (id << FWMARK_SHIFT) & FWMARK_MASK
}

/// 定位系统中的 `nft` 可执行文件。
fn nft_bin() -> &'static str {
    for candidate in ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"] {
        if Path::new(candidate).is_file() {
            return candidate;
        }
    }
    "nft"
}

/// 检测系统是否具备可用的 `nft` 命令。
pub fn is_available() -> bool {
    Command::new(nft_bin())
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// 检测 `table inet mwan4` 当前是否仍存在于内核（用于心跳自愈，防止外部 `nft flush ruleset` 误清）。
pub fn table_exists() -> bool {
    Command::new(nft_bin())
        .args(["list", "table", "inet", NFT_TABLE_NAME])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// 下发给 `nftables` 引擎的单条 WAN 状态快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftWanSpec {
    /// 配置槽位（用于生成稳定的链名 `mark_wan_<slot>`）。
    pub slot: usize,
    /// 内核网卡名（如 `eth1`、`pppoe-wan1`）。
    pub ifname: String,
    /// 该槽位对应的 fwmark（已按 `FWMARK_MASK` 对齐）。
    pub fwmark: u32,
    /// 当前生效权重（>= 1，已包含静态/容量/品质/余量聚合因子）。
    pub weight: u32,
    /// 是否接受 IPv4 新连接（降级或非主用备用线为 `false`，但仍保留既有连接回标）。
    pub eligible_v4: bool,
    /// 是否接受 IPv6 新连接（需要同时配置 `gateway6`）。
    pub eligible_v6: bool,
}

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// 将权重约分并归一化到总和 `<= MAX_VMAP_SLOTS`，再用经典 Nginx SWRR 交错展开为槽位序列。
///
/// 例如 `[(0, 3), (1, 2)]` 展开为 `[0, 1, 0, 1, 0]`，配合 `numgen inc mod 5` 实现零连续聚集的平滑加权轮询。
pub fn build_swrr_slots(entries: &[(usize, u32)]) -> Vec<usize> {
    if entries.is_empty() {
        return Vec::new();
    }
    if entries.len() == 1 {
        return vec![entries[0].0];
    }

    let raw: Vec<(usize, u32)> = entries.iter().map(|&(slot, w)| (slot, w.max(1))).collect();

    let g = raw.iter().fold(0u32, |acc, &(_, w)| gcd_u32(acc, w)).max(1);
    let mut weights: Vec<(usize, usize)> = raw
        .iter()
        .map(|&(slot, w)| (slot, (w / g).max(1) as usize))
        .collect();

    let total: usize = weights.iter().map(|&(_, w)| w).sum();
    if total > MAX_VMAP_SLOTS {
        let cap = MAX_VMAP_SLOTS.max(weights.len());
        let mut scaled: Vec<(usize, usize)> = weights
            .iter()
            .map(|&(slot, w)| {
                let s = ((w as f64) * (cap as f64) / (total as f64)).round() as usize;
                (slot, s.max(1))
            })
            .collect();
        let mut cur_sum: usize = scaled.iter().map(|&(_, w)| w).sum();
        while cur_sum > cap {
            // 从当前权重最大的项递减，同时保证每条活跃 WAN 至少保留 1 个槽位。
            if let Some(max_item) = scaled
                .iter_mut()
                .filter(|(_, w)| *w > 1)
                .max_by_key(|(_, w)| *w)
            {
                max_item.1 -= 1;
                cur_sum -= 1;
            } else {
                break;
            }
        }
        weights = scaled;
    }

    let final_total: usize = weights.iter().map(|&(_, w)| w).sum();
    let mut current: Vec<i64> = vec![0; weights.len()];
    let mut out = Vec::with_capacity(final_total);
    for _ in 0..final_total {
        let mut best_idx = 0usize;
        let mut best_val = i64::MIN;
        for (idx, &(_, w)) in weights.iter().enumerate() {
            current[idx] += w as i64;
            if current[idx] > best_val {
                best_val = current[idx];
                best_idx = idx;
            }
        }
        current[best_idx] -= final_total as i64;
        out.push(weights[best_idx].0);
    }
    out
}

/// 校验接口名只包含安全字符，杜绝拼接到 `nft` 脚本时的语法注入。
fn is_safe_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn format_vmap_dispatch(proto: &str, mode: NftBalanceMode, slots: &[usize]) -> Option<String> {
    if slots.is_empty() {
        return None;
    }
    if slots.len() == 1 {
        return Some(format!(
            "\t\tmeta nfproto {proto} jump mark_wan_{}\n",
            slots[0]
        ));
    }
    let selector = match (mode, proto) {
        (NftBalanceMode::Flow, _) => format!("numgen inc mod {}", slots.len()),
        (NftBalanceMode::SrcDst, "ipv4") => {
            format!("jhash ip saddr . ip daddr mod {}", slots.len())
        }
        (NftBalanceMode::SrcDst, "ipv6") => {
            format!("jhash ip6 saddr . ip6 daddr mod {}", slots.len())
        }
        _ => format!("numgen inc mod {}", slots.len()),
    };
    let mappings: Vec<String> = slots
        .iter()
        .enumerate()
        .map(|(i, slot)| format!("{i} : jump mark_wan_{slot}"))
        .collect();
    Some(format!(
        "\t\tmeta nfproto {proto} {selector} vmap {{ {} }}\n",
        mappings.join(", ")
    ))
}

/// 渲染完整的原子 `nft -f -` 脚本；当没有任何活跃 WAN 时返回清理脚本。
pub fn render_ruleset(mode: NftBalanceMode, wans: &[NftWanSpec]) -> String {
    let valid_wans: Vec<&NftWanSpec> = wans
        .iter()
        .filter(|w| is_safe_ifname(&w.ifname) && (w.fwmark & FWMARK_MASK) != 0)
        .collect();

    if valid_wans.is_empty() {
        return DELETE_TABLE_SCRIPT.to_string();
    }

    let eligible_v4: Vec<(usize, u32)> = valid_wans
        .iter()
        .filter(|w| w.eligible_v4)
        .map(|w| (w.slot, w.weight.max(1)))
        .collect();
    let eligible_v6: Vec<(usize, u32)> = valid_wans
        .iter()
        .filter(|w| w.eligible_v6)
        .map(|w| (w.slot, w.weight.max(1)))
        .collect();

    let v4_slots = build_swrr_slots(&eligible_v4);
    let v6_slots = build_swrr_slots(&eligible_v6);

    let mut needed_chains: BTreeSet<usize> = BTreeSet::new();
    for &s in &v4_slots {
        needed_chains.insert(s);
    }
    for &s in &v6_slots {
        needed_chains.insert(s);
    }

    let mut out = String::with_capacity(2048);
    out.push_str("table inet mwan4\n");
    out.push_str("delete table inet mwan4\n");
    out.push_str("table inet mwan4 {\n");

    for slot in &needed_chains {
        if let Some(w) = valid_wans.iter().find(|w| w.slot == *slot) {
            let mark = w.fwmark & FWMARK_MASK;
            out.push_str(&format!(
                "\tchain mark_wan_{slot} {{\n\
                 \t\tct mark set ct mark | 0x{mark:08x}\n\
                 \t\tmeta mark set meta mark | 0x{mark:08x}\n\
                 \t}}\n"
            ));
        }
    }

    out.push_str("\tchain prerouting {\n");
    out.push_str("\t\ttype filter hook prerouting priority -95; policy accept;\n");
    // 1. 已携带 mwan4 掩码位的流量直接放行，避免覆盖用户防火墙/代理/策略标记
    out.push_str(&format!(
        "\t\tmeta mark & 0x{FWMARK_MASK:08x} != 0 return\n"
    ));

    // 2. WAN 入向新连接打原路回程标（用于 DNAT 端口转发对称回包），所有 WAN 入向随后直接放行
    for w in &valid_wans {
        let mark = w.fwmark & FWMARK_MASK;
        out.push_str(&format!(
            "\t\tiifname \"{}\" ct state new ct mark & 0x{FWMARK_MASK:08x} == 0 ct mark set ct mark | 0x{mark:08x} return\n",
            w.ifname
        ));
    }
    if valid_wans.len() == 1 {
        out.push_str(&format!(
            "\t\tiifname \"{}\" return\n",
            valid_wans[0].ifname
        ));
    } else {
        let names: Vec<String> = valid_wans
            .iter()
            .map(|w| format!("\"{}\"", w.ifname))
            .collect();
        out.push_str(&format!("\t\tiifname {{ {} }} return\n", names.join(", ")));
    }

    // 3. 跳过本机/内网/CGNAT/组播/保留目的地址（放行给 main 表直连路由）
    out.push_str(
        "\t\tip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } return\n",
    );
    out.push_str("\t\tip6 daddr { ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 } return\n");

    // 4. 既有连接恢复 ct->mark（涵盖所有存活 WAN，含降级与备用线，绝不改派既有连接）
    for w in &valid_wans {
        let mark = w.fwmark & FWMARK_MASK;
        out.push_str(&format!(
            "\t\tct mark & 0x{FWMARK_MASK:08x} == 0x{mark:08x} meta mark set meta mark | 0x{mark:08x} return\n"
        ));
    }

    // 5. 仅对未打标的新连接做首包选路；非新连接（如失效 WAN 的残留会话）回退主表兜底
    out.push_str(&format!("\t\tct mark & 0x{FWMARK_MASK:08x} != 0 return\n"));
    out.push_str("\t\tct state != new return\n");

    // 6. 新连接首包按权重分流（IPv4 与 IPv6 各自只选具备对应地址族网关的健康 WAN）
    if let Some(line) = format_vmap_dispatch("ipv4", mode, &v4_slots) {
        out.push_str(&line);
    }
    if let Some(line) = format_vmap_dispatch("ipv6", mode, &v6_slots) {
        out.push_str(&line);
    }

    out.push_str("\t}\n");
    out.push_str("}\n");
    out
}

/// 通过 `nft -f -` 原子提交脚本。
pub fn apply_script(script: &str) -> io::Result<()> {
    let mut child = Command::new(nft_bin())
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("failed to spawn nft: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(io::Error::other(format!(
            "nft -f - failed ({}): {stderr}",
            output.status
        )))
    }
}

/// 原子删除 `table inet mwan4`。
pub fn remove_table() -> io::Result<()> {
    apply_script(DELETE_TABLE_SCRIPT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fwmark_for_slot() {
        assert_eq!(fwmark_for_slot(0), 0x0001_0000);
        assert_eq!(fwmark_for_slot(1), 0x0002_0000);
        assert_eq!(fwmark_for_slot(63), 0x0040_0000);
        assert_eq!(fwmark_for_slot(0) & FWMARK_MASK, fwmark_for_slot(0));
    }

    #[test]
    fn test_swrr_interleaving_and_gcd() {
        assert_eq!(build_swrr_slots(&[(0, 100), (1, 100)]), vec![0, 1]);
        assert_eq!(build_swrr_slots(&[(0, 3), (1, 2)]), vec![0, 1, 0, 1, 0]);
        assert_eq!(build_swrr_slots(&[(0, 1), (1, 1), (2, 1)]), vec![0, 1, 2]);
        assert_eq!(build_swrr_slots(&[(2, 5)]), vec![2]);
    }

    #[test]
    fn test_swrr_caps_large_weights_without_starving_any_wan() {
        let slots = build_swrr_slots(&[(0, 127), (1, 131), (2, 1)]);
        assert!(slots.len() <= MAX_VMAP_SLOTS);
        assert!(slots.contains(&0));
        assert!(slots.contains(&1));
        assert!(slots.contains(&2));
    }

    #[test]
    fn test_render_ruleset_dual_wan_flow_mode() {
        let specs = vec![
            NftWanSpec {
                slot: 0,
                ifname: "eth1".to_string(),
                fwmark: fwmark_for_slot(0),
                weight: 3,
                eligible_v4: true,
                eligible_v6: false,
            },
            NftWanSpec {
                slot: 1,
                ifname: "pppoe-wan2".to_string(),
                fwmark: fwmark_for_slot(1),
                weight: 2,
                eligible_v4: true,
                eligible_v6: false,
            },
        ];
        let script = render_ruleset(NftBalanceMode::Flow, &specs);
        assert!(
            script.starts_with("table inet mwan4\ndelete table inet mwan4\ntable inet mwan4 {\n")
        );
        assert!(script.contains("type filter hook prerouting priority -95; policy accept;"));
        assert!(script.contains("chain mark_wan_0 {"));
        assert!(script.contains("chain mark_wan_1 {"));
        assert!(script.contains("iifname { \"eth1\", \"pppoe-wan2\" } return"));
        assert!(script.contains(
            "ct mark & 0x00ff0000 == 0x00010000 meta mark set meta mark | 0x00010000 return"
        ));
        assert!(script.contains("meta nfproto ipv4 numgen inc mod 5 vmap { 0 : jump mark_wan_0, 1 : jump mark_wan_1, 2 : jump mark_wan_0, 3 : jump mark_wan_1, 4 : jump mark_wan_0 }"));
        assert!(!script.contains("meta nfproto ipv6"));
    }

    #[test]
    fn test_render_ruleset_single_wan_and_degraded_keeps_established() {
        let specs = vec![
            NftWanSpec {
                slot: 0,
                ifname: "eth1".to_string(),
                fwmark: fwmark_for_slot(0),
                weight: 1,
                eligible_v4: true,
                eligible_v6: true,
            },
            NftWanSpec {
                slot: 1,
                ifname: "eth2".to_string(),
                fwmark: fwmark_for_slot(1),
                weight: 1,
                eligible_v4: false, // 降级或备用线：不接新流，但保留既有连接回标
                eligible_v6: false,
            },
        ];
        let script = render_ruleset(NftBalanceMode::SrcDst, &specs);
        // 既有连接回标仍包含 eth2 (0x00020000)
        assert!(script.contains(
            "ct mark & 0x00ff0000 == 0x00020000 meta mark set meta mark | 0x00020000 return"
        ));
        // 只有 1 条 eligible 时直接 jump，不生成 mod 1
        assert!(script.contains("meta nfproto ipv4 jump mark_wan_0"));
        assert!(script.contains("meta nfproto ipv6 jump mark_wan_0"));
        assert!(!script.contains("chain mark_wan_1"));
    }

    #[test]
    fn test_render_ruleset_src_dst_jhash_mode() {
        let specs = vec![
            NftWanSpec {
                slot: 0,
                ifname: "wan1".to_string(),
                fwmark: fwmark_for_slot(0),
                weight: 1,
                eligible_v4: true,
                eligible_v6: true,
            },
            NftWanSpec {
                slot: 1,
                ifname: "wan2".to_string(),
                fwmark: fwmark_for_slot(1),
                weight: 1,
                eligible_v4: true,
                eligible_v6: true,
            },
        ];
        let script = render_ruleset(NftBalanceMode::SrcDst, &specs);
        assert!(script.contains("meta nfproto ipv4 jhash ip saddr . ip daddr mod 2 vmap { 0 : jump mark_wan_0, 1 : jump mark_wan_1 }"));
        assert!(script.contains("meta nfproto ipv6 jhash ip6 saddr . ip6 daddr mod 2 vmap { 0 : jump mark_wan_0, 1 : jump mark_wan_1 }"));
    }

    #[test]
    fn test_render_ruleset_empty_deletes_table() {
        assert_eq!(
            render_ruleset(NftBalanceMode::Flow, &[]),
            DELETE_TABLE_SCRIPT
        );
    }
}
