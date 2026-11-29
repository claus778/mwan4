//! 内核态精细分流调度模块（`kmod-mwan4-sched` / `/proc/net/mwan4_sched`）的用户态控制面胶水层。
//!
//! 当路由器已加载 `mwan4_sched.ko` 时，守护进程自动通过 `/proc/net/mwan4_sched` 下发活跃 WAN
//! 列表、权重、带宽上限与实时 RTT/丢包指标，并配套下发 `ip rule fwmark -> table` 规则；
//! 未加载内核模块时自动静默回退到原生 Resilient ECMP，零侵入、零依赖。
//!
//! 安全约束：内核只会为「新流」选 WAN，既有连接一律沿用原 `ct->mark`；成员真正离开时由
//! 守护进程先清该 WAN 的 conntrack 再撤 fwmark 规则。低于 [`MIN_KERNEL_VERSION`] 的旧模块
//! 会擅自改派既有流，因此启动时拒绝使用并回退 ECMP。游戏流量的「主机 anchor + 目的 pin」
//! 需 v1.3.0+；旧模块（含 v1.2.0 的整机固定实现）会被下发关闭值，守护进程记录一次警告。

use std::io;
use std::path::Path;

/// 内核模块暴露的 procfs 控制接口路径。
pub const PROC_PATH: &str = "/proc/net/mwan4_sched";

/// 专用 fwmark 掩码（高字节 bit 16..23），避开常见防火墙/WireGuard/代理软件占用的低位 mark。
pub const FWMARK_MASK: u32 = 0x00FF_0000;
pub const FWMARK_SHIFT: u32 = 16;

/// 内核调度模式（与 `kernel/mwan4_sched/mwan4_sched.c` 中 `enum mwan4_sched_mode` 一致）。
pub const KMOD_MODE_OFF: u32 = 0;
pub const KMOD_MODE_BALANCED: u32 = 1;
/// 保留协议值：守护进程固定用 BALANCED（`weight_mode` 只调权重，不应变成「全押最低 RTT」）。
/// LATENCY 仅供手工写 `/proc/net/mwan4_sched` 或将来增加显式 `kmod_mode` 选项时使用。
#[allow(dead_code)]
pub const KMOD_MODE_LATENCY: u32 = 2;

/// 与本守护进程配套的内核模块最低版本。
///
/// v1.0.0 会在成员降级/掉线时改写既有连接的 `ct->mark`，但 conntrack 的 SNAT 绑定不会
/// 跟着变——包会带着旧 WAN 的源 IP 从新出口出去，被上游当 bogon 丢掉。新版守护进程把
/// 故障切换改成「先清 conntrack 再撤表」，必须搭配 v1.1.0+（内核不再擅自改派既有流）。
pub const MIN_KERNEL_VERSION: (u32, u32, u32) = (1, 1, 0);

/// 支持「游戏流量黏性」(`game_affinity`) 的内核模块最低版本。
///
/// v1.3.0 改为按游戏流量组固定：游戏类 UDP 流建立每主机 anchor，同一主机的所有游戏
/// UDP 流（含多服务器）固定同一 WAN；每个目的 IP 另存一个 pin，使该服务器的 TCP/UDP
/// 新流也走同一 WAN。普通浏览/下载到其他目的完全不受影响。v1.2.0 的旧行为会固定整台
/// 主机的所有新流，本守护进程会识别并关闭该功能。
pub const GAME_AFFINITY_MIN_VERSION: (u32, u32, u32) = (1, 3, 0);

fn parse_version_line(text: &str) -> Option<(u32, u32, u32)> {
    let raw = text
        .lines()
        .next()?
        .split_whitespace()
        .find_map(|field| field.strip_prefix("version="))?;
    let mut parts = raw.split('.');
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

/// 读取已加载模块的版本（`/proc/net/mwan4_sched` 首行的 `version=` 字段）。
pub fn loaded_version() -> Option<(u32, u32, u32)> {
    parse_version_line(&std::fs::read_to_string(PROC_PATH).ok()?)
}

/// 为第 `slot` 条 WAN 分配唯一的非零 fwmark（槽位 0..=254）。
pub fn fwmark_for_slot(slot: usize) -> u32 {
    let id = ((slot as u32) + 1).min(254);
    (id << FWMARK_SHIFT) & FWMARK_MASK
}

/// 检测内核模块是否已加载。
pub fn is_available() -> bool {
    Path::new(PROC_PATH).exists()
}

/// 下发给内核调度器的单条 WAN 快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmodWanSpec {
    pub name: String,
    pub ifindex: u32,
    pub fwmark: u32,
    pub weight: u32,
    pub down_kbps: u64,
    pub up_kbps: u64,
    pub rtt_us: u32,
    pub loss_pm: u32,
    /// 只持有既有连接、不再接新流（降级，或非最小 metric 的备用线）。
    pub ineligible: bool,
}

/// 组装写入 `/proc/net/mwan4_sched` 的纯文本控制帧。
pub fn format_payload(
    mode: u32,
    latency_fastlane: bool,
    game_affinity: bool,
    game_affinity_ttl_secs: u32,
    wans: &[KmodWanSpec],
) -> String {
    let mut out = format!(
        "mode {} {:08x} {} {} {}\n",
        mode,
        FWMARK_MASK,
        if latency_fastlane { 1 } else { 0 },
        if game_affinity { 1 } else { 0 },
        game_affinity_ttl_secs
    );
    for w in wans {
        out.push_str(&format!(
            "wan {} {} {:08x} {} {} {} {} {} {}\n",
            w.name,
            w.ifindex,
            w.fwmark,
            w.weight.max(1),
            w.down_kbps,
            w.up_kbps,
            w.rtt_us,
            w.loss_pm.min(1000),
            if w.ineligible { 1 } else { 0 }
        ));
    }
    out
}

/// 将最新 WAN 调度表原子写入内核模块。
pub fn sync_kernel_scheduler(
    mode: u32,
    latency_fastlane: bool,
    game_affinity: bool,
    game_affinity_ttl_secs: u32,
    wans: &[KmodWanSpec],
) -> io::Result<()> {
    let payload = format_payload(
        mode,
        latency_fastlane,
        game_affinity,
        game_affinity_ttl_secs,
        wans,
    );
    std::fs::write(PROC_PATH, payload.as_bytes())
}

/// 守护进程退出时关闭内核态首包调度，避免残留旧状态。
pub fn disable_kernel_scheduler() -> io::Result<()> {
    std::fs::write(PROC_PATH, format!("mode {KMOD_MODE_OFF}\n").as_bytes())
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
    fn test_parse_version_line() {
        assert_eq!(
            parse_version_line("version=1.1.0 mode=1 wans=2\n"),
            Some((1, 1, 0))
        );
        assert_eq!(
            parse_version_line("version=1.10.3 mode=0\nwan name=wan1\n"),
            Some((1, 10, 3))
        );
        assert_eq!(parse_version_line("mode=1\n"), None);
        assert_eq!(parse_version_line(""), None);
        assert_eq!(parse_version_line("version=1.1\n"), None);
    }

    #[test]
    fn test_format_payload() {
        let specs = vec![
            KmodWanSpec {
                name: "wan1".to_string(),
                ifindex: 2,
                fwmark: fwmark_for_slot(0),
                weight: 2,
                down_kbps: 1_000_000,
                up_kbps: 100_000,
                rtt_us: 12_500,
                loss_pm: 0,
                ineligible: false,
            },
            KmodWanSpec {
                name: "wan2".to_string(),
                ifindex: 3,
                fwmark: fwmark_for_slot(1),
                weight: 1,
                down_kbps: 500_000,
                up_kbps: 50_000,
                rtt_us: 24_000,
                loss_pm: 50,
                ineligible: true,
            },
        ];
        let body = format_payload(KMOD_MODE_BALANCED, true, true, 300, &specs);
        assert!(body.starts_with("mode 1 00ff0000 1 1 300\n"));
        assert!(body.contains("wan wan1 2 00010000 2 1000000 100000 12500 0 0\n"));
        assert!(body.contains("wan wan2 3 00020000 1 500000 50000 24000 50 1\n"));

        // 快车道/黏性关闭：控制帧必须显式带 0，避免内核沿用旧状态。
        let off = format_payload(KMOD_MODE_LATENCY, false, false, 120, &specs);
        assert!(off.starts_with("mode 2 00ff0000 0 0 120\n"));
    }
}
