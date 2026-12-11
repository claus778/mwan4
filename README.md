# MWAN4 (Multi-WAN 4)

面向 Linux / OpenWrt（支持高通 NSS / `qca-nss-ecm` 硬件加速与 MTK Flow Offload）的轻量级多 WAN 分流、聚合与故障转移守护进程（Rust 编写）。  
**零自定义内核模块（无 `.ko`）**：高通 NSS 平台默认采用极简 `nftables` 首包 `ct mark` + 每 WAN 单路径路由表；MTK/标准平台可关闭 `nft_enabled` 使用纯内核 FIB ECMP。控制面与数据面完全解耦，**重启、升级或直接结束 `mwan4` 不断网、不断既有连接**。

---

## 为什么选择 MWAN4？

| 维度 | 传统 mwan3 | MWAN4 |
| :--- | :--- | :--- |
| **转发架构** | 庞大 Shell + 复杂防火墙链 | **极简 `nftables` 首包 `ct mark` + 单路径表（高通 NSS）** 或 **纯内核 FIB ECMP（MTK PPE）** |
| **硬件加速** | 易产生规则膨胀与维护成本 | ✅ **高通 NSS/ECM 硬件卸载**（`nft_enabled=true`）& **MTK Flow Offload**（`nft_enabled=false`） |
| **内核依赖** | 无自定义 `.ko` | **零自定义 `.ko`**（跨 Linux 5.4 / 5.15 / 6.1 / 6.6 / 6.12 通用） |
| **安全退出** | 依赖手工脚本维护 | **控制面与数据面解耦**，直接停止/重启/强杀 `mwan4` 不断网；禁用或卸载时 `--cleanup` 一键清理 |
| **资源占用** | 较高 CPU、数十 MB 内存 | **< 0.1% CPU、< 4 MB RSS**（纯 Netlink Socket + 原子 `nft -f -`） |
| **故障切换** | 数秒至数十秒 | **< 1 秒**（原子路由/规则切换 + Conntrack 精准清理通知 ECM 驱逐硬件流） |

---

## 核心特性

- **单/双数多 WAN 均衡与轻量聚合分流**
  - **极简 `nftables` 首包 `ct mark` 引擎（默认开启，专为高通 NSS/ECM 设计）**：
    - 仅在 `inet mwan4 prerouting`（priority `-95`，DNAT 之后、路由之前）对新连接首包打 `ct mark` 与 `meta mark`，绝不碰 `LOCAL_OUT`；
    - 配套每 WAN 独立单路径路由表（`ip rule fwmark -> table 10000+slot`），让高通 `qca-nss-ecm` 查路由拿到确定唯一的出口并顺利硬件卸载，后续数据包完全绕过 CPU 与 `nftables`；
    - 新连接采用交错加权轮询（SWRR `numgen inc`）或无状态源+目的哈希（`src_dst`），零有状态缓存、零锁竞争；
    - 单线期间照常打标，第二条 WAN 恢复时单线既有连接无缝保持；入向 WAN 新连接自动打原路回程标支持端口转发；
    - 动态权重更新（`quality` / `aggregate` / `load_aware`）仅原子更新 `table inet mwan4` 新流 `vmap`，不扰动既有连接与主表路由，即使在不支持 Resilient Nexthop 的老高通内核上也完全安全。
  - **纯原生 FIB ECMP 兜底与 MTK 模式（`nft_enabled: false`）**：
    - 关闭 `nft_enabled` 或系统无 `nft` 命令时，自动切换为纯原生 Linux ECMP / 240 桶 Resilient Nexthop + L4 哈希，零 `nftables` 规则，适配 MTK PPE Flow Offload；
    - `resilient_unbalanced_timer_secs` 默认为 `0`（不强制踢活跃桶，保护长连接不断流）。
- **高可靠健康探测（LQE）**
  - 支持 **TCP SYN** 探测，使用 `SO_BINDTODEVICE` + 每 WAN 独立探针路由表，与主表解耦。
  - 滑动窗口 + EWMA RTT/Jitter + 迟滞防震荡与降级机制（高丢包线路自动移出 ECMP，恢复后自动回归）。
  - 自动清理故障线路的 IPv4 Conntrack；支持隧道 WAN（VXLAN / WireGuard）underlay `/32` 防自环路由。
- **策略分流（`policies`）**
  - 基于纯 `ip rule`（`from`/`to` IPv4 CIDR）指向对应 WAN 路由表，目标 WAN 故障时自动回退 ECMP，不影响 Flow Offload。
- **原生 UCI 命令 + LuCI-JS 管理界面**
  - 直接支持读取/校验 OpenWrt UCI 与 JSON 配置，内置 `mwan4 uci` 子命令与简洁的 LuCI 实时监控看板。

---

## 快速开始（OpenWrt 25+）

### 1. 安装与启动

推荐使用 `scripts/build_packages.py` 生成 `.apk` 包（OpenWrt 25+ 原生 `apk` 包管理器）；或手动部署二进制与 `openwrt/luci-app-mwan4/` 文件：

```sh
# 停用传统 mwan3（如有）
/etc/init.d/mwan3 stop 2>/dev/null; /etc/init.d/mwan3 disable 2>/dev/null

# 校验配置（支持 UCI 与 JSON）
mwan4 --check-config /etc/config/mwan4

# 启动并设置开机自启
/etc/init.d/mwan4 enable
/etc/init.d/mwan4 start

# 查看日志（稳态仅在状态变化时输出）
logread -f -e mwan4
```

安装 LuCI 后，在 **「网络 → MWAN4 多路分流」** 即可查看实时看板与修改配置。

### 2. 原生 UCI 命令（`mwan4 uci`）

无需外部 `uci` 工具即可直接读写 `/etc/config/mwan4`（可用 `-f <path>` 指定其他路径）：

```sh
mwan4 uci show                                   # 查看全部配置
mwan4 uci get global.weight_mode                 # 读取单项
mwan4 uci set global.weight_mode=aggregate       # 开启聚合分流
mwan4 uci add_list wan1.probe_targets=223.5.5.5:53
mwan4 uci delete wan2.gateway                    # 留空网关（自动检测）
mwan4 uci validate                               # 校验配置
mwan4 uci export-json                            # 导出为 JSON
```

也可以直接用 UCI 文件运行守护进程：`mwan4 -c /etc/config/mwan4`。

---

## 配置示例

完整示例见 [mwan4.example.json](mwan4.example.json) 与 [openwrt/luci-app-mwan4/root/etc/config/mwan4](openwrt/luci-app-mwan4/root/etc/config/mwan4)。

```json
{
  "check_interval_ms": 1000,
  "probe_timeout_ms": 800,
  "degrade_loss_threshold": 0.0,
  "consecutive_fail_down": 4,
  "recovery_success_count": 3,
  "ecmp_mode": "auto",
  "resilient_idle_timer_secs": 30,
  "resilient_unbalanced_timer_secs": 0,
  "multipath_hash_policy": "l4",
  "nft_enabled": true,
  "nft_balance_mode": "flow",
  "weight_mode": "aggregate",
  "load_aware": false,
  "policies": [],
  "interfaces": [
    {
      "name": "wan1",
      "gateway": "192.168.1.1",
      "metric": 1,
      "weight": 1,
      "max_mbps": 500,
      "probe_targets": ["223.5.5.5:53", "114.114.114.114:53"]
    },
    {
      "name": "wan2",
      "gateway": "192.168.2.1",
      "metric": 1,
      "weight": 1,
      "max_mbps": 300,
      "probe_targets": ["223.5.5.5:53", "114.114.114.114:53"]
    }
  ]
}
```

### 关键参数速查

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `ecmp_mode` | `auto` | `auto`（优先 resilient）/ `resilient` / `standard` |
| `resilient_idle_timer_secs` | `30` | 弹性桶空闲迁移时间（秒，`1..3600`） |
| `resilient_unbalanced_timer_secs` | `0` | 弹性桶失衡强制迁移时间（秒，`0..3600`，默认 `0` 关闭以保护活跃连接） |
| `multipath_hash_policy` | `l4` | 原生 ECMP 哈希策略：`l4`（按连接分流）/ `l3` / `inner` |
| `nft_enabled` | `true` | 极简 `nftables` 首包 `ct mark` + 单路径表开关（兼容高通 NSS/ECM；设为 `false` 退回纯原生 ECMP） |
| `nft_balance_mode` | `flow` | `nftables` 新连接调度模式：`flow`（默认，SWRR 交错加权轮询）/ `src_dst`（无状态源+目的 IP 哈希） |
| `weight_mode` | `static` | `static`（静态/按 `max_mbps`）/ `quality`（品质动态）/ `aggregate`（余量感知聚合分流） |
| `load_aware` | `false` | 过载分流开关（开启时每条 WAN 需填 `max_mbps`） |
| `gateway6` | `null` | 可选 IPv6 网关；配置后同步下发 IPv6 ECMP 路由 |
| `underlay_targets` | `[]` | 隧道 WAN 对端 IP，自动维护防自环 `/32`（守护进程通过 Netlink 自动探测 VXLAN 对端） |

---

## 编译、打包与测试

### 交叉编译

```bash
# x86_64
cross build --target x86_64-unknown-linux-musl --release

# ARM64 (MT798x / RK3568 / 树莓派4)
cross build --target aarch64-unknown-linux-musl --release

# ARMv7 (IPQ4019 / MT7622)
cross build --target armv7-unknown-linux-musleabihf --release

# MIPS 小端 (MT7621 / mipsel_24kc，tier-3 需使用仓库脚本)
bash scripts/build_mipsel24kc.sh
```

### 打包 OpenWrt 25+ APK

```bash
python3 scripts/build_packages.py --list-archs
python3 scripts/build_packages.py
```

产物输出至 `dist/packages/`：`mwan4` 守护进程、英文 `luci-app-mwan4`、可选中文 `luci-i18n-mwan4-zh-cn` 语言包（安装后才显示中文），以及 `dist/install.sh`。

### 测试

```bash
# 单元测试
cargo test --locked

# 真实 Linux 内核 netns 集成测试（无需 root，不修改宿主机路由）
cargo test --no-run
unshare -Urn sh -c 'MWAN4_NETNS_TEST=1 cargo test --offline -- --ignored netns --test-threads=1'
```

---

## 常见问题与注意事项

1. **单条连接无法突破单线带宽**：ECMP 基于 per-flow 哈希，多线程下载 / P2P / 多终端可叠加多线总带宽，但单条 TCP/QUIC 长连接仍受限于单条 WAN 带宽。
2. **隧道型 WAN（VXLAN / WireGuard）**：请在 OpenWrt 防火墙 `wan` 区域放行对应的隧道 UDP 端口；若 `underlay_targets` 未自动识别，请手动填写对端 IP 防止自环。
3. **IPv6 分流**：未填写 `gateway6` 时 MWAN4 不接管 IPv6 路由；IPv6 Conntrack 不按 NAT 源 IP 清理。
4. **`rp_filter` 建议**：多 WAN（尤其是使用策略分流或共用探针目标时）建议设为 loose 模式：`sysctl -w net.ipv4.conf.all.rp_filter=2`。
5. **保留路由资源（请勿他用）**：
   - 规则优先级：`8800..8863`（每 WAN 探针规则）、`8900`（`lookup main suppress_prefixlength 0` 保护 LAN/VLAN/VPN/主机路由不被策略或 fwmark 劫持）、`9000..9063`（策略分流）、`9200..9263`（内核模块 fwmark 路由）；
   - 路由表号：`10000..10063`（每 WAN 独立表）；
   - 路由协议标记：`proto 77`（`0x4D`），主表专属 metric `42760`（探针 `/32`）、`42761`（underlay `/32`）。
6. **高通 NSS 硬件加速与安全退出**：
   - 高通 NSS/ECM 平台请保持默认 `nft_enabled: true`，并确保固件中的 `qca-nss-ecm` 正常启用（可通过 `cat /sys/kernel/debug/ecm/ecm_db/connections` 验证连接已进入 NSS 硬件加速），且无其他程序占用 fwmark 掩码 `0x00ff0000`；
   - 默认 `remove_routes_on_exit: false` 下，直接停止/重启/强杀 `mwan4` 会保留 `table inet mwan4`、`fwmark` 规则与单路径表，**不断网、不断既有连接**；
   - 如需彻底撤除 `mwan4` 下发的 `nftables` 表与 `ip rule`（同时保留主表默认路由），执行 `mwan4 --cleanup` 或 `/etc/init.d/mwan4 cleanup`（在 LuCI 关闭「启用服务」或卸载包时会自动执行）。

---

## License

MIT License.
