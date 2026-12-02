# ChinaDNS-NG 升级后，重连下降但代理域名解析超时

2026 年 12 月 1 日，一台 OpenWrt 25.12.6 x86/64 软路由在排查异常上行流量时，发现 ChinaDNS-NG 持续向直连 DNS 新建 TCP 连接。更新核心后，重连从每秒约 412 次降到每分钟约 2 次，但有线客户端仍打不开部分网站。最终保留新版核心，只把远程 DNS 交给已有的 Xray 节点，客户端恢复访问。[高频重连 #3](https://github.com/Chiiz0/passwall-plus/issues/3) · [可信 DNS 绕过代理 #5](https://github.com/Chiiz0/passwall-plus/issues/5)

## 两个上游，两种故障

| ChinaDNS-NG 上游 | 现场设置 | 观察结果 |
| --- | --- | --- |
| 直连 DNS（`china-dns`） | Auto，使用 WAN DHCP 下发的 DNS | UDP 能收到应答。对端拒绝 TCP/53，旧核心有待处理查询就立即重连。基线窗口向该端点发送的 TCP 数据段为 0。 |
| 可信 DNS（`trust-dns`） | `tcp://1.1.1.1`，用于代理域名 | 同一查询直接经 WAN 发送时，TCP 已连接并发出 DNS 请求，随后被重置。经当前节点的 SOCKS 转发到同一上游、同一端口则收到有效答案。 |

## 实机时间线

下表使用洛杉矶时间（PST）。SYN 计数只统计发往**直连 DNS** 的出站 TCP 连接请求。

| 时间 | 现场变更与验证 |
| --- | --- |
| 11:35 | LuCI `26.11.11-r6`、ChinaDNS-NG `2025.08.09-r1`。30 秒内发出 12,370 个 SYN，收到 12,372 个 RST。同期本地监听收到 130 个 UDP 查询和 7 个各含一条完整 DNS 查询的 TCP 数据段。 |
| 11:49–11:58 | 换上 r2 候选核心并重启 DNS，LuCI 仍是 r6。11:58 从独立客户端查询 Wikipedia，在 ChinaDNS 监听端口和软路由标准 53 端口，UDP、TCP 四次查询各等 4 秒均超时。同一轮的百度 UDP 查询在 11 毫秒得到答案。 |
| 13:33 | 安装最终 SDK 构建的 r2，继续使用 LuCI r6。5 分钟内只发出 9 个 SYN，期间收到 2,034 个本地 UDP 查询和 152 个各含一条完整查询的 TCP 数据段。 |
| 14:17 | 升级 LuCI 主包及中文包至 r7。随后的 5 分钟收到 2,189 个本地 UDP 查询和 215 个各含一条完整查询的 TCP 数据段。发往直连 DNS 的 SYN、收到的 RST 各 9 个。每 30 秒最多 1 个 SYN，抓包内核丢包为 0。 |
| 18:43–18:46 | 对照 r1/r2、WAN/SOCKS 四种组合后，将全局远程 DNS 交给 Xray。软路由与下游客户端均恢复解析和 HTTPS 访问。 |

## 哪些结论得到验证

**重连补丁生效。** r2 对每个 TCP/TLS 上游独立退避，等待从 1 秒增长至最多 30 秒，每批查询最多追加两次尝试，收到匹配的 DNS 应答后复位。r7 还修正了全局和 ACL 的显式 UDP 设置。同一个百度 A 查询在生产 Auto 模式下，使用 UDP 收到应答，使用 TCP 等待 6.6 秒超时。临时监听器把相同直连上游固定为 UDP 后，UDP、TCP 客户端均在 2 毫秒内得到相同的 A 记录。[核心补丁](../chinadns-ng/patches/100-backoff.patch)

**可信 DNS 的出口有误。** 现场使用 nftables TCP REDIRECT、单个全局 Xray 节点，没有启用设备 ACL。虽然规则里有将可信上游 TCP/53 重定向到代理端口的条目，ChinaDNS-NG 的工作进程属于 GID 9911，更早命中了 `nat_output` 的 `goto PSW_NODE_OUTPUT`。现场这条链只处理回环地址，公网可信 DNS 因此走了 WAN。r6 已有这一行为。绕过本地 DNS、保留目标域名与证书校验时，有线客户端仍能通过原节点完成 HTTPS。[防火墙规则生成](../../luci-app-passwall/root/usr/share/passwall/nftables.sh)

为避免在生产网络重新触发旧版的重连风暴，隔离对照使用单次转发器。查询相同的 Wikipedia A 记录时，两版直连同一个可信上游都在约 270 毫秒后读到 TCP 重置。改经现有 SOCKS，r1 用 484 毫秒、r2 用 481 毫秒得到 `NOERROR` 和相同的 A 记录。

**为什么升级前还能使用？** 升级后的另一个 18 秒窗口，在可信上游这条 WAN 路径上同时观测到 13 个含答案的 DNS 响应和 26 个 RST。旧核心立即重试，有机会赶在客户端超时前得到答案。核心重启后需要重建连接，而 r2 的退避也适用于可信上游。这是升级后超时更明显的一种可能解释。首次记录到解析超时时，LuCI 还在 r6。升级前只采了直连 DNS 的连接数，缺少同域名、同可信上游的成功基线，无法分别确定重启、退避或当时 WAN 状态的影响。

## 现场恢复方法

此次使用相同的全局 Xray 节点、远程 DNS 地址和 TCP 协议。操作期间，管理机通过独立 Wi-Fi 保持外网连接，通过有线访问软路由。客户端验收明确指定下游 DNS 和有线出口，避免 Wi-Fi 掩盖结果。

1. 打开「服务 → PassWall Plus → 全局出口 → DNS」，保留「DNS 分流」为 ChinaDNS-NG、「直连 DNS 请求协议」为自动。
2. 在「过滤模式」把「通过 TCP 请求 DNS」改为「Xray」。确认「远程 DNS 请求协议」为 TCP，「远程 DNS」沿用原地址，保存并应用。现场配置导出对比仅有 `passwall.@global[0].dns_mode` 从 `tcp` 变为 `xray`，未设置的 `v2ray_dns_mode` 默认使用 TCP。
3. 检查生效配置。ChinaDNS 的 `trust-dns` 应指向 Xray 的本地 DNS 监听，Xray 的 `dns-global` 流量应使用所选节点出站。运行时端口由 PassWall 分配。[LuCI 设置](../../luci-app-passwall/luasrc/model/cbi/passwall/client/global.lua) · [DNS 启动逻辑](../../luci-app-passwall/root/usr/share/passwall/app.sh)

## 如何验收

- **分别验证 DNS 和 HTTPS。** 从独立 LAN 客户端向软路由标准 53 端口发起 UDP、TCP 查询，再通过下游设备实际使用的 DNS 查询。现场 Google、Wikipedia 和百度均返回 A 记录。使用下游 DNS 返回的地址，通过有线连接并校验原域名证书，curl 访问 Google `/generate_204` 得到 204，访问 Wikipedia 首页得到 200。软路由使用自身系统 DNS 再测，两次状态码一致。
- **分别统计两个上游。** 恢复后观察 60 秒，发往直连 DNS 的 TCP/53 SYN 为 1 个，发往公网可信 DNS 的 TCP/53 SYN 为 0 个，两项抓包均无内核丢包。当时只验收了重连频率。11:58 已经发现客户端解析超时，应当先查明原因并验证 HTTPS，再继续升级 LuCI。
- **保留可回退的软件包与配置。** 本次按包升级，并核验旧版本恢复包。试装过程中检测到两项旧包选择约束被清除，按升级前的文件哈希恢复后再继续。最终升级只更新了 LuCI 主包与中文包各自的约束。两次干净的 SDK 构建得到了逐字节一致的 r2 APK，现场核对了运行进程的二进制哈希。[SDK 构建与包验证](../README.md#build-the-dns-resolver-apk)

本例验证了全局 Xray 的恢复方法。原生「通过 TCP 请求 DNS」模式的规则修复仍由 #5 跟踪，后续需要覆盖 nftables/iptables、REDIRECT/TPROXY 以及选择不同节点的设备 ACL。[后续跟踪 #5](https://github.com/Chiiz0/passwall-plus/issues/5)
