# PassWall2 口令器：防泄漏 / 反检测 / 伪装能力调研

> 适用环境：iStoreOS 25.12.6 (x86_64, kern 6.12.112) + PassWall2 **26.11.23**（sing-box 1.14.4 / Xray 26.11.9）+ 口令器 **0.5.2**
> 调研日期：2026-11-28　｜　状态：**调研文档（不含运行代码改动）**
> 实测基线：测试路由器（`192.168.0.122`）**只读**巡检 + 用户 iPhone 的 whoer 结果（网络栈 Linux、浏览器 iOS/macOS、延迟 68ms/379ms、WebRTC 已 No Leak）
> 并行任务：**WebRTC/STUN 阻断开关由 task-16 实现**（`settings.block_webrtc`，默认关；本文只评估、标注，不写这部分代码）
> 相关文档：[CN_BLOCK.md](./CN_BLOCK.md)（nft/DNS/分流背景）、[../README.md](../README.md)

---

## 0. 结论（TL;DR）

### 0.1 一句话结论

**当前"iPhone + PassWall2 机场节点（hysteria2 代理式）+ 口令器"的架构，"不漏"这件事基本已经做对了（IPv6 未启用、DNS 全程走节点、UDP/QUIC 经代理、WebRTC 无真实 IP 泄漏）；whoer 上真正的红项是"网络栈 Linux""中间人延迟 68/379ms""时区/语言与出口国不符"这三类——其中网络栈和出口 IP 信誉在本架构下不可控，延迟只能靠选节点缓解。口令器的增量价值应集中在：① IPv6 硬防护（防未来 -30% 的致命泄漏）；② 自检面板（把可修/不可修讲清楚，防止瞎折腾）；③ 节点一致性选择；④ 已实现的 WebRTC 开关；⑤ DNS 一致性保障。**

### 0.2 优先做的 5 个（详见 §7）

| # | 功能 | 防什么 / 解决什么 | 层级 | 可行性 | 工作量 | 建议 |
|---|---|---|---|---|---|---|
| 1 | **IPv6 泄漏硬防护开关** | whoer「IPv6地址」行（单项最高 **-30%**）；真实 IPv6 绕过代理直连；iPhone 无系统级 IPv6 开关 | 路由器 nftables + 管理页状态 | **高**（规则简单、当前无 IPv6 零影响） | S（0.5~1 天） | **强烈建议做** |
| 2 | **防泄漏/伪装自检面板 + 设备侧自检页** | 让用户知道哪项红、为什么红、能不能修；避免改错东西制造更多指纹 | 口令器管理页（路由器侧状态）+ ipcheck 页（设备侧 JS） | **高**（状态都在本机可读） | M（2~3 天） | **强烈建议做** |
| 3 | **节点一致性辅助（出口地区/时区/ASN/RTT/IP 标签）** | whoer「系统时间不符」「语言不符」「中间人延迟」「数据中心IP」四项；避免多跳/频繁换节点 | PassWall2 节点层 + 口令器展示 | **中高**（可复用 PassWall2 `test.sh` 的临时 socks 机制） | M（2~3 天） | **建议做** |
| 4 | **WebRTC/STUN 阻断开关**（task-16 已实现） | whoer「IP地址不一致（WebRTC）」；降低 srflx 暴露面 | 路由器 nftables（UDP 端口集合） | **高**（已实现，默认关） | — | **保留为可选**（默认关，按需开） |
| 5 | **DNS 一致性自检与提示**（不强制、不硬封） | whoer「DNS国家不符」、dnsleaktest；防配置回退；引导关闭 iPhone 私人 DNS / 私人中继 | 口令器管理页检测 + 设备侧清单 | **高**（现状已正确，只做校验/提示） | S（0.5~1 天） | **建议做** |

### 0.3 明确**不要做**的（详见 §9）

| 不要做 | 原因 |
|---|---|
| 改 TTL / TCP 时间戳 / 窗口 / MSS / MTU / 路由 sysctl | 目标网站看到的 SYN 来自**出口主机内核**，路由器 sysctl 无效；whoer 官方明确"改 TTL 不解决"；当前 1500 已是最优，改小反而新增"隧道/包大小"特征 |
| 阻断 QUIC/HTTP3（UDP 443） | 当前 UDP 已 tproxy 到节点（hysteria2 支持 UDP），QUIC 不外泄；阻断会让浏览器降级 TCP、增加延迟、且"QUIC 不可用"本身是网络特征；whoer 无此项收益 |
| 阻断 mDNS(5353) / SSDP(1900) / UPnP | 链路本地协议，网站看不到；阻断会破坏 AirPlay/HomeKit/投屏/打印机发现；唯一建议是**保持 UPnP 关闭**（端口映射风险，与反检测无关） |
| 在路由器上伪造 TCP 栈 / JA3/JA4 / 做 TLS 中间人 | TLS 端到端，目标站点看到的就是**真 Safari 指纹**（最优）；中间人只会把好指纹弄坏 + 证书告警；PassWall2/OpenWrt 也没有这种能力 |
| 装 UA/指纹伪装插件、描述文件、越狱指纹工具 | 只会制造"UA vs 网络栈/字体/硬件/引擎"更多矛盾，whoer 一次扣多类；真 iPhone 的指纹就是最优解 |
| 默认开"请求桌面网站" | UA 变 macOS，但硬件/字体/触控仍是 iPhone → 触发"硬件数值不可能 / 字体 / 显卡"等新项；且网络栈仍是 Linux，矛盾不减 |
| 为 whoer 分数全屋上住宅/移动代理 | 成本高、按流量计费、IP 轮换破坏会话一致性、元数据暴露给代理方；机场共享 IP 的"代理检测"未必能解 |
| 为网络栈一致性把架构改成 WireGuard/OpenVPN 隧道模式 | 理论上能同时消"网络栈+中间人"两项，但放弃 PassWall2 多节点/ACL 模型、国内抗封锁差、MTU 会触发"隧道/包大小"检测、工程量大 → **不作为口令器功能**（原理见 §5.5） |
| 全局关闭路由器 IPv6 | 会误伤家人设备/IoT/未来 IPv6；只对**已绑定设备**按需 drop |

### 0.4 当前 whoer 红项的真相

| whoer 行（中文） | 用户现状 | 真实原因 | 能不能改善 |
|---|---|---|---|
| 按网络栈判断的系统 | **红：Linux**，浏览器称 iOS/macOS | 代理式出口（机场 Linux VPS）用自己的内核重建 TCP；iPhone 的内核是 Darwin，whoer 期望 macOS | **本架构不可控**；只能换 macOS 出口、换支持"TCP fingerprint/passive OS fingerprint"的服务商、或改 L3 隧道架构（不建议） |
| 按延迟判断的中间人 | **红：68 ms to exit / 379 ms to you**（推断为 whoer 该行的两个计时；gap 311ms > 100ms 且 >2×，已达"Found"阈值） | 节点在美国洛杉矶，实测路由器→节点 RTT≈181ms；gap≈节点↔你 的距离，跨洋无法压到 100ms 内 | **只能缓解**：选近节点（港/日/新）可转"无判定"，但若目标是"看起来在美国"则无解 |
| 系统时间不符 | **红**：设备 Asia/Shanghai vs 出口 America/Los_Angeles | 手机时区与 IP 时区不一致 | **只能缓解/取舍**：改设备时区（侵入性强）或换与设备时区相容的节点 |
| 语言不符 | **红**：zh-CN vs 美国 IP | Accept-Language 与 IP 国家不符 | **同上**：改首选语言或换节点；不建议伪装 |
| 数据中心IP / 检测到代理 / 黑名单 / 开放代理端口 | 未知（取决于多库判定） | 机场共享出口 IP 的"IP 信誉" | **完全不可控**（只能换更干净的出口/自建） |
| IPv6地址 | **绿（未使用）** | LAN 无全局 IPv6 + AAAA 双保险 | **已经是最好状态**，建议加硬规则防回退（P1） |
| IP地址不一致（WebRTC） | **绿（No Leak）** | UDP 已被 tproxy 到节点，srflx 候选 = 出口 IP，不是真实 IP | **已正确**；task-16 开关属"降暴露 + 遮挡检测"的保险 |
| DNS国家不符 / DNS 泄漏 | **绿（推断）** | 绑定设备 DNS 被劫持到 ACL dnsmasq → sing-box dns → `tcp://1.1.1.1` **detour=节点** | **已正确**，建议加自检防回退（P5） |
| 按数据包大小判断的隧道 | **绿：1500, no tunnel（推断）** | 代理式（proxy-style）连接由出口主机发起，MSS=1460；实测试点无隧道接口、MTU=1500 | **已最优，不要动** |
| 浏览器标头 / 引擎 / 显卡 / 字体 / canvas / 音频 / 硬件 | **绿** | 真 iPhone Safari，未做任何伪装 | **已最优，不要动** |
| 按HTTP/2判断的浏览器引擎 | **绿（推断）** | TLS/H2 端到端，是真 Safari 的 H2 指纹 | **已最优，不要动** |

> 结论：**whoer 分数上限被"出口 IP 类型 + 出口内核栈 + 地理距离"三项硬约束卡住**，口令器能做的是"不漏 + 可自检 + 选对节点"，不是"把 whoer 刷到 100"。

---

## 1. 实测基线（2026-11-28 只读巡检，测试路由器）

| 项目 | 实测现状 | 证据（只读） | 对反检测的意义 |
|---|---|---|---|
| 固件/内核 | iStoreOS 25.12.6 x86_64，Linux 6.12.112 | `/etc/openwrt_release`、`/proc/version` | 路由器自身内核栈**不参与**网站可见指纹（见 §2.2） |
| PassWall2 | 26.11.23-r1；sing-box 1.14.4；Xray 26.11.9；**apk** 包管理 | `apk info -v` | 功能/字段以 26.11.23 为准 |
| 代理模式 | **ACL + redirect/tproxy（proxy-style，不是 TUN/隧道）** | `/tmp/etc/passwall2/acl/*.json` 的 `inbounds`：`redirect:2003`、`tproxy:2003(udp)`、`dns-in:2004` | 目标站点看到出口主机的 TCP/IP 栈；**包大小=1500（绿）** |
| 节点协议 | **hysteria2（QUIC/UDP，端口非 443）**，两路节点分别 20026/30026 | ACL JSON `outbounds`、`uci show passwall2` | UDP/QUIC 可被代理；WebRTC srflx 走节点出口 |
| 出口位置 | 美国洛杉矶，AS174 Cogent 网段（机器查询 ip-api/ipinfo；反向解析无 PTR）。注：若机场为"入口中转"架构，实际出口以 ipcheck 实测为准 | 节点域名解析 + 外部 IP 归属查询 | "网络栈 Linux""中间人延迟"两项的直接来源 |
| 节点 RTT | 路由器 → 节点服务器 IPv4 ping **avg≈181ms**（若机场多跳，实际出口可能更远） | `ping -c4 <节点IP>` | 与 whoer 68/379 的 gap 量级吻合（§2.2） |
| LAN IPv6 | **无全局 IPv6**；`dhcp.lan.ra=disabled`、`dhcpv6=disabled` | `ip -6 addr show br-lan`（仅 fe80::/64）、`uci show dhcp` | whoer「IPv6地址」绿的原因；但都是**默认值，不是口令器保证** |
| AAAA 处理 | **双保险过滤**：dnsmasq `filter_AAAA=1`；sing-box DNS 规则 `query_type:AAAA → predefined NOERROR` | `/etc/config/dhcp`、ACL JSON `dns.rules` | 手机拿不到 AAAA，不会尝试 IPv6 |
| PassWall2 IPv6 | `ipv6_tproxy='0'`；`PSW2_MANGLE_V6` 对绑定 MAC 是 `return`（**不代理**） | `nft list table inet passwall2`、`uci show passwall2.@global_forwarding[0]` | **一旦 LAN 有 IPv6，绑定设备将直连泄漏**（P1 的核心理由） |
| 绑定设备 DNS 链 | nft `PSW2_DNS` 按 MAC redirect :2007/:2008 → ACL dnsmasq（`server=127.0.0.1#2004`）→ sing-box `dns-in` → `final=remote`＝`tcp://1.1.1.1` **detour=节点** | `nft list table inet passwall2`、`/tmp/etc/passwall2/acl/*_dnsmasq.conf`、ACL JSON `dns` | **DNS 不泄漏**（不是靠"强制"，是 PassWall2 ACL 的默认行为） |
| 绑定设备 UDP | `PSW2_MANGLE` 中按 MAC `tproxy ip to :2003`，节点 hysteria2 支持 UDP | 同上 | **QUIC/HTTP3 经代理、WebRTC srflx=出口 IP** |
| 绑定设备 ICMP | 直连（不代理），仅国内 ICMP 被口令器 nft 兜底 drop（counter 371） | `nft list chain inet fw4 pw2t_pre` | 网站看不到 ICMP，无检测影响 |
| mDNS / SSDP | `avahi-daemon` 在 br-lan 发布 `iStoreOS.local`（`enable-reflector=no`）；`wsdd2` 运行；**`miniupnpd` 关闭**（`upnpd.config.enabled=0`）；无跨 WAN 组播转发 | `ps`、`/etc/avahi/avahi-daemon.conf`、`uci show upnpd` | **与网站可见性无关**（链路本地）；不要动 |
| MTU | `br-lan`/`eth0` MTU **1500**，无隧道接口 | `ip link show br-lan` | whoer「隧道/包大小」绿 |
| 路由器 sysctl | `ip_default_ttl=64`、`tcp_timestamps=1`、`tcp_window_scaling=1`、`tcp_sack=1`、`cubic` | `/proc/sys/net/ipv4/*` | **对 whoer 零影响**（作用于路由器自己的连接） |
| WebRTC 阻断 | 截至撰写时**尚未部署**（无 `pw2t_webrtc_ports`、state 无 `block_webrtc`）；以 task-16 交付为准 | `nft list sets inet fw4 | grep webrtc`、state.json | 本文按 task-16 设计评估 |
| 国内阻断 | `cn_block=true` 生效（CN 域名/IP reject + ICMP drop） | `nft list table inet passwall2` | 减少国内直连痕迹；与反检测中性/略正面 |
| 门户/口令 | 已绑定设备按 MAC 固定到指定节点；白名单设备豁免 | state.json / UCI | **"一设备一口令一节点"= 天然的身份隔离**（见 §3.9） |

---

## 2. 判定原理：whoer 到底在看什么（决定"能修/不能修"）

### 2.1 whoer 扩展版的 25 个扣分项（中文名照 whoer）

> 权重口径：whoer 页面上每项标 `-10%`；其专题文章补充：**IPv6 地址不符最高 -30%**，"网络栈""中间人延迟"最高 -20%，且同类信号只扣一次。以下"当前状态"依据实测与配置推断。

| # | whoer 行 | 检测层 | 谁在提供数据 | 当前（推断） | 口令器/路由器可改？ |
|---|---|---|---|---|---|
| 1 | 开放的代理端口 | 服务端扫出口 IP 常见代理端口 | 出口 IP | 未知 | 否（共享 IP） |
| 2 | DNS国家不符 | 服务端/前端 DNS 探测 | DNS 解析器 IP | **绿** | 已正确，做自检 |
| 3 | 检测到Tor | IP 库 | 出口 IP | 绿 | 否 |
| 4 | IP地址不一致 | 浏览器 JS + STUN | WebRTC 候选 IP | **绿**（UDP 已代理） | task-16 保险 |
| 5 | 检测到网页代理 | IP/端口库 | 出口 IP | 绿 | 否 |
| 6 | 检测到代理 | IP 库 | 出口 IP | 未知/可能红 | 否（换出口） |
| 7 | 数据中心IP | IP 库 | 出口 IP | 未知（当前 ASN 非典型机房，以 whoer 为准） | 否（换出口） |
| 8 | 系统时间不符 | 前端 JS 时区 vs IP 时区 | 设备 + IP | **红** | 只能换节点/改设备 |
| 9 | 黑名单 | IP 库（Spamhaus 等） | 出口 IP | 未知 | 否（换出口） |
| 10 | 浏览器标头不一致 | UA vs JS 检测 | 设备 | 绿 | — |
| 11 | 语言不符 | `navigator.languages` vs IP 国家 | 设备 + IP | **红** | 只能换节点/改设备语言 |
| 12 | 虚拟机 | JS/WebGL/行为 | 设备 | 绿 | — |
| 13 | 浏览器自动化 | WebDriver/行为 | 设备 | 绿 | — |
| 14 | 浏览器引擎不一致 | UA 声称的引擎 vs H2/JS 引擎 | 设备 | 绿（Safari）；用 Chrome/Firefox iOS 可能红 | 用 Safari 即可 |
| 15 | 显卡属于另一个系统 | WebGL 渲染器 vs UA OS | 设备 | 绿（真 iPhone） | 不要动 |
| 16 | Canvas 指纹被修改 | canvas 一致性 | 设备 | 绿 | 不要动 |
| 17 | 字体属于另一个系统 | 字体集合 vs UA OS | 设备 | 绿 | 不要动 |
| 18 | 音频指纹被修改 | AudioContext 一致性 | 设备 | 绿 | 不要动 |
| 19 | 硬件数值不可能存在 | screen/touch/平台 | 设备 | 绿 | 不要伪装 |
| 20 | **按网络栈判断的系统** | **服务端 p0f 式被动指纹（TCP SYN）** | **出口主机内核** | **红：Linux** | **本架构不可控**（§2.2） |
| 21 | 按数据包大小判断的隧道 | 服务端读 SYN 的 MSS | 出口主机网络 | **绿：1500** | 不要动（§3.6） |
| 22 | **按延迟判断的中间人** | 服务端两段计时（TCP RTT / TLS RTT） | 代理路径 | **红：68/379** | **只能缓解**（§3.9） |
| 23 | 按HTTP/2判断的浏览器引擎 | 服务端读 H2 帧指纹 | 设备（端到端） | 绿 | 不要动（§3.8） |
| 24 | IPv6地址 | 服务端/前端双栈探测 | 设备 + 网络 | **绿：未使用** | **可加固**（§3.2，P1） |
| 25 | 检测到X | 其它匿名工具特征 | — | 未知 | — |

### 2.2 三个"网络层"红项的机理（这一节决定"哪些折腾是白费"）

whoer 官方专题文章把机制讲得很清楚，可直接引用：

1. **按网络栈判断的系统（System by network stack）**
   - 每个连接的第一个包（SYN）由**操作系统内核**构造：TCP 选项顺序、初始接收窗口、TTL（Linux/macOS/iOS=64，Windows=128）共同构成"笔迹"。**浏览器改不了**。
   - 代理式（SOCKS5/HTTP/Shadowsocks/VLESS/Trojan/hysteria2…）是"代理服务器自己重新开一条 TCP 去连网站"，所以**网站看到的是代理出口主机的内核笔迹**——机场节点几乎都是 Linux → 红。
   - iPhone/iPad 与 macOS 共用 Darwin 内核 → **iPhone 的"正确答案"是 macOS**，UA 说 iOS/macOS，网络栈却是 Linux → 判红。
   - 官方明确"**改 TTL 没用**"（代理场景第一个包仍由代理构造；直连场景 whoer 先看选项顺序，改 TTL 也改变不了）。
   - 能修的路径只有：(a) 出口就是 macOS/Windows 主机；(b) 服务商有 "TCP fingerprint / passive OS fingerprint" 选项，让出口**按指定 OS 的笔迹**建连；(c) 改成真正的 L3 隧道（VPN 语义，原样转发 SYN）；(d) 把浏览器放到出口同一台机器（远程桌面）。→ 本项目的路由器/口令器**都做不到 (a)(b)(c)**，只有 (c) 是架构级改造（见 §5.5，不建议）。
   - 来源：[whoer: 按网络栈判断的系统](https://whoer.net/zh/articles/system-by-network-stack)

2. **按数据包大小判断的隧道（Tunnel by packet size）**
   - 服务端读 SYN 里的最大报文段（MSS），推算你接口的 MTU：**1500 = 普通网络**；1440/1420/1400/1412/1380/1280 = WireGuard/IPsec/L2TP/Tailscale 等。
   - 我们当前是 proxy-style：网站连的是出口主机，出口 MTU 1500 → **绿**。若改成 TUN/WireGuard/OpenVPN 节点或开 TUN 模式，就会掉进 1420/1440 特征 → 红。
   - 官方也说明：自建隧道时可在两端把隧道 MTU 设回 1500、让外层分包，从而把该行变绿（代价是性能/分片），但这是"另选一种痕迹"。
   - 来源：[whoer: 按数据包大小判断的隧道](https://whoer.net/zh/articles/vpn-tunnel-packet-size)

3. **按延迟判断的中间人（Middleman by delay）**
   - 服务端测两段：**TCP 建立时的往返**（由"持有连接的一方"回答）与 **TLS 握手时的往返**（只有**浏览器**能回答）。
   - 代理式：第一段 = 网站↔代理出口（短）；第二段 = 网站↔出口↔你（长）。**落差 = 出口↔你的距离**。
   - 判定规则（whoer 官方）：第二段比第一段**多 100ms 以上、且大于 2 倍** → "Found"（中间人）。
   - 用户报的 **68ms / 379ms** 与这一行的 `to exit / to you` 格式吻合（按 whoer 该行格式推断；即使它们来自其它计时页，"一短一长、gap 300ms+"同样构成代理延迟特征）：gap = 311ms，同时满足两个阈值 → **当前大概率已被判"Found"**（-10~20%）。实测路由器→节点 RTT≈181ms（洛杉矶），与 311ms 的落差量级一致。
   - 官方结论：**无法加速，只能缩短"出口↔你"的距离**（把出口选近，或把浏览器放到出口旁边）。
   - 来源：[whoer: 按延迟判断的中间人](https://whoer.net/zh/articles/middleman-by-delay)

4. **IPv6 地址**
   - 页面分别用 IPv4/IPv6 请求同一服务；若 IPv6 地址与 IPv4 的**国家或运营商不同** → 红（最高 -30%），因为等于同时暴露两个位置。手机**没有系统级 IPv6 开关**，只能靠路由器/VPN 侧阻断或承载。
   - 来源：[whoer: IPv6 地址](https://whoer.net/zh/articles/ipv6-address-another-network)

### 2.3 本架构下"天生绿"的项（别再折腾）

| 项目 | 为什么天生绿 | 任何"优化"的后果 |
|---|---|---|
| 包大小/隧道检测 | proxy-style，出口 MTU 1500 | 换 TUN/WG 才变红，负优化 |
| 浏览器标头/引擎/显卡/字体/canvas/音频/硬件 | 真 iPhone Safari，无任何伪装 | 装 UA/指纹插件 → 多类矛盾 |
| 按 HTTP/2 判断的浏览器引擎 | TLS/H2 端到端到站点，是真 Safari 指纹 | 做 TLS 中间人/改包代理 → 破坏 |
| JA3/JA4（whoer 虽未单列，Cloudflare 等在用） | 同上，端到端真指纹 | 同上 |
| DNS 国家 | ACL 已把 DNS 全量劫持进节点 | 只在"关掉劫持/换节点协议"时才坏 |

---

## 3. 路由器 / PassWall2 / 插件层（逐项评估）

> 每项格式：**防什么 → 在哪层 → 可行性/成本/风险 → 是否建议做进口令器**。

### 3.1 WebRTC / STUN / TURN UDP 阻断（**task-16 已实现，本节只评估并标注**）

| 维度 | 内容 |
|---|---|
| 防什么 | 网页通过 `RTCPeerConnection` + STUN 拿到 **srflx（服务器反射）候选**，从而看到你真实的公网 IP；IPv6 场景还可能拿到真实 IPv6。对应 whoer「IP地址不一致（WebRTC）」。 |
| 现状（重要） | 当前 **srflx 候选 = 节点出口 IP**，因为绑定设备的 UDP 已被 `PSW2_MANGLE` tproxy 到节点（hysteria2 支持 UDP），whoer 看到 WebRTC IP 与 HTTP IP 一致 → 显示 No Leak。**这不是"浏览器不泄漏"，而是"泄漏出去的是出口 IP"。** |
| 真正会泄漏的场景 | ① 节点/协议不支持 UDP 或关闭了 UDP 代理且流量回落直连（本架构一般表现为"失败"而非直连，但节点/配置变更时要复核）；② **未来 LAN 启用 IPv6** 且未阻断：IPv6 STUN 候选 = 真实 WAN IPv6（whoer 会重罚）；③ TURN over TCP 443 不阻断（但 TURN relayed 候选是 TURN 服务器 IP，不是你的 IP，通常不算泄漏）。 |
| task-16 设计（评估） | `settings.block_webrtc`（默认关）；nft 集合 `pw2t_webrtc_ports`（3478/3479/3480/5349/19302/19303，UDP，`inet` 表 → 覆盖 v4/v6），规则放在 `pw2t_pre` 的 **allow 之后、bound 之前**（同时覆盖已绑定/未绑定，白名单豁免）。这与我方评估的"最小可用集"一致。 |
| 局限（必须在 UI/README 写清） | ① 只覆盖**常见固定端口**；网站自建 STUN 随机端口、TURN/443、50000+ 端口都拦不住 → 不是"彻底防 WebRTC 泄漏"；② 会让视频通话/游戏语音/部分 WebRTC 应用失败；③ 对 whoer 的效果是**让测试采集不到候选**（从"绿"变成"N/A/绿"），属"遮挡检测"而非"消除泄漏"；④ 不改变 mDNS/局域网候选。 |
| 建议 | **保留为可选开关（默认关）**；文案写成"降低 WebRTC 暴露面，可能影响通话/游戏"；自检面板显示该开关状态；IPv6 阻断 + 该开关同时存在时才称"WebRTC 全场景兜底"。 |
| 一句话评级 | 层级：路由器 nftables（LAN 入向 UDP 端口集）｜可行性：**高**（task-16 已实现）｜成本：低｜风险：通话/游戏语音失效、只覆盖常见端口、易被误认为"已彻底防护"｜结论：**保留为可选（P4）** |

### 3.2 IPv6 泄漏防护（**P1，强烈建议做**）

| 维度 | 内容 |
|---|---|
| 防什么 | whoer「IPv6地址」行（最高 **-30%**）：IPv6 地址与出口 IPv4 国家/运营商不符 → 直接暴露真实宽带位置；以及 IPv6 绕过代理/绕过国内阻断。 |
| 为什么必须有 | **iPhone 没有"关 IPv6"开关**（whoer 官方原话：phones have no such switch）。当前手机拿不到 IPv6 纯属"四层默认值凑巧全关"：`br-lan` 无全局地址、`RA/DHCPv6=disabled`、dnsmasq `filter_AAAA=1`、sing-box DNS 把 AAAA 置空、PassWall2 `ipv6_tproxy=0`。**任何一层被改（换 ISP/光猫下发 RA、iStoreOS 升级改默认、家人开 IPv6）→ 绑定设备立刻拿到 IPv6，而 PassWall2 的 IPv6 链对绑定 MAC 是 `return`（不代理）→ 真实 IPv6 直连出口。** 这不是假想：`nft list table inet passwall2` 里 `PSW2_MANGLE_V6` 对绑定 MAC 明确是 `return`。 |
| 在哪层实现 | 口令器 `files/etc/nftables.d/99-pw2token.nft` 的 `pw2t_pre`（prerouting raw，只处理 LAN 入向），**在 `ether saddr @pw2t_bound_macs return` 之前**插规则：`ether saddr @pw2t_bound_macs meta nfproto ipv6` → 放行 `fe80::/10`（NDP 必需）、`ff02::/16`（组播/MLD）、ICMPv6 类型 133~137（RS/RA/NS/NA/Redirect）与 130~132/143（MLD）→ 其余 `counter drop`（**不要放行全部 ICMPv6**，避免 echo 等外联）。未绑定设备已有"只放行链路本地/组播、其余 drop"的分支，保持。 |
| 配置/开关设计 | `settings.ipv6_block`（建议**默认开**：当前无 IPv6，零影响；将来有 IPv6 时默认安全）。管理页"IPv6 防泄漏：已开启/关闭"；状态卡显示检测结果。**"允许 IPv6"高级选项暂不做**（需要节点 IPv6 出口 + `ipv6_tproxy=1` + 重新做分流，收益低、风险高），文档说明即可。 |
| 节点 IPv6 支持检测 | 只读探测：节点 `address` 的 AAAA 记录 / sing-box 节点 JSON；结论只有两种："节点不支持 IPv6 → 只能阻断"（当前情况：hysteria2 节点 + `ipv6_tproxy=0`）；"支持 → 可考虑允许（不在本期范围）"。 |
| 成本/风险 | 低：~20 行 nft + 1 个设置字段 + 管理页 2 处展示。风险：**规则顺序写错会把 NDP 丢掉**（v6 邻居异常；当前无 v6 所以不影响，但未来启用 v6 时要注意）；`counter` 便于验证；关掉开关时规则不匹配即可（用集合/开关两种方式都行，建议参照 cnlist 的"空集合=不生效"风格）。 |
| 是否建议做进口令器 | **是，P1。** 这是"防 -30% 致命项 + 防 IPv6 绕过代理"的唯一设备无关方案，成本最低、可测、可回滚。 |

### 3.3 DNS 泄漏（现状已正确，做自检/提示；**不做强制**）

| 维度 | 内容 |
|---|---|
| 防什么 | DNS 越出代理 → 泄露真实 IP/ISP/位置与访问域名；whoer「DNS国家不符」、dnsleaktest 红项。 |
| 现状（实测链路，结论：**不泄漏**） | 绑定 MAC 的 UDP/TCP 53 → nft `PSW2_DNS` redirect `:2007/:2008`（每个 ACL 一个 dnsmasq 实例）→ 其配置 `server=127.0.0.1#2004`（sing-box `dns-in`）→ sing-box DNS `final=remote`，`remote` = `tcp://1.1.1.1` 且 **`detour=<该设备节点>`**。即：**每一层解析都从节点出口发出**。另外 CN 域名被 `predefined NOERROR` 置空、AAAA 被置空。 |
| 已知边界 | ① 节点域名本身用 ISP DNS 直连解析（`server=/.节点域名/223.5.5.5`）——只让 ISP 知道"你在解析机场域名"，**与网站可见性无关**；② 路由器本机/未绑定设备走 ISP DNS——不影响已绑定设备；③ iPhone 的 **私人 DNS/DoH/描述文件/1.1.1.1 App** 会绕过 dnsmasq 的 CN 置空与 AAAA 过滤（但查询仍走代理出口，**不泄漏 IP**，只会让 CN 阻断/门户检测出问题）；④ 节点协议若禁 UDP/TCP DNS，表现为解析失败（不是泄漏）。 |
| 能做/不能做 | **不能/不必"强制 DNS"**：53 已被 ACL 全量劫持，再强制无意义。**可以做**：管理页 4 项一致性自检（① `PSW2_DNS` 有该 MAC 的 53 redirect；② ACL dnsmasq 的 `server=` 指向 `127.0.0.1#<dns-in>`；③ ACL JSON `dns.final=remote` 且 remote 的 `detour` 是节点而非 `direct`；④ AAAA 过滤存在）+ 设备侧提示（关闭私人 DNS/私人中继，给 dnsleaktest 链接）。**不建议默认硬封 853/DoH**：DoT 也被代理、不泄漏 IP，硬封收益很小且会破坏用户其它隐私设置；最多做"高级选项"。 |
| 建议 | **做自检/提示（P5），不做强制。** |
| 一句话评级 | 层级：路由器端到端只读检测 + 设备侧提示｜可行性：**高**（链路已实测验证）｜成本：低｜风险：无（只读）｜结论：**做 P5，不做强制** |

### 3.4 mDNS / Bonjour / SSDP / UPnP（**不建议动**）

| 维度 | 内容 |
|---|---|
| 事实 | mDNS 5353（224.0.0.251/ff02::fb）与 SSDP 1900 是**链路本地**组播，TTL=255 但不跨路由器；网站/外部服务器无法感知。路由器上：`avahi-daemon` 在 br-lan 发布 `iStoreOS.local`（`enable-reflector=no`、`publish-workstation=no`）、`wsdd2` 跑 Windows 发现、**`miniupnpd` 关闭**（`upnpd.config.enabled=0`）、无跨 WAN 组播转发。 |
| 防什么 | 严格说"什么都防不了"——它们不产生网站可见指纹。唯一相关：WebRTC 的 host 候选在 iOS 上已被 mDNS 名字隐藏，无需处理。 |
| 阻断的代价 | 破坏 AirPlay/AirPrint/HomeKit/投屏/打印机发现/Windows 网络邻居；用户会认为"路由器坏了"。 |
| 建议 | **不做。** 唯一保持的现状：UPnP 关闭（真实风险是端口映射暴露内网，与反检测无关）；如在意攻击面可关 avahi/wsdd2/samba（属安全加固，不在本任务范围）。 |
| 一句话评级 | 层级：**链路本地**（不进入上网路径，网站不可见）｜可行性：技术上可阻断但**无收益**｜成本：低｜风险：破坏 AirPlay/HomeKit/投屏/打印发现｜结论：**不做** |

### 3.5 QUIC / HTTP3（UDP 443）（**明确不做阻断**）

| 维度 | 内容 |
|---|---|
| 事实 | 绑定设备 UDP 已被 tproxy 到节点，节点协议 hysteria2 **支持 UDP** → QUIC/HTTP3 走代理，源 IP=出口，**不泄漏**。whoer 也没有 QUIC 专项检测。 |
| 阻断的坏处 | ① 浏览器降级 TCP → 延迟/体验变差；② 对支持 h3 的站点形成"QUIC 不可用"这一**网络/代理特征**；③ 无 whoer 收益。 |
| 例外 | 若将来换到"不支持 UDP 的节点协议"或关闭 UDP 代理：Windows 上 UDP 可能直连外泄；本架构 tproxy 的表现是"失败"而不是直连，但仍建议**自检**：管理页提示"UDP 代理规则存在 + 节点 UDP 能力"。 |
| 建议 | **不做阻断**；把"是否经代理"做成自检字段。 |
| 一句话评级 | 层级：路由器 nft（UDP 443）｜可行性：技术上简单｜成本：低｜风险：降速/降体验 + 新增"QUIC 被阻断"网络特征｜结论：**不做**（只做自检） |

### 3.6 MTU / MSS / 隧道检测（**不要动**）

| 维度 | 内容 |
|---|---|
| 现状 | MTU 1500，无隧道接口；proxy-style 出口由节点主机建连 → 目标站点看到 1500/MSS 1460 → whoer「按数据包大小判断的隧道：1500, no tunnel」**绿**。 |
| 调整的后果 | 调小/开 TUN/换 WireGuard 节点 → 1440/1420/1360，whoer 能直接命名协议（WireGuard/IPsec…）→ **负优化**；调大不可能（客户侧就是 1500）。 |
| 建议 | **不动**；在使用建议里写"不要开 TUN 模式、不要用隧道类节点当出口（如果目标是反检测）"。 |
| 一句话评级 | 层级：路由器/出口网络参数｜可行性：可改但**负优化**｜成本：低｜风险：引入"隧道/包大小"特征与性能问题｜结论：**不动** |

### 3.7 TCP 时间戳 / TTL / 窗口（**完全无效，不要做**）

| 维度 | 内容 |
|---|---|
| 事实 | 路由器 sysctl（TTL 64、timestamps、window scaling、SACK、cubic）**只作用于路由器自己的 TCP 连接**；whoer 看到的 SYN 来自**节点出口主机内核**。proxy-style 下路由器改这些**零效果**。 |
| 官方佐证 | whoer："改 TTL 不解决——代理场景第一个包仍由代理构造；直连场景 whoer 先看选项顺序，TTL 改不了"；"Another browser on the same computer / Another country at the same proxy" 也不行，因为"系统写第一个包，不是浏览器"。 |
| 风险 | 自研改窗口/时间戳只可能影响局域网内性能与 NAT 行为，制造问题。 |
| 建议 | **不做。** 这条要写进"常见误区"，避免用户/其他 agent 白忙。 |
| 一句话评级 | 层级：路由器内核 sysctl｜可行性：**无效**（不作用于出口主机的 SYN）｜成本：—｜风险：只影响本机 NAT/性能｜结论：**不做** |

### 3.8 TLS / JA3 / JA4、HTTP/2 指纹（**已是最优，不要做中间人**）

| 维度 | 内容 |
|---|---|
| 事实 | 代理是"隧道式转发 TLS 字节流"，TLS/HTTP2 都是 **iPhone Safari ↔ 目标站点端到端**；目标站点与 CDN（Cloudflare/Akamai）看到的 JA3/JA4/H2 指纹 = **真 Safari**，与 UA 一致——这是最好的状态。 |
| 路由器/PassWall2 能改什么 | 只能改"路由器→节点"的**外层 TLS**（如 uTLS 指纹），那是给节点/GFW 看的，与网站无关；hysteria2 外层是 QUIC+TLS，也不影响网站看到的指纹。 |
| 不要做 | TLS 中间人/证书替换/流量改写（会破坏 JA3/JA4 + 证书告警）；"JA3 伪造"工具（在 iOS 上无法用，在路由器上也无实现路径）。 |
| 一个细节 | iOS 上的 Chrome/Edge/Firefox 是 **WebKit 内核**但 UA 冒充 Chrome/Firefox → 可能触发 whoer「浏览器引擎不一致」；**用 Safari**（或默认浏览器设为 Safari）即可。 |
| 建议 | **不做**；把"用 Safari、不要伪造"写进 iPhone 清单。 |
| 一句话评级 | 层级：设备 ↔ 站点 TLS/H2（端到端）｜可行性：**已最优、无需改**｜成本：—｜风险：中间人/改包会破坏真指纹并触发证书告警｜结论：**不做** |

### 3.9 延迟 / 多跳 / 负载均衡 / 节点选择（**P3，当前最大的"可缓解"项**）

| 维度 | 内容 |
|---|---|
| 防什么 | whoer「按延迟判断的中间人」（gap = 节点↔你 的 RTT；官方阈值 >100ms 且 >2×）；以及"IP 漂移"导致的风控关联（同一账号/会话出现多个出口 IP）。 |
| 现状 | 节点在洛杉矶，路由器→节点 RTT≈181ms；跨洋无法把 gap 压到 100ms 内 → 该项**只能选近节点才能转为"无判定"**；若用户目标就是"看起来在美国"，该项**不可避免**（whoer 官方：跨海很难满足，除非把浏览器搬到出口旁）。 |
| 可做（口令器/使用层面） | ① **节点选择辅助**：展示每个节点的地区/时区/ASN/出口 IP 标签/实测 RTT，优先"RTT 低 + 地区与设备时区/语言相容 + IP 干净"；② **一设备一口令固定一个节点**（口令器已如此——这是优势，**不要改成轮询/负载均衡**）；③ 禁止多跳/中转链出口（叠加延迟、延迟特征更明显）；④ 禁止会话中途自动切换节点（IP 漂移更可疑）；⑤ 文档给出"若要 whoer 分数→选港/日/新；若要目的地定位→接受延迟红项"的取舍表。 |
| 不建议 | 负载均衡/自动测速切换（PassWall2 的 `socks_auto_switch` 类机制）用于"身份"用途：会让出口 IP 不稳定，反而更像代理。 |
| 建议 | **做节点选择辅助 + 自检（P3）**；不做自动负载均衡/多跳。 |
| 一句话评级 | 层级：PassWall2 节点选择 + 口令器展示｜可行性：**中高**（可复用 `test.sh` 临时 socks 测出口）｜成本：中（2~3 天）｜风险：临时实例资源/超时；只提示不自动切换｜结论：**做 P3** |

---

## 4. iPhone / 浏览器层（只能给操作建议，插件无法控制）

### 4.1 建议清单（按优先级）

| 设置项 | 当前风险 | 建议 | 理由 / 对 whoer 的影响 |
|---|---|---|---|
| **iCloud 私人中继（Private Relay）/ 限制 IP 地址跟踪** | 若开启：Safari 流量可能经 **Apple 中继**（另一个 IP/国家），与节点出口不一致、甚至绕过路由器代理；whoer 的 IP/网络栈/中间人结果不可控 | **关闭**（设置 → Apple ID → iCloud → 私人中继；以及 设置 → Wi-Fi → 该网络 → 关闭"限制 IP 地址跟踪"） | 保证"所有流量只从节点出口出去"；否则 whoer 可能看到 Apple 的 IP。Apple 说明：[iCloud 私人中继](https://support.apple.com/zh-cn/guide/iphone/iph499d287c2/ios) |
| **HTML5 地理定位（Safari 网站定位）** | 一旦授权，网站拿到**真实经纬度**，比 IP 泄漏严重得多 | **关闭/永不**：设置 → 隐私与安全 → 定位服务 → Safari 网站 → 永不；陌生站点弹窗一律拒绝 | 与 IP 伪装无关但危害最大；whoer 不测，但真实网站会要 |
| **私人 Wi-Fi 地址（随机 MAC）** | 与网站可见指纹**无关**；只影响口令器的 MAC 绑定（换 MAC 需重新绑定） | **保持默认"固定"即可**，不必关；更换前先解绑 | 网站看不到 MAC；关掉无收益。Apple 说明：[私有 Wi-Fi 地址](https://support.apple.com/102509) |
| **请求桌面网站（Request Desktop Website）** | 开启后 UA=macOS Safari，但屏幕/触控/字体/硬件仍是 iPhone → 可能触发"硬件数值不可能 / 字体 / 显卡"等**更多**项；网络栈仍是 Linux，矛盾不减 | **全局保持关闭**；个别站点需要桌面版时用地址栏"aA → 请求桌面网站"临时开、用完关 | 真 iOS UA 是最一致的；伪装桌面是负优化 |
| **语言 / 时区** | whoer 两项红：Asia/Shanghai、zh-CN vs 美国 IP | **取舍**：A) 换与设备时区/语言相容的节点（如亚洲节点）；B) 改设备时区/语言（侵入性强，需关"自动设置"）；C) 接受这两项扣分 | 无"正确解"，只有取舍；**不要**用 JS/描述文件伪装时区语言（会与系统时间/字体/日历矛盾） |
| **WebRTC** | iOS Safari 无 WebRTC 开关；当前 srflx=出口 IP | **设备侧无需处理**；不要装"防 WebRTC"描述文件/VPN App | 路由器策略负责；描述文件无效且破坏体验 |
| **相机 / 麦克风权限** | 网站可通过 `getUserMedia` 探测设备，但主要危害是隐私 | 陌生站点一律拒绝；Safari 网站设置里逐个限制 | 不影响 whoer 评分；隐私必须 |
| **Lockdown 模式** | 指纹**更稀有**（少数设备才开）、禁用部分 API/JIT，可能让网站觉得"异常" | **不建议开**（除非安全需求极高） | 反检测角度是负收益 |
| **内容拦截器（AdGuard 等）** | 无指纹副作用，减少跟踪脚本 | 可开 | 减少第三方探测；不改变 whoer 项目 |
| **WebGL / Canvas / 音频 / 字体 / 屏幕** | 都是真 iPhone 指纹 = 最优 | **不要动**；不要装指纹伪装、越狱插件、防检测浏览器 | 任何修改都会触发 whoer 对应"被修改/不属于该系统"红项 |
| **其它代理/VPN App** | 与路由器代理叠加 = 二次代理、IP 不一致、可能泄漏 | 使用口令器网络时**不要开**其它 VPN/加速器/代理 App | 避免 whoer 结果随机 |
| **私有 DNS / DNS 描述文件** | 绕过 dnsmasq 的 CN 置空与 AAAA 过滤（但查询仍走节点，不泄漏 IP） | **不使用**；若装了 1.1.1.1/AdGuard 等 DoH App，测试前退出 | 保证门户检测、CN 阻断、AAAA 过滤一致 |

### 4.2 不建议折腾的（iPhone 侧）

- **任何 UA/时区/语言/canvas/WebGL 伪装**：iOS 上只能靠描述文件/越狱/第三方浏览器，代价是"系统真值 vs 伪装值"矛盾（whoer 的"浏览器标头不一致""硬件数值不可能""字体不属于该系统""引擎不一致"会一次触发多项）。
- **越狱 / 自签指纹插件**：破坏系统完整性，与"看起来像真实普通用户"背道而驰。
- **iCloud+ 的"隐藏我的邮件"**：与网络指纹无关，不用为反检测开/关。
- **第三方"反检测浏览器"**：iOS 上没有真正独立的浏览器引擎，都是 WebKit 壳，只会多一层矛盾。

---

## 5. 出口 / VPS / 代理层（本项目不能直接实现，但决定上限）

### 5.1 出口 IP 类型对比

| 出口类型 | whoer 相关项 | 成本 | 可集成性 | 建议 |
|---|---|---|---|---|
| **机场共享节点（现状）** | 「数据中心IP」「检测到代理」「黑名单」「开放代理端口」取决于 IP 库与共享情况；**同 IP 多用户**有风控关联风险 | 低 | 现成 | **可继续用**；选节点时看 IP 归属/标签/RTT（P3） |
| **自建 VPS（Xray/hysteria2）** | IP 常属机房 ASN → 「数据中心IP」仍可能红；但**独享 IP**、无反关联、可控端口/证书 | 中 | PassWall2 直接加节点 | **有条件推荐**（尤其在意"共享 IP 关联"时）；可用"原生 IP/双 ISP/家宽"VPS 改善 IP 类型（贵） |
| **住宅代理（HTTP/SOCKS5）** | 可解「数据中心IP」；但 whoer 也会查「检测到代理/开放代理端口」；住宅代理常按流量计费、IP 轮换 | 高 | 技术上可接（sing-box socks outbound），但会破坏"一设备一固定出口" | **不建议全屋默认**；特定业务/特定设备再考虑 |
| **移动代理（4G/5G）** | 最"本地化"，但延迟高、带宽小、贵、稳定性差 | 最高 | 同住宅 | **不建议**（路由器级场景） |
| **macOS/Windows 真实出口** | 能修「按网络栈判断的系统」（见 §5.2），但 IP 仍是机房 | 很高（Mac VPS/远程 Mac） | 需改架构 | **不建议**为分数做 |
| **服务商支持"TCP fingerprint / passive OS fingerprint"** | 能修「按网络栈」行（让出口按 macOS 笔迹建连） | 取决于服务商 | 换节点/换服务商即可 | **建议作为选型标准**（口令器无法实现，见 §5.2） |

### 5.2 「按网络栈判断的系统」的可修路径与成本

| 路径 | 原理 | 成本/风险 | 本项目可行性 |
|---|---|---|---|
| 出口主机就是 macOS/Windows | SYN 由该 OS 内核构造，与 UA 一致 | 高（Mac VPS 约 $50–150+/月；Windows VPS 还有授权；IP 仍机房） | 低（需换出口，非插件能力） |
| 服务商"TCP fingerprint / passive OS fingerprint" | 服务商让出口按指定 OS 笔迹建连 | 中（选服务商/套餐） | 口令器不可实现；**可作为节点选型要求**写进文档 |
| 改 L3 隧道（WireGuard/OpenVPN） | 原样转发你的 SYN → 出口看到 iPhone 的 Darwin 笔迹 | 大（放弃 PassWall2 代理模型；国内 WG 易被识别/阻断；MTU 会触发"包大小"红项） | 不建议（见 §5.5） |
| 把浏览器放到出口旁（远程桌面/VPS 浏览器） | 浏览器与出口同机，两段计时与栈都一致 | 体验差、iPhone 上不实用 | 不适用 |
| 改路由器 TTL/窗口/时间戳 | **无效**（whoer 明确说明） | 白费 | 不要做 |

### 5.3 仅 UA/JS 伪装的局限

- 应用层伪装（UA、语言、时区、canvas 噪声）只改变"浏览器自报"的值；
- **网络层三项**（网络栈、包大小、中间人延迟）与 **IP 层**（数据中心/代理/黑名单）完全不受影响；
- 真机 iPhone 不做伪装 = 浏览器自报值与硬件真值一致 = whoer 的"标头/引擎/显卡/字体/硬件"全绿；一伪装就会"自报值 vs 真值"矛盾 → 净负收益。

### 5.4 与现有 ipcheck「记录标签」联动（低成本、可落地）

- ipcheck 已有 `records.json`：对 `/24` 打「原生 IP / 双ISP / 家庭宽带IP」标签，API 为 `GET /api/lookup?ip=…`。
- 建议：把"节点出口 IP 是否命中这些标签 + ASN/国家/时区"作为**节点质量参考**展示在口令器管理页（实现见 §7.3）；用户可自己维护标签（哪个 C 段是干净的家宽/双 ISP）。
- 注意：标签是人工维护，不等于 whoer 判定；whoer 用多库，最终以 whoer 实测为准。

### 5.5 附录：理论上"同时消掉网络栈+中间人"的路径（结论：不做，仅解释可行性）

| 方案 | 效果 | 代价 | 结论 |
|---|---|---|---|
| 路由器内核 **WireGuard/OpenVPN 隧道**（策略路由把绑定设备 L3 转发进隧道，不经 PassWall2 代理） | 目标站点看到 **iPhone 的 SYN**（操作系统笔迹一致，whoer 网络栈行可绿）；两段计时都由设备回答 → 中间人延迟行可"None" | ① 放弃 PassWall2 的单节点 ACL/分流/口令器绑定模型（需自研策略路由+多 WG 实例）；② 国内 WG/OpenVPN 易被 DPI 识别/阻断，抗封锁性远差于 hysteria2；③ 隧道 MTU 1420 → 可能触发「按数据包大小判断的隧道」；④ 出口 IP 仍是机房（数据中心 IP 行仍可能红） | **不建议作为口令器功能**；若用户极端在意 whoer 分数，这是唯一"不换出口 OS"的理论路径，但工程/可用性代价远超收益 |

---

## 6. 三分法总表（真实可改善 / 只能缓解 / 完全不可控）

| 能力/项目 | 防什么（whoer 行） | 分类 | 在哪层 | 建议 |
|---|---|---|---|---|
| IPv6 硬防护（绑定设备 drop v6） | IPv6地址（-30%）+ IPv6 绕过代理 | **真实可改善**（当前已绿，防未来/防回退） | 路由器 nft | **做（P1）** |
| WebRTC/STUN 阻断 | IP地址不一致（WebRTC） | **真实可改善**（遮蔽/兜底；当前 srflx 已是出口 IP） | 路由器 nft | task-16 已实现，默认关（P4） |
| DNS 一致性保障/自检 | DNS国家不符、dnsleaktest | **真实可改善**（现状已正确，做防回退） | 路由器检测 + 设备提示 | **做（P5）** |
| 自检面板 / 自检页 | 所有项 | **真实可改善**（消除"误判/瞎改"） | 口令器管理页 + ipcheck 页 | **做（P2）** |
| 定位权限关闭（iPhone） | 真实经纬度泄漏 | **真实可改善**（设备侧，最致命） | 设备 | 文档建议 |
| 私人中继关闭（iPhone） | 出口 IP 不一致/绕代理 | **真实可改善**（设备侧） | 设备 | 文档建议 |
| 节点一致性/选择（地区/时区/语言/RTT/IP 标签） | 系统时间不符、语言不符、中间人延迟（部分）、数据中心IP（间接） | **真实可改善→只能缓解**（取决于节点） | PassWall2 节点 + 口令器展示 | **做（P3）** |
| 中间人延迟（跨洋） | 按延迟判断的中间人 | **只能缓解**（换近节点；若目标定位美国则不可解） | 出口地理 | 自检 + 选节点 |
| 网络栈 Linux | 按网络栈判断的系统 | **完全不可控**（本架构） | 出口 OS/服务商 | 文档解释；不折腾 |
| 数据中心IP / 检测到代理 / 黑名单 / 开放代理端口 | 对应行 | **完全不可控**（出口 IP 信誉） | 出口 | 换出口/服务商；自检显示 |
| 包大小（1500） | 隧道检测 | **已最优** | 架构 | 不要动 |
| JA3/JA4/H2/浏览器指纹 | 引擎/H2/显卡/字体等 | **已最优**（端到端真 Safari） | 设备 | 不要动 |
| mDNS/SSDP/UPnP/QUIC | 无对应项 | **不需要** | 链路本地/已代理 | 不做 |
| MTU/TTL/窗口/sysctl | 无（甚至无效） | **无效** | 路由器内核 | 不做 |
| 私有 Wi-Fi MAC | 无（网站不可见） | **不需要**（只影响口令绑定） | 设备 | 保持固定 |
| 虚拟化/自动化/Tor | 对应行 | 不适用 | — | — |

---

## 7. 优先级 Top 5 与实施建议

### 7.1 P1：IPv6 泄漏硬防护开关（强烈建议，S 工作量）

**做什么**
1. 设置：`settings.ipv6_block`（布尔，默认 `true`；`normalize_state` 补默认；`set_settings`/status/API/管理页开关 + 状态卡）。
2. nft（`files/etc/nftables.d/99-pw2token.nft`）：在 `pw2t_pre` 中 `ether saddr @pw2t_allow_macs return` 之后、`ether saddr @pw2t_bound_macs return` **之前**，针对 `ether saddr @pw2t_bound_macs meta nfproto ipv6`：
   - `return`（放行）：`ip6 saddr fe80::/10`、`ip6 daddr ff02::/16`、ICMPv6 类型 133~137（RS/RA/NS/NA/Redirect）与 130~132/143（MLD）——**NDP/MLD 不能丢，但不要放行全部 ICMPv6**；
   - `counter drop`：其余 IPv6（含 DNS AAAA 后的 TCP/UDP、ICMPv6 echo）。
   - 开关关闭时用"集合为空/规则不匹配"方式失效（参照 cnlist 空集合思路，或加 `settings` 判断后 flush 集合）；保留 counter 便于验证。
3. 检测/展示：管理页"IPv6 状态"：`ip -6 addr show br-lan scope global`（有无全局 v6）、`uci get dhcp.lan.ra` / `dhcpv6`、`filter_aaaa`、`ipv6_tproxy`、nft 规则是否存在 → 显示"无 IPv6（安全）/有 IPv6（已阻断/未阻断）"。
4. 文档：README + 本文件说明"为什么不建议允许 IPv6"（需节点 v6 出口 + `ipv6_tproxy=1`，收益低）。

**验收建议**（不碰用户路由器配置）：在 netns 虚拟手机（参考 `tests/netns_e2e.sh`/`icmp_cn_test.sh`）里加 `fd00::/64` 地址与默认路由 → 尝试 ping 外部 IPv6（如 `2001:4860:4860::8888`，预期被 drop 且 nft counter 增长）→ `ip -6 neigh`/`ping fe80::1` 仍正常（证明 NDP 未被误杀）；关闭开关后 count 不增长。另加：`nft list chain inet fw4 pw2t_pre` 规则顺序断言、设置项/状态 API 断言。

**成本/风险**：0.5~1 天；低风险（当前无 IPv6，纯保险；规则顺序 + NDP 放行是重点）。

### 7.2 P2：防泄漏/伪装自检面板（强烈建议，M 工作量）

**做什么**（只读检测，不改网络）：
- 口令器管理页新增"网络自检"卡片（API 返回 JSON，前端表格展示 + 红绿灯）：
  1. **IPv6**：见 P1；
  2. **DNS 路径**：`PSW2_DNS` 是否有该 MAC 53 redirect；ACL dnsmasq `server=` 是否指向 `127.0.0.1#dns-in`；ACL JSON `dns.final=remote` 且 remote `detour` 是节点（非 direct）；`filter_AAAA`/AAAA 规则是否存在；
  3. **UDP/QUIC 代理**：`PSW2_MANGLE` 该 MAC 的 tproxy udp 规则存在（QUIC 经代理）；
  4. **WebRTC 开关**：`settings.block_webrtc` + `pw2t_webrtc_ports` 元素数（task-16）；
  5. **节点信息**：token → 节点 remarks/type/protocol、节点是否 hysteria2（UDP 能力）、可选出口 IP 检测（见 P3）；
  6. **回退提示**：若某检查项缺失/变红，给"怎么修"的中文提示（如"DNS 未走节点：检查 PassWall2 ACL 是否生效/是否被 pc 端 DNS 覆盖"）。
- 设备侧：给出 whoer / test-ipv6 / dnsleaktest / browserleaks 的按钮与判读说明（见 §8）。
- **不要**在自检里发外网请求（除 P3 的按需节点测试），避免增加依赖与故障点。

**验收**：改/不改开关时字段变化正确；用已绑定 token 验证 4 项均为"绿"；用未绑定/白名单设备验证不误报。

### 7.3 P3：节点一致性辅助（建议，M 工作量）

**数据来源**
- 节点地区/时区/ASN/IP 标签：复用 PassWall2 自带的节点测试机制 `url_test_node`（`/usr/share/passwall2/test.sh`：`app.sh run_socks` 起临时 `socks5h://127.0.0.1:<port>`，`curl` 走它访问 `https://ipcheck.xiguanet.net/api/ip` 与 `/api/lookup`）→ 得到出口 IP/国家/城市/ASN/时区/标签；单节点约 2~5 秒；
- RTT：`tcping`/`ping` 到节点服务器（只测连接时延，不测代理内）；
- 与设备时区/语言对比：设备侧在自检页显示（§8.3），管理页给"建议节点"。

**展示**：口令 → 节点卡片里加"出口：美国·洛杉矶 / AS174 / RTT 181ms / IP 标签：— / 与设备时区：不一致（America/Los_Angeles vs Asia/Shanghai）"，并给"推荐/不推荐"提示（仅提示，不自动换节点）。

**风险/注意**：临时 sing-box 实例的 CPU/端口/并发（同一时间只测一个、加锁、超时清理）；**不要后台常测**（按需点击）；不修改 ACL/不重启 PassWall2（用独立临时实例）。

**为什么值得**：这是唯一能同时影响 whoer 三项（时间/语言/中间人）的"可操作杠杆"；且把"节点质量"从玄学变成可看的数据。

### 7.4 P4：WebRTC/STUN 阻断开关（task-16 已实现，保留）

- 默认关；管理页勾选 + 状态显示；
- 文案必须写清三条局限：只覆盖常见 UDP 端口、影响通话/游戏、不改变出口网络栈、不处理 mDNS；
- 自检面板显示"已开启/关闭 + 集合端口数"；
- 建议 README 明确：**它不是"防 WebRTC 泄漏"的完整解，是"降低暴露面 + 遮挡检测"的可选开关**。

### 7.5 P5：DNS 一致性自检 + iPhone 引导（建议，S 工作量）

- 管理页 4 项 DNS 校验（P2 已含）；失败给"检查 PassWall2 ACL / 关闭手机私人 DNS / 关闭私人中继"的提示；
- 文档：iPhone 私人 DNS/DoH/描述文件对门户与 CN 阻断的影响（README 已有类似提示，可引用）；
- **不做**默认硬封 853/DoH（可留高级选项）。

---

## 8. 自检项与"自检页面"设计建议

### 8.1 自检项全景（字段 → 来源 → 期望 → 失败含义 → 可修性 → 建议实现位置）

| # | 字段 | 数据来源 | 期望值 | 失败含义 | 可修性 | 实现位置 |
|---|---|---|---|---|---|---|
| 1 | 出口 IPv4 / 国家 / 城市 / ASN / ISP / 时区 | ipcheck `/api/ip`（已有） | 与目标身份一致 | 出口异常/节点错误 | 换节点 | ipcheck 页（已有） |
| 2 | 出口 IPv6 | 设备双栈请求（新） | **未使用** | 真实 IPv6 泄漏（-30%） | 路由器 P1 | ipcheck 页（新）|
| 3 | IPv6 网络状态（LAN 是否有全局 v6、RA/DHCPv6、AAAA 过滤） | 路由器 `ip -6 addr`/`uci show dhcp`/dnsmasq conf/ACL JSON | 无全局 v6 或已阻断 | 未来泄漏风险 | 口令器 P1 | 管理页（新） |
| 4 | DNS 解析器 IP / 国家 / ASN | whoer DNS 泄漏测试（设备打开）；可选自建 DNS 探测 | 与出口同国/同网段 | DNS 泄漏 | 口令器检测 + 修配置 | 管理页（新）+ ipcheck（可选） |
| 5 | DNS 路径（53 redirect / dnsmasq server / sing-box remote detour） | 路由器 nft + ACL JSON/conf | 全部经节点 | 配置回退/绕行 | 口令器 P5 | 管理页（新） |
| 6 | WebRTC 候选 IP（srflx/host） | 设备 JS `RTCPeerConnection` + STUN（可选） | 与出口一致或无候选 | 真实 IP 泄漏 | task-16 开关 | ipcheck 页（新） |
| 7 | STUN 阻断开关状态 | `settings.block_webrtc` + nft 集合 | 用户预期状态 | 未开/异常 | 口令器 P4 | 管理页（新） |
| 8 | 设备时区 vs 出口 IP 时区 | JS `Intl.DateTimeFormat().resolvedOptions().timeZone` vs `/api/ip.timezone` | 一致 | 系统时间不符（-10%） | 换节点/改设备 | **ipcheck 页（新，最划算）** |
| 9 | 设备语言 vs 出口国家语言 | `navigator.languages` vs IP 国家 | 一致/相容 | 语言不符（-10%） | 换节点/改设备 | ipcheck 页（新） |
| 10 | UA / 平台 / 触控 / 屏幕 / 像素比 | 设备 JS（`navigator`/`screen`） | 真 iPhone 真值 | 伪装/桌面模式（触发多类） | 关桌面模式/不伪装 | ipcheck 页（新） |
| 11 | 网络栈 OS（TCP/IP 笔迹） | **无法用 JS 测**；whoer 扩展版 | macOS（与 UA 一致） | 出口 Linux（-20%） | 换出口/服务商（§5.2） | 只能给 whoer 链接 + 说明 |
| 12 | 隧道/包大小（MSS） | 无法 JS 测；whoer 扩展版 | 1500, no tunnel | 用了 Tunnel/WG 节点 | 保持 proxy-style | 说明项 |
| 13 | 中间人延迟（to exit / to you） | 无法 JS 精确测；whoer 扩展版 | gap<100ms | 跨洋出口（-20%） | 换近节点/接受 | 说明项 + 管理页 RTT |
| 14 | 私有中继/隐藏 IP 是否开 | 设备侧无法探测（需用户自查） | 关闭 | 出口不一致 | 设备设置 | 清单说明 |
| 15 | 定位权限 | 设备侧无法从网页探测（用户自查） | 永不/拒绝 | 真实位置泄漏 | 设备设置 | 清单说明 |
| 16 | DNS 私人设置/DoH App | 无法探测 | 不使用 | 门户/CN 阻断异常 | 设备设置 | 清单说明 |

### 8.2 路由器侧自检（口令器管理页"网络自检"卡片）

建议 API（只读、无外网请求）：`GET /cgi-bin/luci/admin/services/pw2token/api?action=selfcheck` 返回：

```json
{
  "ipv6": {"global_lan": false, "ra": "disabled", "dhcpv6": "disabled",
           "filter_aaaa": true, "ipv6_tproxy": false, "block_rule": true, "status": "ok"},
  "dns": {"nft_redirect": true, "aclsmasq_upstream": "127.0.0.1#2004",
          "sb_remote_detour": "default:<node>", "final": "remote", "aaaa_filtered": true, "status": "ok"},
  "udp": {"tproxy_rule": true, "node_protocol": "hysteria2", "udp_capable": true, "status": "ok"},
  "webrtc": {"enabled": false, "ports": 0},
  "node": {"id": "...", "remarks": "...", "type": "sing-box", "protocol": "hysteria2"},
  "hints": ["若要减少 whoer 红项，优先选 RTT<50ms 且时区与设备一致的节点"]
}
```

判定要点：任一项 `status != ok` 时页面用红字给出"怎么修"（例如 DNS 未走节点 → 检查 ACL 是否重启完成、手机是否启用私人 DNS；UDP 未代理 → 检查节点是否支持 UDP/ACL 是否生效）。

### 8.3 设备侧自检页（建议在 ipcheck.xiguanet.net 增强，属 VPS/其它任务范围）

现有 ipcheck 只有 IP/国家/城市/ISP/ASN/时区 + 记录标签；建议在同一页面加一张**「连接自检」卡片**（纯前端 JS，不改现有 API 也可做 4 项）：

| 卡片项 | 实现 | 展示 |
|---|---|---|
| 时区一致性 | `Intl.DateTimeFormat().resolvedOptions().timeZone` 与 `/api/ip.timezone` 对比 | 绿：一致；红：不一致 + "这是 whoer 的『系统时间不符』" |
| 语言一致性 | `navigator.languages` 与 IP 国家做简单映射（US/GB→en，JP→ja，CN→zh…） | 绿/黄/红 + 建议 |
| 设备真值 | UA / platform / maxTouchPoints / screen / dpr | "真 iPhone（Safari）"；若 UA 是 Macintosh 但 touch>0 → 警告"桌面模式，UA 与硬件矛盾" |
| IPv6 泄漏 | `fetch('https://api6.ipify.org?format=json')`（CORS 友好；或自建 `/api/ip?family=6`） | 绿：未使用；红：返回地址 + 与 IPv4 国家对比 |
| WebRTC 检测（可选） | `RTCPeerConnection` + 公共 STUN（`stun.l.google.com:19302` 等），3 秒超时 | 无候选/超时="可能已被阻断（N/A）"；候选 IP 与出口不同 → 红 |
| 延迟参考 | `fetch` 计时 min/avg（说明：不是 whoer 的两段计时） | 参考值，不判定 |
| 跳转按钮 | whoer 扩展版、whoer DNS 泄漏测试、test-ipv6.com、browserleaks.com/ip、dnsleaktest.com | 一键打开 |

**前端做不了、只能看 whoer 或由服务端补的项**：TCP/IP 网络栈、MSS/包大小、中间人两段计时、JA3/JA4（需服务端实现）。页面用"灰色说明 + 链接"处理，不要给假绿。

> 注意：ipcheck 站点属其它任务/`docs/vps-ipcheck` 范围，本节只是设计建议，**不应由口令器任务直接改 VPS**。

### 8.4 whoer 各行判读表（给用户的"看到红项怎么办"）

| whoer 红行 | 归因 | 动作 |
|---|---|---|
| 按网络栈判断的系统 = Linux | 出口主机 Linux（机场节点） | **无法在路由器修**；换支持 TCP fingerprint 的服务商/自建 macOS 出口才可能；接受或换架构 |
| 按延迟判断的中间人 Found | 出口离你太远（跨洋） | 换近节点（港/日/新）；若必须美国 IP → 接受 |
| 系统时间不符 | 设备时区 ≠ 出口时区 | 改设备时区（取舍）或换节点 |
| 语言不符 | 设备语言 ≠ 出口国家 | 改首选语言（取舍）或换节点 |
| 数据中心IP / 检测到代理 / 黑名单 | 出口 IP 信誉 | 换更干净/独享 IP；住宅/移动代理（成本高，不建议全屋） |
| 开放代理端口 | 出口 IP 上有开放代理端口 | 换节点/服务商（不可控） |
| IPv6地址 | 拿到了真实 IPv6 | **立即开 IPv6 阻断（P1）** |
| IP地址不一致（WebRTC） | WebRTC 候选泄漏真实 IP | 开 task-16 开关（并查 UDP 是否经代理） |
| DNS国家不符 | DNS 未走代理/解析器在别国 | 查 ACL DNS 链路（P5） |
| 浏览器标头/引擎/显卡/字体/canvas/音频/硬件 | 伪装导致的自相矛盾 | **撤掉伪装**，用真 Safari |

### 8.5 用户 5 分钟自检流程（可写进 README）

1. iPhone 连 Wi-Fi → 打开 `https://ipcheck.xiguanet.net/`：确认出口 IP/国家正确、时区一致、无绿色记录标签异常、IPv6=未使用；
2. 打开 `https://whoer.net/zh`（扩展版）：依次看 IP 质量（数据中心/代理/黑名单）、连接（网络栈/包大小/中间人/HTTP2）、IPv6、WebRTC、时区/语言——对照 §8.4 判读；
3. 打开 `https://test-ipv6.com/`：应显示"没有 IPv6 地址"（若显示地址 → 立刻开 P1 开关）；
4. 打开 `https://www.dnsleaktest.com/`（扩展测试）：解析器应只有 Cloudflare/与出口同国，不应出现中国 ISP；
5. 打开 `https://browserleaks.com/ip`：核对 IP/时区/WebRTC；如 3~4 有异常 → 回口令器管理页看"网络自检"，按提示修。

---

## 9. 常见误区与"不要做"清单

| 误区 | 为什么错/有害 | 正确做法 |
|---|---|---|
| 改路由器 TTL/时间戳/窗口能让 whoer 网络栈变 macOS | 目标 SYN 来自出口主机内核；whoer 明确说改 TTL 无效 | 接受或换出口（§5.2） |
| 调 MTU/MSS 能"防隧道检测" | 当前 proxy-style 1500 已是绿；调小反而被命名协议 | 不动（§3.6） |
| 阻断 QUIC 能"防泄漏" | UDP 已 tproxy 到节点，QUIC 不泄漏；阻断只降体验+制造特征 | 不阻断（§3.5） |
| 阻断 mDNS/SSDP 能"防泄漏" | 链路本地，网站看不到；破坏 AirPlay/HomeKit | 不动（§3.4） |
| 装 UA/时区/语言/指纹伪装能"更像真实用户" | 制造"自报 vs 真值"矛盾，whoer 一次触发多项 | 真机真值（§4） |
| 做 TLS 中间人/流量改写能改 JA3 | 端到端 TLS 已是最优真指纹；中间人破坏 JA3+证书 | 不做（§3.8） |
| 用住宅代理就"完全干净" | 住宅代理也会被 whoer 检测到代理/开放端口；按流量计费、IP 轮换 | 特定场景再考虑（§5.1） |
| 开 TUN/WireGuard 节点能"更隐蔽" | 会触发「按数据包大小判断的隧道」；国内可用性差 | 保持 proxy-style（§3.6） |
| 全局关 IPv6 最省事 | 误伤家人/IoT；且没必要 | 只阻断已绑定设备（P1） |
| 频繁换节点/自动切换能"防关联" | IP 漂移本身是风控信号；会话内 IP 应稳定 | 一设备一口令固定节点（§3.9） |

---

## 10. 实施路线建议

| 阶段 | 内容 | 工作量 | 依赖/风险 |
|---|---|---|---|
| Phase 1（S） | **P1 IPv6 硬防护**（nft 规则 + 设置 + 管理页状态 + 文档） | 0.5~1 天 | 无需外部依赖；netns 可验证 |
| Phase 2（S） | **P5 DNS 自检 + iPhone 清单**（管理页 4 项校验、README/文档） | 0.5~1 天 | 只读检测 |
| Phase 3（M） | **P2 自检面板**（汇总 P1/P5/UDP/WebRTC/节点信息；API + 管理页卡片） | 2~3 天 | 与 task-16 字段对齐（`block_webrtc`） |
| Phase 4（M） | **P3 节点一致性辅助**（复用 `test.sh url_test_node` 测出口 IP/标签/RTT；按需按钮 + 提示） | 2~3 天 | 临时 sing-box 实例资源/容错；不做后台常测 |
| Phase 5（可选） | ipcheck 页"连接自检"卡片（设备侧 JS：时区/语言/真值/IPv6/WebRTC） | 1~2 天 | 属 VPS/其它任务范围，口令器只给设计 |

**统一验收原则**
- 只读自检不得改变现有行为；任何新开关要有默认值（IPv6 默认开；WebRTC 默认关）与"关掉即恢复"路径；
- 不破坏现有 22+/19+ 测试脚本、不影响已绑定设备、不重启 PassWall2（除必需）；
- 所有"预期红项"（网络栈/中间人/时区/语言/DC IP）在文档里明示"不可由口令器修复"，避免用户期待落空。

---

## 附录 A：本次只读巡检摘要（可复现）

| 检查 | 关键命令（只读） | 结论 |
|---|---|---|
| 系统/版本 | `cat /etc/openwrt_release`、`apk info -v`、`/proc/version` | iStoreOS 25.12.6 / kern 6.12.112 / passwall2 26.11.23 / sing-box 1.14.4 |
| IPv6 | `ip -6 addr show br-lan`、`ip -6 route`、`uci show dhcp`、`cat /proc/sys/net/ipv6/conf/br-lan/{accept_ra,disable_ipv6}` | 仅 fe80::/64；RA/DHCPv6 disabled；无全局 v6 |
| PassWall2 生成配置 | `cat /tmp/etc/passwall2/acl/*.json`、`cat /tmp/etc/passwall2/acl/*_dnsmasq.conf` | redirect/tproxy/dns-in；DNS `remote=tcp://1.1.1.1 detour=节点`，`final=remote`；AAAA 置空 |
| nft | `nft list table inet passwall2`、`nft list chain inet fw4 pw2t_pre` | 绑定 MAC 的 TCP redirect/UDP tproxy/DNS redirect 均在；IPv6 链 return；国内 ICMP drop counter 增长 |
| 出口 | `ping -c4 <节点IP>`、外部 IP 归属查询 | RTT≈181ms；美国洛杉矶 AS174 |
| mDNS/UPnP | `ps`、`/etc/avahi/avahi-daemon.conf`、`uci show upnpd` | avahi/wsdd2 在跑（LAN）；miniupnpd 关闭；无跨 WAN 组播 |
| 系统 TCP 参数 | `/proc/sys/net/ipv4/{ip_default_ttl,tcp_timestamps,tcp_window_scaling,tcp_sack}` | 64/1/1/1（仅影响路由器自身连接） |
| WebRTC | `nft list sets inet fw4 \| grep webrtc`、state.json | 撰写时尚无该开关（以 task-16 交付为准） |

> 巡检全程只读；未修改任何配置、未重启任何服务。

## 附录 B：参考链接

- whoer 主站（中文）：<https://whoer.net/zh>
- whoer：按网络栈判断的系统 <https://whoer.net/zh/articles/system-by-network-stack>
- whoer：按数据包大小判断的隧道 <https://whoer.net/zh/articles/vpn-tunnel-packet-size>
- whoer：按延迟判断的中间人 <https://whoer.net/zh/articles/middleman-by-delay>
- whoer：IPv6 地址 <https://whoer.net/zh/articles/ipv6-address-another-network>
- whoer：DNS 泄漏测试 <https://whoer.net/zh/dns-leak-test>
- test-ipv6：<https://test-ipv6.com/>
- DNS 泄漏测试：<https://www.dnsleaktest.com/>
- BrowserLeaks（IP/WebRTC 等）：<https://browserleaks.com/ip>
- p0f（被动 TCP/IP 指纹原理）：<https://github.com/p0f/p0f>
- Apple：iCloud 私人中继 <https://support.apple.com/zh-cn/guide/iphone/iph499d287c2/ios>
- Apple：私有 Wi-Fi 地址 <https://support.apple.com/102509>
- PassWall2 上游：<https://github.com/Openwrt-Passwall/openwrt-passwall2>
- sing-box hysteria2 出站（QUIC/UDP）：<https://sing-box.sagernet.org/configuration/outbound/hysteria2/>

## 附录 C：变更记录

| 日期 | 说明 |
|---|---|
| 2026-11-28 | 初版：基于测试路由器只读巡检 + whoer 判定机理调研；输出三分法、优先级 Top5、自检设计、不要做清单 |
