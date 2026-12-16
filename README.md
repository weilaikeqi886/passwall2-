# PW2 口令器 V3.0.0（独立 `sing-box` 蓝绿零中断 · TikTok 矩阵防封网关）

> [!IMPORTANT]
> **重大版本架构重构说明（`v3` 分支 vs `main` 分支旧版 v0.6.5）**
> 本分支为 **V3.0.0 彻底重构版**：**完全抛弃了对 PassWall2 与多 `dnsmasq` 实例的依赖**，改为内置独立 `sing-box 1.14+` 引擎 + 蓝绿双槽 0 毫秒零中断热切 + `nftables` O(1) MAC 哈希分发 + 内置订阅/链式住宅组装。
> 原基于 PassWall2 ACL 的旧版代码保留在 `main` 分支；安装 V3 时会自动迁移本机已有 PassWall2 节点并清理旧版冲突 ACL，旧授权与 `/etc/pw2token/` 数据无缝继承。

- **适用系统**：iStoreOS 25.12.x / OpenWrt 25.12+（x86_64，`firewall4 / nftables`，`sing-box 1.14+`）
- **当前版本**：`3.0.0`（仓库 `release/` 目录已内置 **SG1 授权版 `licensed`** 与 **免授权版 `free`** 离线 `.run` 安装包及 `.sha256` 校验文件）
- **全真互动演示**：直接用浏览器打开 [`docs/PW2口令器V3-授权版互动演示.html`](docs/PW2口令器V3-授权版互动演示.html) 即可离线体验 1:1 管理后台与手机端 `c.cc` 双向联动演示

---

## 核心升级（V3 相对 V1/V2 的代际重构）

1. **彻底摆脱 PassWall2 耦合，支撑几十到几百台手机**：
   - 从旧版「1 台手机 = 1 个 `sing-box` + 1 个 `dnsmasq`」重构为 **单 `sing-box` 引擎 + 0 额外 `dnsmasq` + `nftables` O(1) MAC 哈希分发**；
   - 100 节点实测仅占 ~54 MB 内存、启动 0.57 秒；自动拉高 `nofile=65536` 并实时监测 DHCP / Conntrack 容量。
2. **蓝绿双槽（Slot A / Slot B）真 0 毫秒零中断热切**：
   - 日常手机绑定 / 解绑 / 换节点 / 开闭门户：**0 重载 `sing-box`**，仅 ~10ms 原子更新 `nftables` 映射 + Clash API 单机精准断连；
   - 新增未预热节点或改全局分流规则：在空闲槽位拉起新 `sing-box` → 原子切换新连接 → 旧槽位存量直播/长连接平滑排空退出，**直播挂机零断流**。
3. **手机端极简操作与防误触管控（3.0.0 新增）**：
   - **插件内置免配置短域名 `http://c.cc`**：不改软路由现有配置，绑定前后、甚至开启国内黑洞后均可 1 秒直达门户页（支持在后台自定义/关闭）；
   - **手机端「一键解绑本机」+「1 步直接换口令」**：后台提供 **直接允许 / 需 PIN 码（或当前口令）校验 / 禁止手机自解** 三档策略；
   - **离线 SVG 二维码一步换绑**：口令列表一键出二维码（支持 IP 直连码与 `c.cc` 短域名码），手机相机扫码自动填口令并秒切节点；
   - **按节点一键清空绑定**：在节点列表可 0 重载一键清空某节点下全部已绑定设备。
4. **保留「一节点多机」并支持灵活限额**：
   - 默认一节点多机（`max_devices = 0` 不限）；支持按节点设并发上限（如 `1` = 一机一 IP 独占），管理页实时标注同出口 IP 复用设备数。
5. **全场景节点与一键链式落地**：
   - 内置机场订阅（Clash YAML / Base64）、批量导入住宅代理（`ip:port:user:pass#备注` / `socks5://` / `http://`）与自建节点（`hysteria2` / `vless` / `vmess` / `trojan` / `ss`）；
   - 一键将任意落地节点绑定到前置中转节点，底层生成 `sing-box` 原生 `detour` 链式出站；支持一键导入迁移本机 PassWall2 节点。
6. **TikTok 专项防泄漏与防封套件**：
   - **Kill Switch（Fail-Closed）+ IPv6 转发阻断**（`pw2t_fwd`）；
   - **全协议 DNS 加固**：节点专属远端 `ipv4_only` DNS + 拦截 IPv4/IPv6 DoT(853)、DoH/DoH3(TCP+UDP 443) 及国内公共 DoH；
   - **国产安卓防切 4G/5G 护航**：本地 `:2081` 秒回华为/vivo/小米/OPPO/Apple/Google 联网探针，防开启国内黑洞后手机误判无网切蜂窝暴露国内卡；
   - **TikTok / Google / Apple / 国际 NTP 核心放行保护** + 国内黑洞（域名/IP/ICMP）+ 可选 WebRTC/STUN、A-GPS SUPL(7275) 阻断 + 纯 TCP 住宅代理 QUIC 降级；
   - **0 额外进程 TikTok 环境体检 + 后台 IP 漂移巡检 + 随机 MAC 告警**。
7. **无缝继承 SG1 授权体系**：完全兼容旧设备码与 `SG1.` 离线授权码，老客户升级零感知（同步修复并发验签竞态问题）。

---

## 快速安装与运维

```sh
# 上传对应版本的 .run 包到软路由 /tmp 后直接执行安装（幂等升级，自动保留 /etc/pw2token 数据与授权）
sh /tmp/pw2token-v3-3.0.0-licensed-x86_64.run
# 或免授权版：
sh /tmp/pw2token-v3-3.0.0-free-x86_64.run
```

```sh
lua /usr/share/pw2token/cli.lua status                  # 查看运行态、蓝绿槽位与防泄漏计数
lua /usr/share/pw2token/cli.lua import-pw2              # 从本机 PassWall2 一键迁移节点
lua /usr/share/pw2token/cli.lua create <node_id> 5 0    # 为节点生成 5 个永久口令
lua /usr/share/pw2token/cli.lua check-egress <MAC>      # 对设备执行 TikTok 环境体检
lua /usr/share/pw2token/cli.lua apply --force           # 触发蓝绿零中断热切
sh /usr/share/pw2token/uninstall.sh                     # 干净卸载（加 --purge 连数据一起删）
```

## 双版本重新打包

```sh
python tools/build_release.py --version 3.0.0 --apk-dir <包含sing-box/geoview/geo/lyaml的目录> --force
```
