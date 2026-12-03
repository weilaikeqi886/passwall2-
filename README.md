# PassWall2 口令器（luci-app-pw2token）

给 **PassWall2** 加一层「强制门户 + 口令绑定」的 OpenWrt / iStoreOS 插件：

> 手机连上 Wi-Fi 后自动弹出口令页；输入管理员为某个节点生成的口令后，这台手机才会被放行，并且**按口令对应的 PassWall2 节点**上网。
> 没有口令的设备只能看到门户页，其他外网流量全部阻断。

- 当前版本：`0.6.5`（口令器同版本 `0.6.5`；提供**需授权版 `licensed`** 与**免授权版 `free`** 两个安装包）
- 适用系统：**iStoreOS 25.12.x / OpenWrt 25.12+（apk 包管理）、x86_64**
- 依赖：`firewall4`（nftables）、LuCI、PassWall2、`openssl-util`（授权校验）
- 纯 Lua / Shell / 浏览器 JS 实现，**无编译产物**；授权离线校验、不联网

## 双安装包（0.6.4 起）

从 0.6.4 起插件版本与安装包版本统一；每次修改同时构建、发布两份：

| 安装包 | 是否需授权 | 管理页授权页 | 说明 |
| --- | --- | --- | --- |
| `passwall2-token-0.6.5-licensed-x86_64.run` | 需授权码 | 有 | 一机一码，导入 SG1 授权码后使用 |
| `passwall2-token-0.6.5-free-x86_64.run` | **无需授权** | 隐藏 | 免授权版（非授权版），安装即用 |

两包功能一致；免费版不包含授权码/私钥/生成器，只是跳过授权门禁。构建命令：

```sh
python tools/build_release.py --version 0.6.5
```

脚本会自动同步插件/前端版本、生成两份、保留本地旧版本（默认拒绝覆盖同版本，`--force` 才覆盖）。

---

---

## 需授权版（离线一机一码）

本版本起口令器为**需授权版**：安装后默认处于「未授权」锁定状态，需要在管理页
**「授权」** 页导入有效授权码后才能开启强制门户/生成口令。

1. 打开 LuCI → 服务 → PassWall2 口令器 → **授权**，复制「设备码」
   （形如 `A1B2C3-D4E5F6-708192-A3B4C5`，24 位十六进制）；
2. 把设备码发给作者，使用作者本机的 **SoftGate 授权码生成器**（不随插件/仓库分发）签发：
   ```sh
   python license_gen.py --issue --customer "客户名" --device A1B2C3-D4E5F6-708192-A3B4C5 --days 365
   ```
3. 把生成的 `SG1.…` 授权码（或 `.lic` 文件）粘贴回「授权」页 → **导入并生效**；
4. 续费：同一设备码重新签发（序号自动递增）→ 导入新码即可；旧码会被序号高水位拒绝；
5. 设备码变化（重刷固件/换硬件）：用新设备码重新签发；过期后可在授权页申请一次 24 小时宽限。

**未授权时的行为**：强制门户保持关闭，口令器写入的 PassWall2 ACL 与 nftables 集合会被清理
（网络恢复直连，不影响正常上网）；管理页仍可打开用于导入授权码。导入有效授权后自动恢复
原有口令/绑定数据。

- 授权校验**不联网、不上传设备信息**，使用内置 Ed25519 公钥离线验签；
- 仓库/安装包内**只有公钥**，私钥、口令和 `license_gen.py` 生成器绝不进入仓库/安装包；
- 授权码格式、公钥与生成器与 SoftGate 兼容；设备码算法相同，但本插件使用自己独立的 `machine-id`，**设备码以本插件「授权」页显示的为准**（不要直接拿 SoftGate 的设备码来用；如需统一可让两者共享同一 machine-id）。
- 运行时依赖 `openssl`（iStoreOS 完整版一般自带的 `openssl-util`）；缺失时管理页给出中文提示并保持锁定，不会崩溃。


---

## 功能

- **按节点批量生成口令**：在「口令管理」里勾选一个或多个 PassWall2 节点，为每个节点生成指定数量的口令（可设置有效期，0 = 永久）。
- **手机自动弹窗**：未绑定设备访问 HTTP 会被重定向到本机门户服务（302 + `text/html`），兼容 iOS / 安卓；DNS、DHCP 保持可用，其他外网流量全部丢弃。
- **口令绑定节点**：手机输入口令后，写入 PassWall2「访问控制」（`acl_rule`）中按该手机 MAC 的代理规则，指定节点上网。
- **绑定页显示节点详情与落地 IP**：展示节点名称、类型/协议、服务器地址:端口、绑定时间、有效期；并自动检测**节点出口 IP**（先等待 PassWall2 ACL 实例就绪，避免显示成手机直连 IP）。
- **「打开网络」= 落地 IP 检测页**：跳转到配套的 `https://ipcheck.xiguanet.net/`，可直接查看当前出口 IP。
- **设备名自定义**：绑定设备列表里可把「未知设备 / MAC」改为「小明的手机」等名称；留空恢复自动名称。
- **多选 / Shift 区间 / 批量解绑**：口令列表、节点列表、绑定设备列表均支持勾选多选、按 Shift 连续选取区间、全选；绑定设备支持批量解绑（一次生效）。
- **口令占用保护**：未解绑的口令被另一台手机输入时会被拒绝，并提示：
  `该节点为：<节点名>，该口令已被<设备名>绑定`
  换机需先在管理页解绑，或使用另一个未绑定口令。
- **可选：阻断国内域名/IP（黑洞）**：绑定设备命中 `geosite:cn` / `geoip:cn` 时黑洞丢弃；另用 nftables 集合兜底阻断国内 IPv4 ICMP（列表自动同步），详见 [docs/CN_BLOCK.md](docs/CN_BLOCK.md)。
- **白名单 / 有效期 / 解绑即断网 / 管理页与命令行**：详见下方说明。
- **可选：阻断 WebRTC/STUN 泄漏**（默认关闭）：只丢弃常见 STUN/TURN UDP 端口，降低 WebRTC 暴露公网 IP 的风险；白名单设备豁免，可能影响视频通话/游戏语音，不防 mDNS/局域网候选，不改变出口网络栈。
- **需授权版**：离线一机一码授权（Ed25519/SG1），未授权时自动锁定门户/ACL，导入授权码后恢复；详见上方说明。
- **可卸载**：卸载后恢复防火墙与 `/www` 原样，不影响 PassWall2 本身。

---

## 界面预览

| 门户页 | 管理页（绑定设备：多选 / 批量解绑 / 改名） |
| --- | --- |
| ![门户页](docs/screenshots/portal-bind.png) | ![绑定设备](docs/screenshots/admin-bindings-v2.png) |

| 绑定成功（节点详情 + 落地 IP） | 等待节点代理就绪 |
| --- | --- |
| ![已绑定](docs/screenshots/portal-bound.png) | ![等待](docs/screenshots/portal-waiting.png) |

| 口令被占用提示 | LuCI 菜单 |
| --- | --- |
| ![口令冲突](docs/screenshots/bind-conflict.png) | ![LuCI 菜单](docs/screenshots/luci-menu.png) |

---

## 安装

### 方式一（推荐）：iStore「手动安装 → 离线安装」

1. 到本仓库的 [Releases](https://github.com/weilaikeqi886/passwall2-/releases) 下载
   `passwall2-token-0.6.5-licensed-x86_64.run` 或 `passwall2-token-0.6.5-free-x86_64.run`（约 42.7 MB，已内置 PassWall2 本体、中文包、xray/sing-box 核心与依赖）；
2. 打开 LuCI → **iStore → 手动安装 → 离线安装**，选择该 `.run` 文件上传安装；
3. 等待提示成功（约 10~30 秒，期间网络可能短暂中断 2~5 秒）。

> `.run` 是自解压安装器，会一次性安装 PassWall2 + 口令器。
> 安装完成后在 LuCI **服务** 菜单中会出现「PassWall 2」和「PassWall2 口令器」。
> 如需授权版：首次安装后请打开「口令器 → 授权」导入授权码；如果选择 free 免授权版，则安装后直接可用，无需授权。

### 方式二：源码上传（已在路由器装好 PassWall2 时）

把本仓库上传到路由器（或只上传 `files/`、`install.sh`、`uninstall.sh`），然后：

```sh
cd /path/to/passwall2-token
sh install.sh
# 可选：只检查、不改系统
sh install.sh --dry-run
```

脚本会安装口令器运行文件、LuCI 菜单、init.d 服务、nftables 规则，并初始化状态。
**首次安装默认关闭强制门户**，不会一装好就把现有设备断网；**需授权版**首次安装后请到
「口令器 → 授权」复制设备码、导入授权码（见上方说明）。

---

## 首次使用（重要，按顺序做）

> ⚠️ **先加免绑定白名单，再开强制门户**，否则你用来管理的电脑/手机可能被门户拦住。
> 万一被拦：用其它未绑定设备打开 `http://<路由器IP>/pw2token/`，或在路由器上执行
> `lua /usr/share/pw2token/cli.lua set-enabled 0` 关闭门户。

1. **导入节点**：LuCI → 服务 → PassWall 2 → 节点列表，通过链接/手动/订阅添加节点，保存并应用；
2. **打开主开关**：PassWall 2 → 基本设置，勾选「主开关」→ 保存并应用；
3. **加白名单**：口令器 → 设置 → 「免绑定白名单 MAC」填入管理电脑、无线路由器、电视等；
4. **生成口令**：口令器 → 口令管理 → 勾选节点 → 生成口令；
5. **开启门户**：口令器 → 设置 → 打开「强制门户开关」→ 保存。

之后未绑定手机连上 Wi-Fi 会自动弹出门户页，输入口令绑定后即可上网。

---

## 设备管理

- **改名**：绑定设备列表每行点「改名」，可改为「小明的手机」；留空保存 = 恢复自动名称（DHCP 主机名 / 未知设备）。
- **多选**：点勾选框多选；按住 Shift 点击另一个勾选框 = 选中两者之间的连续区间；表头全选。
- **批量解绑**：绑定设备页勾选多台 → 「批量解绑选中设备」，一次 API、一次生效。
- **口令占用**：未解绑的口令不能被第二台手机顶替，会提示占用设备；同一台手机重新输入同一口令可以刷新绑定。

---

## 可选：阻断国内域名/IP

在口令器 → 设置 → 打开「阻断国内域名/IP（黑洞）」：

- 已绑定设备命中 `geosite:cn` / `geoip:cn` 的 TCP/UDP 被黑洞；
- 额外通过 nftables 集合阻断国内 IPv4 ICMP（`ping` 国内 IP 不通、国外正常）；
- 国内 CIDR 列表从 `https://ipcheck.xiguanet.net/cn.zone` 自动同步（约 5500 条，每日更新）；
- 关闭开关后集合清空、ICMP 自动放行。

原理、已实现范围、限制与排障：见 [docs/CN_BLOCK.md](docs/CN_BLOCK.md)。

---

## 命令行与接口

```sh
lua /usr/share/pw2token/cli.lua status        # 状态
lua /usr/share/pw2token/cli.lua list          # 口令/绑定列表
lua /usr/share/pw2token/cli.lua create <node_id> <数量> [有效期分钟]
lua /usr/share/pw2token/cli.lua apply         # 重建 nftables / ACL
lua /usr/share/pw2token/cli.lua repair        # 修复规则
lua /usr/share/pw2token/cli.lua set-enabled 1 # 开/关强制门户（1/0）
```

LuCI 内部 API：`/cgi-bin/luci/admin/services/pw2token/api`（需登录）。
公开门户接口：`/cgi-bin/pw2token?action=status|bind`。

---

## 目录结构

```
files/                 # 插件运行文件（Lua/Shell/JS/LuCI 菜单/nftables/init.d）
install.sh             # 源码方式安装脚本
uninstall.sh           # 卸载脚本
tests/                 # netns / 功能 / 国内阻断测试脚本（开发用）
docs/CN_BLOCK.md       # 国内阻断原理与操作
docs/screenshots/      # 界面截图
docs/vps-ipcheck/      # 配套落地 IP 检测服务源码（可选）

---

## 卸载

```sh
sh /usr/share/pw2token/uninstall.sh            # 卸载口令器，保留口令/绑定数据
sh /usr/share/pw2token/uninstall.sh --purge    # 卸载并删除数据
sh /usr/share/pw2token/uninstall.sh --purge --purge-passwall
                                               # 连 PassWall2 本体/核心/依赖一起卸载
```

> **注意**：iStore「离线安装记录」里的「卸载」只会卸载 apk 软件包（PassWall2/核心/依赖），
> 不会删除脚本方式安装的口令器文件；口令器请使用上面的 `uninstall.sh`。

---

## 说明与限制

- 本仓库/发布包**不含任何真实节点、订阅、口令、密码、MAC 或用户配置**；节点需自行导入。
- 页面中的 `ipcheck.xiguanet.net` 是配套落地 IP 检测服务的默认地址（公开服务，非凭据）。
- 国内阻断依赖 PassWall2 的 geoip/geosite 数据与配套 `cn.zone` 列表；仅覆盖经 PassWall2 的已绑定设备。
- 首次安装强制门户默认关闭；请先加白名单再开启。
- 预览版功能与接口可能继续调整；升级前建议备份 `/etc/pw2token`。

---

## 版本

- `0.6.5`（国内阻断兼容修复）：
  - 修复开启国内阻断后 TikTok/YouTube 使用 Google 账号登录一直卡在“正在验证…”：自动创建 `pw2_google` 分流规则（`geosite:google`）并排在 `cn_block` 黑洞之前，优先走真实节点/远程 DNS；
  - 原有国内域名/IP 阻断继续生效，无需关闭整个开关；
  - 双版本（licensed/free）同步构建。
- `0.6.4`（双版本统一）：
  - 插件/安装包版本号统一为 `0.6.4`，不再出现口令器 0.5.x / 安装包 0.6.x 两套版本；
  - 每次发布同时构建 `-licensed`（需授权版）和 `-free`（免授权版/非授权版）两份；
  - 通过 `files/usr/share/pw2token/EDITION` 区分，免授权版跳过授权门禁且管理页隐藏授权页；
  - 新增 `tools/build_release.py` 自动双版本构建，本地旧版本只增不删。
- `0.5.3`（需授权版）：
  - 新增可选的「阻断 WebRTC/STUN 泄漏」开关（默认关闭）：只在白名单放行之后、已绑定放行之前丢弃 LAN 设备发往 `3478-3480`、`5349`、`19302-19303` 的 UDP；不重启 PassWall2，不影响 TCP/HTTP/QUIC，不能防 mDNS/局域网候选，也不改变出口 OS 栈；
  - 新增 [docs/ANTI_DETECT.md](docs/ANTI_DETECT.md) 防泄漏/反检测调研；
  - 包版本 0.6.3-licensed。
- `0.5.2`（需授权版）：
  - **修复口令随机性缺陷**：旧版 `gen_code` 使用 `math.random` 且从未 `randomseed`，Lua 5.1 新进程第一批随机数固定，重装后首个口令总是 `037771`；现改为读取 `/dev/urandom` + 拒绝采样，每次生成的首个口令随机；旧版已生成的口令仍兼容；
  - 口令 ID 的随机后缀也改用 `/dev/urandom`；
  - 包版本 0.6.2-licensed。
- `0.5.1`（需授权版）：
  - 修复 Lua 5.1 下 `cli.lua`/`api.lua` 把保留字 `until` 用作表键导致的语法错误（`unexpected symbol near 'until'`），该问题会导致安装初始化失败；
  - 包版本 0.6.1-licensed。
- `0.5.0`（需授权版）：
  - 新增 SoftGate 兼容的离线一机一码授权（SG1 + Ed25519，内置公钥验签，不联网）；
  - 未授权/过期/设备不符/旧序号回放自动锁定门户与 ACL，管理页可导入授权；
  - 授权页显示设备码、客户水印、序号、到期/剩余天数；支持粘贴/选择 .lic 导入、24h 宽限；
  - 沿用现有 SoftGate 授权码生成器与设备码算法，不另做生成器；私钥/生成器不进仓库/包。
- `0.4.2`：设备名自定义；所有列表支持多选 + Shift 区间；绑定设备批量解绑；未解绑口令拒绝换设备绑定并给出提示。
- `0.4.1`：修复极端情况下门户重定向服务被异常连接卡死、导致手机不自动弹窗的问题；增加重定向服务健康检查。
- `0.4.0`：落地 IP 严格节点检测（`proxy_ready`）、国内 IPv4 ICMP 阻断、配套 ipcheck 升级。
- `0.3.0`：落地 IP 显示、打开网络跳转、国内域名/IP 黑洞开关、节点详情。
- `0.2.0`：门户重定向改为独立 302 服务（修复安卓不弹窗/下载 gen_204.bin）。
- `0.1.0`：首个可用版本。
