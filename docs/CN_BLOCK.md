# PassWall2 阻断中国国内域名与 IP（含已绑定口令的手机）

> 适用环境：iStoreOS 25.12.6 (x86_64, firewall4/nftables) + PassWall2 **26.11.23** + 口令器（pw2token）**0.2.0+**
> 最后更新：2026-11-26 01:18（CST）　状态：**已在测试路由器 192.168.0.2 上实施并验证通过（含 ICMP 国内阻断）**
> 交付物：本文档 + `tests/cn_block_test.sh`（PassWall2 分流方案验证）+ `tests/icmp_cn_test.sh`（ICMP 国内阻断验证）+ `files/usr/share/pw2token/cnlist.sh`（列表同步）

---

## 0. 结论（TL;DR）

**可以实现。** 在 PassWall2 26.11.23 上，用「**分流规则（shunt_rules）+ 分流节点（`protocol='_shunt'`）+ 黑洞（`_blackhole`）**」给每个被口令绑定的真实节点套一个 wrapper 分流节点，就能让**所有走 PassWall2 的已绑定设备**同时阻断：

| 访问目标 | 结果 | 机制 |
|---|---|---|
| 国内域名（`geosite:cn`） | **DNS 解析被屏蔽（返回空）+ 连接被 reject** | DNS `predefined NOERROR` + 路由 `action=reject` |
| 国内 IP（`geoip:cn`，TCP/UDP） | **连接立即被 reject（Connection reset）** | 路由 `rule_set geoip-cn → action=reject` |
| 国外域名/IP | **正常，继续走原节点** | 分流默认节点 = 原真实节点 |
| 未绑定设备 / 路由器本机 | **不受影响，国内直连正常** | 不在 ACL 实例管辖范围内 |

口令器 **0.2.0+** 已在管理页提供「阻断国内域名/IP（黑洞）」开关，开启后 `acl_apply` 会自动把每个绑定设备的 ACL 节点映射到 `pw2cn_<真实节点id>` wrapper（并幂等创建 wrapper / 分流规则），**绑定、解绑、换节点都会自动跟随**，无需手工维护。

**实测结果**（2026-11-26 00:38，`tests/cn_block_test.sh`）：`PASS=42 FAIL=0 WARN=0 RESULT=OK`。

> 注意：本方案阻断的是**经 PassWall2 代理的 TCP/UDP 访问**。**ICMP（ping）已由口令器内置的 nftables 兜底补上**（见 [§11 ICMP 国内阻断](#11-icmp-国内阻断nftables-兜底已内置开启)），绑定设备 ping 国内 IPv4 会被丢弃；PassWall2 内置直连白名单 IP 的 TCP/UDP 访问仍属已知边界，见 [§8 限制](#8-限制与已知边界)。

### Google 登录/Google 服务自动例外（0.6.5 起）

开启国内阻断后，部分 Google 认证域名可能被解析到国内缓存 IP，命中 `geoip:cn`，或者被错误归入 `geosite:cn`，表现为：

- TikTok/YouTube 的「通过 Google 账号登录」一直停在“正在验证…”；
- 但浏览器访问普通国外网站、TikTok 视频、Speedtest、ip.sb 都正常。

0.6.5 起，口令器开启国内阻断时会自动在 `cn_block` 规则组中创建一条**优先执行的例外规则**：

```text
shunt_rules: pw2_google
  group       = cn_block
  domain_list = geosite:google
  network     = tcp,udp
  (wrapper)   pw2_google = _default  → 走真实节点/远程 DNS
```

并把 `pw2_google` 用 `uci reorder` 排到 `cn_block` 之前。效果：

- Google 域名优先按真实节点代理、远程 DNS 解析；
- 解析后的 Google IP 不再被后面的 `geoip:cn` 黑洞规则误伤；
- 国内域名/IP 阻断仍继续生效，不需要关闭整个开关。

如果某些 Google 登录域名仍不在 `geosite:google` 内，可在 PassWall2 分流规则里给 `pw2_google` 的 `domain_list` 追加明确域名（例如 `google.com.br`、`recaptcha.net` 等）后再测试。

---

## 1. 为什么不是「规则管理 → config rule」

旧版 PassWall2（25.x 及更早）有 `config rule`（规则管理）段，可直接 `node='_blackhole'`。**26.11.23 已重构为分流（Shunt）架构**，本机 `/etc/config/passwall2` 里**没有 `config rule` 段**，`rule` 页面现在管理的是「分流规则（`config shunt_rules`）」。相关源码（路由器上）：

| 关键点 | 源码位置（路由器） | 说明 |
|---|---|---|
| 分流规则/节点生成逻辑 | `/usr/lib/lua/luci/passwall2/util_sing-box.lua:1677-1920` | 遍历节点的 `shunt_group` 对应的 `shunt_rules`，按 UCI 顺序生成路由规则；黑洞 → `action:"reject"` |
| `_blackhole` 映射 | `util_sing-box.lua:1685-1686`、`:1759-1763` | `_blackhole` → outbound `block` → `rule.action="reject"` |
| 域名 DNS 屏蔽 | `util_sing-box.lua:2145-2181` | 黑洞规则的 `domain_list` 会同时生成 DNS 规则：`{"action":"predefined","rcode":"NOERROR","rule_set":["geosite-cn"]}`（解析结果为空） |
| **普通节点会被自动包一层「无分组分流节点」** | `util_sing-box.lua:1411-1423` | 因此**普通真实节点无法注入规则**——这就是必须用 wrapper（`protocol='_shunt'`）的原因 |
| ACL 实例生成 | `/usr/share/passwall2/app_acl.lua` | 每个 `config acl_rule` 段生成一个独立内核实例；`acl_rule.node` 可以是任意 `config nodes`（包括 `_shunt` 分流节点） |
| 域名规则可靠性 | `util_sing-box.lua:1395-1408` | ACL 实例会为 `redirect_tcp` / `tproxy_udp` 入站自动加 `sniff`，**无需 FakeDNS 即可按域名分流**；`geoip:cn` IP 规则兜底 |
| 规则顺序 | `rule.lua:90-106`（LuCI 拖拽排序 → `uci reorder`） | 同组 `shunt_rules` 按 **UCI 段顺序**生成，先匹配先生效；LuCI 规则管理页可拖拽 / 「To Top」置顶 |
| geo 数据转换 | `util_sing-box.lua:28-83、1330-1333、2516` | `geosite:cn`/`geoip:cn` 由 geoview 自动转成 `.srs`，缓存在 `/tmp/etc/passwall2_tmp/singbox_srss/`（首次约 1~2 秒） |

**结论**：ACL 绑定实例**会套用**分流节点上的规则（因为 ACL 实例就是按 `acl_rule.node` 指向的节点生成配置），所以只要把 `acl_rule.node` 指向 wrapper 分流节点即可。

---

## 2. 最终配置 schema（已实测）

### 2.1 分流规则段（全局共享，创建一次即可）

```uci
config shunt_rules 'cn_block'
	option remarks '阻断中国国内域名与IP'
	option group 'cn_block'
	option domain_list 'geosite:cn'
	option ip_list 'geoip:cn'
	option network 'tcp,udp'
```

- 段名固定 `cn_block`，`group='cn_block'`：wrapper 节点通过 `shunt_group='cn_block'` 引用它。
- `_blackhole` **是内置伪值，不需要也不应该创建节点段**。
- 若以后还想在该组里加别的分流规则，`cn_block` 这条应排在同组最前（LuCI 拖拽/「置顶」，或 `uci reorder`）。

### 2.2 wrapper 分流节点（每个「被口令绑定的真实节点」一个）

```uci
config nodes 'pw2cn_<真实节点id>'
	option type 'sing-box'            # 必须与真实节点 type 完全一致（sing-box 小写；Xray 用 'Xray'）
	option protocol '_shunt'
	option remarks '<真实节点备注>（国内阻断）'
	option default_node '<真实节点id>' # 默认仍走原真实节点 → 国外正常
	option shunt_group 'cn_block'      # 使用上面的 cn_block 分流规则组
	option cn_block '_blackhole'       # 关键：字段名 = 分流规则段名；值 _blackhole = 黑洞
	option group '<真实节点group>'     # 可选，仅节点列表分组显示
```

- wrapper 段名 = `pw2cn_` + 真实节点 id（口令器按此规则自动创建，幂等）。
- `cn_block` 这个 **option 名必须等于 shunt_rules 段名**（生成器按 `node[规则段名]` 取节点值）。
- 每个 wrapper 只引用一个真实节点；同一个真实节点被多台设备绑定时共用一个 wrapper。

### 2.3 ACL 规则（口令器自动维护）

```uci
config acl_rule 'pw2t_xxxx'
	option enabled '1'
	option mode '1'
	option node 'pw2cn_<真实节点id>'   # ← 唯一改动：原为真实节点 id
	option sources '<设备MAC>'
	...
```

其余字段（`tcp_redir_ports='1:65535'`、DNS 参数等）保持口令器写入的原值。

### 2.4 生成结果（可在路由器上核对）

`/tmp/etc/passwall2/acl/pw2t_<tokenid>.json`（每个绑定实例一份）中会出现：

```json
"route": {
  "rule_set": [
    {"type":"local","format":"binary","path":"/tmp/etc/passwall2_tmp/singbox_srss/geosite-cn.srs","tag":"geosite-cn"},
    {"type":"local","format":"binary","path":"/tmp/etc/passwall2_tmp/singbox_srss/geoip-cn.srs","tag":"geoip-cn"}
  ],
  "rules": [
    {"action":"hijack-dns","inbound":"dns-in"},
    {"action":"sniff","inbound":"redirect_tcp"},
    {"action":"sniff","inbound":"tproxy_udp"},
    {"rule_set":["geosite-cn","geoip-cn"],"action":"reject","network":["tcp","udp"]}
  ],
  "final": "default:<真实节点备注>"
}
```
以及 `dns.rules` 中的
```json
{"action":"predefined","rcode":"NOERROR","rule_set":["geosite-cn"]}
```
（国内域名 DNS 返回空，等价于不能解析；`final` 仍是原真实节点，所以国外不受影响。）

---

## 3. 日常使用：口令器一键开关（推荐，v0.2.0+）

### 3.1 管理页开关

口令器管理页：`LuCI → 服务 → PassWall2 口令器`（`http://192.168.100.1/cgi-bin/luci/admin/services/pw2token`）
→ **设置** → **「阻断国内域名/IP（黑洞）」** 下拉选「开启」→ 保存。

保存后：`acl_apply` 会把所有绑定设备 ACL 节点映射到 `pw2cn_*` wrapper（自动创建缺失的 wrapper / `cn_block` 分流规则），并重启 PassWall2，约 **10~20 秒**后生效。
页面顶部会显示「国内阻断：已开启」徽标。

### 3.2 命令行开关（在路由器上执行）

```sh
# 开启（自动重建 ACL + 后台重启 PassWall2）
lua -e 'local c=require "pw2token"; c.set_settings({cn_block=true})'

# 关闭（绑定设备恢复直连原真实节点；wrapper 与 cn_block 规则保留但不使用）
lua -e 'local c=require "pw2token"; c.set_settings({cn_block=false})'

# 查看当前开关与整体状态
lua /usr/share/pw2token/cli.lua status | grep -o '"cn_block":[a-z]*'
```

> 开关命令会写 `state.json` 并触发 PassWall2 重启；**等待约 10~20 秒**（日志出现 `运行完成！`、`/tmp/etc/passwall2/acl/*.json` 的 mtime 刷新）后再做访问验证。关闭后 `acl_rule.node` 会变回真实节点 id。

### 3.3 生效判定

```sh
# 1) 所有绑定设备 ACL 节点都应为 pw2cn_*
grep -E '^config acl_rule' /etc/config/passwall2 | sed "s/.*'\(.*\)'/\1/" | while read s; do
  echo "$s -> $(uci -q get passwall2.$s.node)"; done

# 2) 每个实例生成配置都含 reject 规则（应为 1）
for f in /tmp/etc/passwall2/acl/pw2t_*.json; do
  echo "$(basename $f): reject=$(grep -c '\"action\": \"reject\"' $f)"; done
```

---

## 4. 手工 / LuCI 界面操作（口令器未升级或需排障时）

### 4.1 创建分流规则组 `cn_block`

`LuCI → 服务 → PassWall 2 → 规则管理`（Rule Manage）
→ 页面下方「Sing-Box/Xray 分流规则」表格：
1. 若已有 `cn_block` 组：直接点该组标签页；
2. 否则在表格底部输入框填 `cn_block` → 点「添加」→ 进入编辑页；
3. 填写：
   - 备注：`阻断中国国内域名与IP`
   - 分流规则组：`cn_block`
   - 网络：`TCP UDP`
   - 域名列表：`geosite:cn`
   - IP 列表：`geoip:cn`
   - 协议 / 入站标签：都不选
4. 保存。回到列表页可用拖拽/「To Top」调整优先级（同组越靠上优先级越高）。

### 4.2 为每个真实节点创建 wrapper 分流节点

`LuCI → 服务 → PassWall 2 → 节点列表 → 添加`
1. 类型：与真实节点一致（本机为 `sing-box`；Xray 节点选 `Xray`）
2. 协议：**分流（Shunt）**
3. 备注：`<真实节点备注>（国内阻断）`
4. 分流规则组：`cn_block`
5. 在「分流规则」表格里：
   - `cn_block` 行的「节点」选 **黑洞（Blackhole (Block)）**
   - 最下方红色「默认」行的「节点」选 **原真实节点**
6. 保存。

> 每个出现在口令绑定里的真实节点都需要一个对应 wrapper。口令器 0.2.0+ 会自动完成，无需手工。

### 4.3 把绑定设备的 ACL 规则指向 wrapper

`LuCI → 服务 → PassWall 2 → 访问控制`
→ 编辑口令器生成的 `pw2t_*` 规则（备注形如「口令器 123456 · 节点名」）
→ 主选项卡 → 节点：选 `pw2cn_<真实节点id>`（备注带「（国内阻断）」）→ 保存。

---

## 5. 纯 UCI 命令（复制即用）

### 5.1 创建 `cn_block` 分流规则（幂等）

```sh
uci -q get passwall2.cn_block >/dev/null 2>&1 || {
  uci set passwall2.cn_block=shunt_rules
  uci set passwall2.cn_block.remarks='阻断中国国内域名与IP'
  uci set passwall2.cn_block.group='cn_block'
  uci set passwall2.cn_block.domain_list='geosite:cn'
  uci set passwall2.cn_block.ip_list='geoip:cn'
  uci set passwall2.cn_block.network='tcp,udp'
}
uci commit passwall2
```

### 5.2 为真实节点创建 wrapper（幂等）

```sh
NODE=lSYVGWdi            # 改成真实节点 id
W="pw2cn_$NODE"
if ! uci -q get "passwall2.$W" >/dev/null 2>&1; then
  T=$(uci -q get "passwall2.$NODE.type")
  R=$(uci -q get "passwall2.$NODE.remarks")
  G=$(uci -q get "passwall2.$NODE.group")
  uci set "passwall2.$W=nodes"
  uci set "passwall2.$W.type=$T"
  uci set "passwall2.$W.protocol=_shunt"
  uci set "passwall2.$W.remarks=$R（国内阻断）"
  uci set "passwall2.$W.default_node=$NODE"
  uci set "passwall2.$W.shunt_group=cn_block"
  uci set "passwall2.$W.cn_block=_blackhole"
  [ -n "$G" ] && uci set "passwall2.$W.group=$G"
fi
uci commit passwall2
```

### 5.3 把绑定设备指向 wrapper 并重启生效

```sh
SEC=pw2t_t6b0700827c4          # 口令器的 ACL 段名（uci show passwall2 | grep acl_rule）
REAL=$(uci -q get "passwall2.$SEC.node")     # 若已是 wrapper 则跳过
case "$REAL" in pw2cn_*) ;; *) uci set "passwall2.$SEC.node=pw2cn_$REAL"; uci commit passwall2;; esac

/etc/init.d/passwall2 restart    # 约 10~20 秒生效
# 等待核心与 nft 就绪
for i in $(seq 1 60); do
  [ "$(busybox pgrep -f '/tmp/etc/passwall2/bin/sing-box' | wc -l)" -ge 1 ] && \
  nft list table inet passwall2 2>/dev/null | grep -q 'ether saddr' && break
  sleep 1
done
```

### 5.4 规则置顶（同组内最先匹配）

```sh
uci reorder passwall2.cn_block=0     # 移到 config 文件第 0 段（最前）
uci commit passwall2
```
（`cn_block` 组只有一条规则时无需操作；LuCI 规则管理页的拖拽/「To Top」底层即 `uci reorder`。）

### 5.5 手工完全移除阻断（保留节点与口令数据）

```sh
# 1) 先关口令器开关，避免下次 apply 又加回来
lua -e 'local c=require "pw2token"; c.set_settings({cn_block=false})'
# 2) 删除 wrapper 引用与 wrapper、分流规则
for s in $(grep -E '^config acl_rule' /etc/config/passwall2 | sed "s/.*'\(.*\)'/\1/"); do
  n=$(uci -q get "passwall2.$s.node"); case "$n" in pw2cn_*)
    uci set "passwall2.$s.node=${n#pw2cn_}";; esac
done
for w in $(uci show passwall2 2>/dev/null | grep -oE 'passwall2\.pw2cn_[A-Za-z0-9]+' | cut -d. -f2 | sort -u); do
  uci -q delete "passwall2.$w"
done
uci -q delete passwall2.cn_block
uci commit passwall2
/etc/init.d/passwall2 restart
```

---

## 6. 验证（`tests/cn_block_test.sh`）

脚本位置：`tests/cn_block_test.sh`（部署后路由器上为 `/tmp/pw2token-install/tests/cn_block_test.sh`）

```sh
sh /tmp/pw2token-install/tests/cn_block_test.sh
echo "exit=$?"   # 0=OK；结果同时写入 /tmp/cn_block_test_result.json
```

脚本做的事（全部自动清理，可重复运行）：

1. **前置检查**：PassWall2 运行、`cn_block` 分流规则、口令器 `cn_block=true`、存在已绑定设备；
2. **虚拟手机**：`ip netns` + `veth` 挂到 `br-lan`，MAC `02:aa:bb:cc:dd:02`，IP `192.168.100.222`（不与用户设备冲突）；
3. **临时口令**：`cli.lua create <真实节点>` 创建 → 从虚拟手机走**门户 CGI** `POST /cgi-bin/pw2token?action=bind` 绑定；
4. **配置级验证**：该设备实例生成配置含 `geosite-cn`+`geoip-cn`+`action:reject`，`acl_rule.node=pw2cn_*`，所有用户绑定设备同样为 wrapper；
5. **端到端验证**（虚拟手机）：
   - 国内域名 DNS 无 A 记录、`http(s)://www.baidu.com`、`www.qq.com`、`www.taobao.com` 全部 `code=000`
   - 国内纯 IP `http://39.156.66.10/`、`http://202.108.22.5/` 被 reject（`code=000`）
   - 国外 `https://www.google.com/generate_204` = 204、`https://api.ipify.org` = 200，落地 IP 为节点出口
   - 路由器本机（未绑定路径）访问国内正常 = 未误伤
6. **清理**：`delete-token`、删除 netns，校验 token 总数/绑定数恢复、剩余绑定设备仍为 wrapper。

### 6.1 实测结果（2026-11-26 00:38:39，测试路由器）

```
PASS=42  FAIL=0  WARN=0
RESULT=OK  （国内域名/IP 阻断对已绑定设备生效，国外正常，用户数据完好）
```

关键明细（节选）：

```
[PASS] 分流规则段 cn_block.domain_list=geosite:cn
[PASS] 分流规则段 cn_block.ip_list=geoip:cn
[PASS] 口令器 cn_block 开关=开启
[PASS] 临时设备 ACL 节点 = pw2cn_lSYVGWdi（wrapper 已映射）
[PASS] nft 已把该设备的 DNS 劫持到专属 dnsmasq（绑定设备生效）
[PASS] 实例 pw2t_xxx: 含 geosite-cn+geoip-cn reject 规则   ×4
[PASS] 国内域名 www.baidu.com DNS 解析被阻断（无 A 记录）
[PASS] 国内域名连接被阻断: http://www.baidu.com/ (code=000)
[PASS] 国内域名连接被阻断: https://www.taobao.com/ (code=000)
[PASS] 国内纯 IP 连接被 reject: http://39.156.66.10/ (code=000)
[PASS] 国外站点可访问（经代理）: https://www.google.com/generate_204 (code=204)
[PASS] 国外站点可访问（经代理）: https://api.ipify.org (code=200)
  ---- 代理落地 IP: 38.244.37.110
[PASS] 未绑定路径（路由器直连）访问国内正常，未误伤
[PASS] 清理后所有已绑定设备仍为 wrapper 节点（阻断保持生效）
```

### 6.2 当前路由器最终状态（2026-11-26 00:40 快照）

| 项 | 值 |
|---|---|
| PassWall2 | `luci-app-passwall2-26.11.23-r1`，sing-box 1.14.4，运行中 |
| 分流规则 | `passwall2.cn_block`（group=`cn_block`，domain_list=`geosite:cn`，ip_list=`geoip:cn`，network=`tcp,udp`，remarks=阻断中国国内域名与IP） |
| wrapper | 3 个：`pw2cn_AZNCuqVZ`、`pw2cn_zgIQ9mVG`、`pw2cn_lSYVGWdi`（`protocol=_shunt`，`cn_block=_blackhole`，`default_node`=真实节点） |
| ACL 绑定 | 3 台设备（`0e:6c:66:82:d2:75`、`86:5a:0a:22:0c:72`、`a6:f2:5a:a1:b7:03`）→ 均 `pw2cn_lSYVGWdi`（用户实测期间自行换绑，映射自动跟随） |
| 生成配置 | 3 个 `/tmp/etc/passwall2/acl/pw2t_*.json` 均含 `action:reject`（geosite-cn+geoip-cn），`sing-box check` 全 OK |
| 口令器 | v0.2.0，`cn_block=true`，token 21 条、bound 3 台，数据完好（节点段 71 个真实节点无缺失，仅新增 3 个 wrapper） |
| nftables | `table inet passwall2` 存在，绑定设备 DNS/透明代理规则正常（`nft list table inet passwall2`） |

证据归档：`/root/pw2cn-backup/evidence/`（`cn_block_state.txt` 状态快照、`cn_block_test.out` 测试原始输出、`cn_block_test_result.json`、3 个实例 JSON、`passwall2.log`）

---

## 7. 备份、临时关闭与回滚

### 7.1 备份（改造前已备份）

| 内容 | 路径 |
|---|---|
| PassWall2 配置（改造前，2026-11-26 00:21:57） | `/tmp/passwall2.bak-20261126-002157`（另存 `/root/pw2cn-backup/passwall2.bak-20261126-002157`） |
| PassWall2 配置（`uci export` 文本版） | `/root/pw2cn-backup/passwall2.uci-20261126-002157` |
| 口令器数据（改造前） | `/tmp/pw2token-state.bak-20261126-002157.json`（另存 `/root/pw2cn-backup/`） |
| 备份信息/回滚脚本 | `/tmp/pw2cn-last-backup.txt`、`/tmp/pw2cn_restore.sh` |

### 7.2 临时关闭（保留节点/口令/绑定，随时可再开）

```sh
lua -e 'local c=require "pw2token"; c.set_settings({cn_block=false})'   # 关闭
lua -e 'local c=require "pw2token"; c.set_settings({cn_block=true})'    # 再开启
```
或管理页下拉框切换。约 10~20 秒生效（PassWall2 会自动重启）。

### 7.3 完全回滚到「改造前」状态（谨慎：会连带回退期间用户换绑）

```sh
# 1) 恢复 PassWall2 配置与口令器数据（两者要一起恢复，避免 ACL 与 state 不一致）
cp -a /tmp/passwall2.bak-20261126-002157 /etc/config/passwall2
cp -a /tmp/pw2token-state.bak-20261126-002157.json /etc/pw2token/state.json
# 2) 重启生效
/etc/init.d/passwall2 restart
```
> 说明：该备份是 2026-11-26 00:20 改造前瞬间状态。之后用户通过门户产生过换绑（token 未增删，21 条不变），恢复 state 会把这些换绑回退到备份时刻。若只想回退 PassWall2 配置而保留当前绑定，请先关闭 cn_block 开关，再执行
> `cp -a /tmp/passwall2.bak-… /etc/config/passwall2 && lua /usr/share/pw2token/cli.lua apply`
> （`apply` 会按当前 state 重建 ACL；cn_block=false 时重建为真实节点）。

### 7.4 删除本次新增的配置（保留用户数据）

见 [§5.5](#55-手工完全移除阻断保留节点与口令数据)。

---

## 8. 限制与已知边界

1. **仅对「走 PassWall2 的设备」生效**：ACL 命中的绑定设备（口令器写入的 `acl_rule`）；未绑定设备与路由器本机是直连，国内访问保持正常（这是设计，不误伤家庭其他设备）。
2. **ICMP 不经过代理**：PassWall2 只劫持 TCP/UDP；口令器已用 nftables 兜底补上**国内 IPv4 ICMP 阻断**（见 [§11](#11-icmp-国内阻断nftables-兜底已内置开启)），绑定设备 `ping 国内 IP` 会被丢弃，`ping 国外 IP` 不受影响。**IPv6 ICMP 仍未覆盖**。
3. **PassWall2 内置直连白名单**：`/usr/share/passwall2/direct_ip`（私网段等）与运行时 `nft set psw2_direct` 中加入的 **ISP DNS（当前含 `223.5.5.5`）** 不经代理，绑定设备访问这些 IP 的 **TCP/UDP** 仍直连可达（例如 `http://223.5.5.5/` 返回 404）；但 IPv4 ICMP 已被 §11 的兜底规则覆盖。
4. **geosite:cn 口径可能误伤**：上游 Loyalsoldier 规则把部分国外 CDN 域名也算进 CN（实测 `www.gstatic.com` 命中 `geosite:cn`，绑定设备无法解析它）。如需放行某个域名：规则管理里在该组**第一条之前**加一条分流规则（节点=真实节点/直连），或更换 geo 数据源（`global_rules.geosite_url`）。
5. **域名规则依赖 sniffing**：ACL 实例默认对 redirect/tproxy 入站自动 `sniff`，实测**无需 FakeDNS**。如果之后手工改过节点配置（例如禁用 sniffing / 改成纯 IP 模式），域名规则会退化为仅靠 `geoip:cn` 兜底；极端情况下「CN 域名解析到境外 IP」可能漏（ECH/ESNI 等加密 SNI 同理，仍有 IP 规则兜底）。
6. **生效需要重启 PassWall2（约 10~20 秒）**：开关、绑定、解绑都会触发；期间该设备短暂断网。口令/绑定数据不受影响。
7. **provider 升级风险**：PassWall2 升级后字段/生成逻辑可能变化；升级后请重跑 `tests/cn_block_test.sh` 复验，必要时按 §2 schema 调整。
8. **geosite/geoip 数据更新**：`.srs` 缓存在 `/tmp/etc/passwall2_tmp/singbox_srss/`，生成时若已存在会复用。更新 geo 数据后如需强制重生成：`rm -rf /tmp/etc/passwall2_tmp/singbox_srss && /etc/init.d/passwall2 restart`。
9. **`/tmp` 为 tmpfs**：重启路由器后 `.srs` 会按需重新生成（自动，首次 1~2 秒）；`/etc/config/passwall2` 与口令器 `state.json` 持久保存。
10. **不要手工改生成文件**：`/tmp/etc/passwall2/acl/*.json` 重启即覆盖；持久修改都改 `/etc/config/passwall2`。
11. **若以后启用「全局节点」让所有设备代理**：`uci set passwall2.@global[0].node=pw2cn_<真实id>`（或直接给全局节点用 wrapper），否则未绑定设备仍不经过阻断；当前本机未配置全局节点。
12. **多节点/多设备**：每个被绑定的**真实节点**需要一个 wrapper（口令器自动确保）；同一个节点多设备共用。

---

## 9. 一键开启/关闭脚本片段（可放进运维脚本）

```sh
#!/bin/sh
# pw2cn-ctl.sh  {on|off|status}
PID_F='/tmp/etc/passwall2/bin/sing-box'
wait_pw2() {
  for i in $(seq 1 90); do
    acls=$(grep -cE '^config acl_rule' /etc/config/passwall2)
    cores=$(busybox pgrep -f "$PID_F" | wc -l)
    if [ "$cores" -ge "$acls" ] && nft list table inet passwall2 2>/dev/null | grep -q 'ether saddr'; then      sleep 3; return 0
    fi
    sleep 1
  done
  return 1
}
case "$1" in
  on)  lua -e 'local c=require "pw2token"; c.set_settings({cn_block=true})'  && wait_pw2 && echo "CN block ON" ;;
  off) lua -e 'local c=require "pw2token"; c.set_settings({cn_block=false})' && wait_pw2 && echo "CN block OFF" ;;
  status)
    lua /usr/share/pw2token/cli.lua status | grep -o '"cn_block":[a-z]*'
    for s in $(grep -E '^config acl_rule' /etc/config/passwall2 | sed "s/.*'\(.*\)'/\1/"); do
      echo "  $s -> $(uci -q get passwall2.$s.node)"; done
    ;;
  *) echo "usage: $0 {on|off|status}"; exit 2;;
esac
```

---

## 10. 排障速查

| 现象 | 排查 |
|---|---|
| 绑定设备国内仍可访问 | ① `uci -q get passwall2.<acl段>.node` 是否为 `pw2cn_*`；② 对应 `/tmp/etc/passwall2/acl/<acl段>.json` 是否含 `action:"reject"`；③ 是否刚改完配置尚未重启完（看 `/tmp/log/passwall2.log` 末尾 `运行完成！`）；④ `nft list table inet passwall2 | grep <MAC>` 是否有该设备规则 |
| 生成配置里没有 reject | wrapper 的 `shunt_group` 与 `cn_block` 字段是否拼对；`uci show passwall2.<wrapper>`；`uci show passwall2.cn_block`；`sing-box check -c <json>` 看报错 |
| 国外也不能上 | wrapper 的 `default_node` 是否指向真实节点；真实节点本身是否可用（`/tmp/log/passwall2.log`、节点列表里测试连接）；`final` 是否为 `default:<真实节点备注>` |
| 改名/换节点后不生效 | 口令器会按当前绑定自动 ensure；若手工建过 wrapper，删除它让口令器重建（或在管理页关/开一次开关触发 apply） |
| 规则管理里想调整匹配优先级 | 同组规则按 UCI 顺序匹配；LuCI 拖拽 / 「To Top」；`uci reorder passwall2.<段名>=<位置>` |
| 想确认是否只剩阻断规则没误伤 | 跑 `tests/cn_block_test.sh`（含未绑定路径校验） |

日志与文件：

```sh
tail -f /tmp/log/passwall2.log          # PassWall2 启动/节点/错误
ls -la /tmp/etc/passwall2/acl/*.json    # 每个绑定实例的最终生成配置
nft list table inet passwall2           # 实际拦截规则
uci show passwall2.cn_block             # 分流规则段
uci show passwall2 | grep '=nodes'      # 节点（含 pw2cn_* wrapper）
```

---

## 11. ICMP 国内阻断（nftables 兜底，已内置开启）

> 交付物：本章 + `files/usr/share/pw2token/cnlist.sh`（列表同步）+ `files/etc/nftables.d/99-pw2token.nft`（集合与规则）+ `files/etc/init.d/pw2token`（procd 实例）+ `tests/icmp_cn_test.sh`（一键验证）
> 实测结果见 [§11.5.1](#1151-本机实测结果2026-11-26)。

### 11.1 问题与原理

PassWall2 的国内阻断（§2~§5：`cn_block` 分流规则 + `pw2cn_*` wrapper + 黑洞）只作用于被劫持的 **TCP/UDP**。ICMP 不经过 sing-box 代理，绑定设备 `ping 国内 IP` 会从路由器 NAT 直连出去仍然可达（实测 `ping 223.5.5.5` 约 20ms 通）。

口令器在 firewall4 的 nftables include 里加一条**兜底规则**：来自「已绑定 MAC」、目的地址命中「中国国内 IPv4 CIDR 集合」的 ICMP 直接 `drop`。这样：
- 开启「阻断国内域名/IP」时：国内 ICMP 被丢、国外 ICMP 正常（只拦国内，不误伤）；
- 关闭开关时：列表同步脚本清空集合，**空集合不匹配任何流量** → ICMP 自动放行，无需改规则。

### 11.2 nftables 规则

文件：`/etc/nftables.d/99-pw2token.nft`（由 fw4 加载进 `table inet fw4`），关键片段：

```nft
set pw2t_cn_nets { type ipv4_addr; flags interval; }

chain pw2t_pre {
	type filter hook prerouting priority raw; policy accept;
	iifname != @pw2t_lan_ifs return
	ether saddr @pw2t_allow_macs return
	# 已绑定设备的国内 IPv4 ICMP -> 丢弃（counter 便于验证）
	ether saddr @pw2t_bound_macs meta nfproto ipv4 meta l4proto icmp \
		ip daddr @pw2t_cn_nets counter drop
	ether saddr @pw2t_bound_macs return
	ip saddr != @pw2t_enforce_nets return
	...
}
```

要点：
- 规则必须在 `ether saddr @pw2t_bound_macs return` **之前**，否则绑定设备已被提前放行；
- 在 `ether saddr @pw2t_allow_macs return` **之后**：白名单设备完全放行（白名单语义），包括 ICMP；
- 只处理 LAN 入向（`iifname != @pw2t_lan_ifs return`）：路由器本机、未绑定设备不受影响；
- `counter`：`nft list chain inet fw4 pw2t_pre | grep pw2t_cn_nets` 可见 `counter packets N bytes M drop`，可用它证明丢弃由本规则完成（测试脚本即以此校验）；
- 集合为空时规则不匹配任何流量，因此关闭 `cn_block` 只需清空集合。

### 11.3 国内 CIDR 列表同步（cnlist.sh）

`/usr/share/pw2token/cnlist.sh` 由 `/etc/init.d/pw2token` 中的 **procd 独立实例 `cnlist`** 以 `cnlist.sh loop` 运行，**每 60 秒**同步一次（启动/重启服务时立即执行首轮）。流程：

1. 读 `/etc/pw2token/state.json` 的 `settings.cn_block`：
   - `false`：集合非空则 `nft flush set inet fw4 pw2t_cn_nets` 清空（规则变为 no-op），结束；
   - `true`：继续。
2. 列表缓存 `/etc/pw2token/cn.zone`：**缺失 / 超过 7 天 / 行数过少（< 1000）** 时自动刷新。来源优先级：
   - 首选 `https://ipcheck.xiguanet.net/cn.zone`：纯文本一行一个 CIDR（约 5517 行；上游每日 UTC 04:17 自动更新，失败保留旧文件不会变空）；
   - 备用 `https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone`；
   - 请求带浏览器 UA（`curl -A` / `wget -U`）：Cloudflare WAF 会拦截 Python-urllib 等默认 UA；
   - 两个源都失败时保留旧缓存继续使用（不会清空已生效的集合）。
3. **逐行校验 IPv4 CIDR**（去 CR、去注释/空行、4 段 0~255、前缀 0~32、主机位为 0），随后**排序、去重、合并重叠/相邻区间**。nft interval set **不接受重叠元素**（实测 `Error: conflicting intervals specified` 会让整批 `nft -f` 失败），合并是必要步骤。
4. **变更检测**：对规范化列表算 md5 + 条数，与 `/etc/pw2token/cn.zone.applied` 比较；**集合条数正确且 md5 相同则跳过**（每 60 秒跑一次也不会产生 nft 开销）。
5. 需要更新时生成 `nft -f` 批处理（`/tmp/pw2cn_apply.nft`）：**单事务** `flush set` + 分块 `add element`（每 400 条一行，避免单行过长），原子生效；应用后校验集合元素数。
6. fw4 重载（`fw4 restart` / 接口 up）会清空集合 → 下一轮 60s 内自动重新灌入；`/etc/init.d/pw2token restart` 时首轮同步立即执行，无需等待。

状态与手动命令：

```sh
sh /usr/share/pw2token/cnlist.sh status                     # 开关/缓存/已应用/集合元素数
PW2T_CN_VERBOSE=1 sh /usr/share/pw2token/cnlist.sh sync     # 手动同步一次并输出过程
nft list set inet fw4 pw2t_cn_nets | head -5                # 集合内容
logread -e pw2token-cn | tail -20                           # 同步日志（logger -t pw2token-cn）

# 强制刷新列表（删缓存后立即同步；正常也会在 7 天/行数异常时自动刷新）
rm -f /etc/pw2token/cn.zone /etc/pw2token/cn.zone.ts
sh /usr/share/pw2token/cnlist.sh sync
```

### 11.4 文件一览

| 路径 | 说明 |
|---|---|
| `/etc/nftables.d/99-pw2token.nft` | 集合 `pw2t_cn_nets` 与 `pw2t_pre` 中的 ICMP drop 规则 |
| `/usr/share/pw2token/cnlist.sh` | 列表下载/校验/缓存/nft set 同步（`sync` / `loop` / `status` / `flush`） |
| `/etc/init.d/pw2token` | 新增 procd 实例 `cnlist`：`cnlist.sh loop`（每 60s 一轮） |
| `/etc/pw2token/cn.zone` | 规范化后的国内 CIDR 缓存（持久） |
| `/etc/pw2token/cn.zone.ts` | 缓存刷新时间戳 |
| `/etc/pw2token/cn.zone.applied` | 已应用记录：`<md5> <条数> <时间戳>` |
| `/tmp/pw2cn_apply.nft` | 本次 `nft -f` 批处理（临时文件） |
| `tests/icmp_cn_test.sh` | 端到端验证脚本 |

### 11.5 验证

一键脚本（路由器上运行，约 2~4 分钟，会触发 PassWall2 重启 2~4 次）：

```sh
sh /tmp/pw2token-install/tests/icmp_cn_test.sh 2>&1 | tee /tmp/icmp_cn_test.out
echo "exit=$?"    # 0=OK；结果同时写入 /tmp/icmp_cn_test_result.json
```

脚本流程：检查规则/集合与用户数据快照 → netns 虚拟手机（MAC `02:aa:bb:cc:dd:0b`、IP `192.168.100.241`）→ 门户 CGI 绑定临时口令（真实节点）→ 等 PassWall2 就绪 → **ping 国内 IP 必须失败，且 nft 计数器按请求数递增** → 国外 ICMP/HTTPS 正常（不误伤）→ 国内 TCP/HTTPS 仍 `000`（原能力不回退）→ `cn_block=false` 时国内 ICMP 恢复（集合清空）→ 恢复 `cn_block=true` 后再次阻断 → 清理临时口令/虚拟设备并校验用户数据（token/绑定/节点/ACL/wrapper 数）与服务完好。

手工验证（在已绑定设备上）：

```sh
ping -c2 223.5.5.5      # 期望 100% packet loss（国内 ICMP 被丢）
ping -c2 8.8.8.8        # 期望通（国外 ICMP 不受影响；运营商若限制 ICMP 见下）
ping -c2 180.76.76.76   # 期望 100% packet loss（另一个可回 ICMP 的国内 IP）
nft list chain inet fw4 pw2t_pre | grep pw2t_cn_nets   # counter packets 应随 ping 增长
nft list set inet fw4 pw2t_cn_nets | wc -c             # 集合应有数千条（字节数约数万）
```

> **ping 目标选择很重要**：必须用「上游会回 ICMP」的国内 IP。实测 `223.5.5.5`、`119.29.29.29`、`180.76.76.76` 可通；`39.156.66.10`、`202.108.22.5` 本身不回 ICMP，不能用它们判断是否被阻断。若运营商整体限制 ICMP，则以「国外 HTTPS 正常 + nft 计数器递增」作为对照证据（脚本会自动降级为 WARN）。

#### 11.5.1 本机实测结果（2026-11-26 01:16~01:18）

`tests/icmp_cn_test.sh` 在测试路由器 **192.168.0.2** 完整跑通：

```
PASS=56  FAIL=0  WARN=0  RESULT=OK
```

关键证据：

| 项目 | 结果 |
|---|---|
| nft 集合 `pw2t_cn_nets` | **5517 条**（来源 `https://ipcheck.xiguanet.net/cn.zone`，规范化后与源一致，均为已聚合 CIDR） |
| `pw2t_pre` 规则顺序 | ICMP drop (line 6) 在 `ether saddr @pw2t_bound_macs return` (line 7) **之前** |
| 已绑定虚拟手机 ping 国内 | `223.5.5.5`、`119.29.29.29`、`180.76.76.76` **全部超时**；规则计数器 **+5**（=发出的 5 个国内 echo 请求） |
| 国外对照 | `ping 8.8.8.8`/`1.1.1.1` 通；`https://www.google.com/generate_204`=204、`https://api.ipify.org`=200（经代理） |
| 国内 TCP/HTTPS 回退检查 | `http://39.156.66.10/`、`https://www.baidu.com/`、`http://www.qq.com/` 均 `000`（PassWall2 阻断未回退） |
| 开关可逆性 | `cn_block=false` → 集合清空（0 条）、国内 ICMP **3/3 恢复**；恢复 `true` → 集合 5517 条、国内 ICMP 再次阻断（计数器再 +3） |
| 用户数据完好 | token **21** / 绑定 **3**（MAC 列表完全一致）/ PassWall2 节点 **74** / ACL **3** / wrapper **3** 均与测试前一致 |
| 服务 | cnlist 循环、redirectd、daemon、PassWall2 核心（3/3）、CLI 全部正常；无 netns 残留 |
| 未误伤 | 路由器本机 ping 国内 IP 正常（规则只匹配已绑定 MAC，不影响未绑定路径/路由器自身） |

证据归档（路由器持久路径）：`/root/pw2cn-backup/icmp-cn-evidence/`（`icmp_cn_test.out`、`icmp_cn_test_result.json`、`nft_pw2t_pre.txt`、`cnlist_status.txt`、`state_status_after.txt`）；另有部署前备份 `/root/pw2cn-backup/icmp-cn-<时间戳>/`。

> 实现期发现并修复的两个坑（与 nft/OpenWrt 工具行为有关，供后续复现参考）：
> 1. `jsonfilter` 读取**文件**必须用 `jsonfilter -i <file> -e <path>`；把文件路径直接跟在 `-e` 后面会让它等待 stdin 而挂起（脚本曾因此卡在首轮同步）。
> 2. nft interval set 批量导入必须自己合并重叠区间；另外分块拼接 `add element` 时若把首元素拼成空串（`, x, y`），`nft -f` 会整批报错且**原子回滚**（集合保持旧的空状态）。脚本已对两者做防护（合并 + 空元素防护），并有本地 mock/分块回归测试。

### 11.6 限制与已知边界

1. **只覆盖 IPv4 ICMP**：集合类型是 `ipv4_addr`，IPv6 ICMP（`ping6 国内 IPv6`）不覆盖。如需可另加 `pw2t_cn_nets6`（需要 IPv6 CIDR 数据源）。
2. **只拦 ICMP**：国内 TCP/UDP 仍由 PassWall2 分流黑洞负责（二者互补）。绑定 `_direct`（直连）节点的设备 TCP/UDP 直连不受影响，但其国内 ICMP 仍会被本规则丢弃。
3. **列表时效性**：缓存 7 天过期，上游每日更新；新分配/下线的国内 IP 最多滞后一个刷新周期（≤7 天）。强制刷新方法见 §11.3。
4. **集合内存/性能**：约 5500 条区间（合并后），nft 内存占用为数百 KB 级；60s 循环在 x86_64 软路由上开销可忽略（无变更时不产生 nft 调用）。
5. **fw4 重载窗口**：`fw4 restart` 后集合被清空，最长 60 秒由循环恢复（安装/升级脚本结束时会立即同步一次）。
6. **白名单优先**：`pw2t_allow_macs`（管理页白名单）设备完全放行，包括国内 ICMP；这是白名单语义。
7. **Cloudflare WAF**：`ipcheck.xiguanet.net` 前置 CF，脚本已带浏览器 UA；若未来被拦，自动回退 ipdeny 备用源。也可改用 ipcheck 源站直连地址 `http://23.95.141.242/cn.zone`（纯 HTTP、无 CF 拦截）：临时手动同步可 `PW2T_CN_PRIMARY=http://23.95.141.242/cn.zone sh /usr/share/pw2token/cnlist.sh sync`，长期则修改 `/etc/init.d/pw2token` 里 procd 实例 `cnlist` 的 command 加上该环境变量。
8. **不要手工改集合/规则**：集合与规则由 include + cnlist 维护，`fw4 restart` 即重建；持久修改请改仓库文件后重新部署。

### 11.7 关闭 / 回滚

- **临时关闭（推荐，走管理页开关）**：管理页「阻断国内域名/IP（黑洞）」设为关闭；或命令行：
  ```sh
  lua -e 'local c=require "pw2token"; c.set_settings({cn_block=false})'
  sh /usr/share/pw2token/cnlist.sh sync       # 立即清空集合；正常 60s 内也会自动清空
  nft list set inet fw4 pw2t_cn_nets          # 应为空（无 elements = 放行）
  ```
  关闭后 ICMP 规则保留但集合为空 = 放行；PassWall2 的 TCP/UDP 国内阻断同时关闭（会重启 PassWall2，约 10~20 秒）。
- **重新开启**：管理页开关设为开启（或 `set_settings({cn_block=true})`），集合在 60 秒内重新灌入，也可手动 `sh cnlist.sh sync`。
- **完全移除**：`sh uninstall.sh` 删除 `/etc/nftables.d/99-pw2token.nft` 并 `fw4 restart`，集合与规则随之消失；`/etc/pw2token` 状态数据默认保留（`--purge` 一并删除），`cnlist.sh` 随 `/usr/share/pw2token` 删除。
- **回退本次改动**：部署时自动备份到 `/root/pw2cn-backup/icmp-cn-<时间戳>/`（`99-pw2token.nft.bak`、`pw2token.init.bak`、`state.json.bak`、`passwall2.bak`）；恢复单个文件后 `fw4 restart` 并重启口令器服务即可。

### 11.8 排障速查（ICMP 相关）

| 现象 | 排查 |
|---|---|
| 绑定设备仍能 ping 国内 IP | ① `nft list chain inet fw4 pw2t_pre` 是否有 `pw2t_cn_nets` 规则且位于 `bound_macs return` 之前；② `nft list set inet fw4 pw2t_cn_nets` 是否为空；③ 设备 MAC 是否在 `pw2t_bound_macs`（绑定后 3 秒内 daemon 同步）；④ `logread -e pw2token-cn` |
| 集合一直为空 | ① `nft list set ...` 报错说明 include 未加载 → `fw4 restart`；② `curl -fsSL -A "<浏览器 UA>" https://ipcheck.xiguanet.net/cn.zone \| wc -l` 测源；③ `state.json` 的 `settings.cn_block` 是否 true；④ `ps \| grep cnlist` 实例是否运行 |
| 列表更新不生效 | `sh cnlist.sh status` 看 age/lines/md5 与 applied 记录；删 `/etc/pw2token/cn.zone*` 后 `cnlist.sh sync` 强制刷新 |
| 国外 ICMP 被误拦 | 本规则只匹配 `@pw2t_cn_nets` 国内 CIDR；`grep <IP 前缀> /etc/pw2token/cn.zone` 确认该 IP 是否被误列入，或检查设备是否另有防火墙规则 |
| 集合内存/CPU 异常 | `nft list set inet fw4 pw2t_cn_nets \| wc -c`、`logread -e pw2token-cn`；约 5.5k 条属正常 |

---

## 附录 A：nftables 兜底方案（设计参考；**已由 §11 正式实现**）

> **状态：已内置实现并默认开启**，实际规则与列表同步见 [§11](#11-icmp-国内阻断nftables-兜底已内置开启)。本节保留为最初的设计思路/替代方案参考（当时评估「自行维护 geoip 集合」的成本与风险）。

PassWall2 的规则方案已覆盖网页/APP 等 TCP/UDP 访问。如还要求**连 ping 国内 IP 也不通**或**堵住 PassWall2 直连白名单**（如 `223.5.5.5`）：

**思路**：在 fw4 中加入「对绑定设备 MAC 的转发流量，目的地址命中 `geoip:cn` 集合则 drop」的规则，并单独放行 DNS。

**优点**：覆盖 ICMP / 未劫持端口 / 直连白名单 IP，与 PassWall2 版本解耦，改动小。
**缺点**：需要自己维护 `geoip:cn` 的 nft set（从 `/usr/share/v2ray/geoip.dat` 用 geoview 导出 CIDR 再导入，geo 数据更新后要同步）；与 PassWall2 的既有 nft 表并存，排查链路变长；对代理隧道内的流量无效（只能拦直连部分）。
**最终实现与本节差异**：§11 的数据源改用 ipcheck/ipdeny 的 CIDR 列表（约 5517 条，独立维护、每日更新），并新增 `cnlist.sh` 自动同步；集合元素因 nft 版本不支持 `auto-merge` 而在脚本侧预先合并，避免重叠报错。

~~参考片段（本机未启用）~~（历史示意，**以 §11.2 为准**；`@pw2t_bound_macs` 是口令器维护的已绑定 MAC 集合）：

```sh
# 1) 用 geoview 导出 geoip:cn 的 CIDR 列表（示例）
geoview -type geoip -action convert -format json -input /usr/share/v2ray/geoip.dat -list cn -output /tmp/cn.json
# 2) 转换为 nft 集合元素并写入 /etc/nftables.d/ 的自定义文件（示意，需按 firewall4 include 规范编写）
#    set cn_v4 { type ipv4_addr; flags interval; auto-merge; elements = { <CIDR 列表> } }
#    chain forward { ip saddr @pw2t_bound_macs ip daddr @cn_v4 meta l4proto != {tcp, udp} counter drop }
```

> 建议优先使用本文档第 2~3 节的 PassWall2 分流方案；nftables 兜底按需增加，且每次 geo 数据更新后要重新导出集合。

---

## 附录 B：关键文件/路径索引

| 路径 | 说明 |
|---|---|
| `/etc/config/passwall2` | PassWall2 全部配置（`shunt_rules` / wrapper `nodes` / `acl_rule`） |
| `/usr/lib/lua/luci/passwall2/util_sing-box.lua` | sing-box 配置生成（分流规则→reject/DNS 屏蔽） |
| `/usr/lib/lua/luci/passwall2/util_xray.lua` | Xray 配置生成（同机制，`_blackhole` 见 1489 行附近） |
| `/usr/share/passwall2/app_acl.lua` | ACL 实例与节点参数组织（每个 acl_rule 一个实例） |
| `/usr/lib/lua/luci/model/cbi/passwall2/client/rule.lua` | LuCI「规则管理」（分流规则列表 + 排序） |
| `/usr/lib/lua/luci/model/cbi/passwall2/client/shunt_rules.lua` | LuCI 分流规则编辑页 |
| `/usr/lib/lua/luci/model/cbi/passwall2/client/include/shunt_options.lua` | LuCI 分流节点的规则/节点选择（含 Blackhole） |
| `/tmp/etc/passwall2/acl/*.json` | 每个绑定设备的最终内核配置（重启重建） |
| `/tmp/etc/passwall2_tmp/singbox_srss/*.srs` | geosite/geoip 转换缓存（geoview 生成） |
| `/tmp/log/passwall2.log` | PassWall2 运行日志 |
| `/usr/lib/lua/pw2token.lua` | 口令器核心（`acl_apply` 内含 cn_block→wrapper 映射与 ensure 逻辑） |
| `/etc/pw2token/state.json` | 口令器数据（token/绑定/`settings.cn_block`） |
| `/etc/nftables.d/99-pw2token.nft` | fw4 include：门户/绑定规则 + `pw2t_cn_nets` 集合 + ICMP 国内阻断规则 |
| `/usr/share/pw2token/cnlist.sh` | 国内 CIDR 列表同步（下载/校验/缓存/`nft -f`），procd 实例每 60s 一次 |
| `/etc/pw2token/cn.zone` | 国内 CIDR 规范缓存（持久；`.ts` 时间戳、`.applied` 已应用记录） |
| `/www/pw2token/admin.html` | 口令器管理页（含「阻断国内域名/IP（黑洞）」开关，关闭时同步清空 ICMP 集合） |
| `tests/icmp_cn_test.sh` | ICMP 国内阻断端到端验证脚本（netns 虚拟手机 + 规则计数器 + 开关恢复） |
| `/root/pw2cn-backup/icmp-cn-<时间戳>/` | 本次 ICMP 改动前备份（nft include / init 脚本 / state.json / passwall2 配置） |
| `/root/pw2cn-backup/icmp-cn-evidence/` | ICMP 测试证据（测试输出/结果 JSON/nft 规则/cnlist 状态快照） |

## 附录 C：变更记录

| 时间（2026-11-26） | 变更 |
|---|---|
| 00:20 | 备份 `/etc/config/passwall2`、口令器 `state.json`（路径见 §7.1） |
| 00:21 | 新增 `shunt_rules cn_block`；新增 3 个 wrapper（`pw2cn_AZNCuqVZ/zgIQ9mVG/lSYVGWdi`）；现有绑定 ACL 节点改为 wrapper；离线 `sing-box check` 全过 |
| 00:22 | 重启 PassWall2 验证：3 实例生成配置含 reject，核心/nft 正常 |
| 00:23~00:25 | netns 虚拟手机 + 临时口令首次端到端验证（国内阻断/国外通过） |
| 00:35 | 口令器 0.2.0 部署（`acl_apply` 自动映射 + `M.save` 原子写修复），开启 `settings.cn_block=true` |
| 00:38 | 最终验证：`tests/cn_block_test.sh` → **42 PASS / 0 FAIL**；清理临时口令/虚拟设备；用户 21 token/3 绑定完好 |
| 00:40 | 一键开关（true/false）验证通过；状态定格：`cn_block=true`、3 台绑定→wrapper、3 实例含 reject、nft 正常 |
| 01:00 | ICMP 兜底方案落地：备份路由器文件到 `/root/pw2cn-backup/icmp-cn-20261126-010008/`；`99-pw2token.nft` 增加 `pw2t_cn_nets` 集合与 `pw2t_pre` ICMP drop 规则（位于绑定放行 return 之前）；新增 `cnlist.sh` + procd 实例（60s）；`install.sh` 增加拷贝/chmod |
| 01:04 | 随口令器整体部署上线（landing-fix 部署，含本改动）；`cnlist` 首轮同步下载 `ipcheck.xiguanet.net/cn.zone`（5517 条） |
| 01:10 | 修复 `jsonfilter` 文件读取参数与分块 `add element` 拼接问题后重新部署：`pw2t_cn_nets` 灌入 **5517** 条，规则计数器归零待命中 |
| 01:16~01:18 | `tests/icmp_cn_test.sh` 端到端验证：**56 PASS / 0 FAIL / 0 WARN，RESULT=OK** —— 绑定设备国内 ping 全失败（计数器 +5）、国外 ICMP/HTTPS 正常、国内 TCP 仍 000、`cn_block` 关→国内 ping 恢复 3/3、再开→重新阻断；用户 21 token/3 绑定/74 节点/3 ACL/3 wrapper 完好。证据 `/root/pw2cn-backup/icmp-cn-evidence/` |
