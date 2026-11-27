#!/bin/sh
# PassWall2 口令器 —— 已绑定设备「ICMP 国内阻断」端到端测试
# 在路由器上以 root 运行： sh /tmp/pw2token-install/tests/icmp_cn_test.sh
# 建议同时留证： sh .../icmp_cn_test.sh 2>&1 | tee /tmp/icmp_cn_test.out
#
# 背景：
#   PassWall2 的国内阻断（cn_block 分流/黑洞）只覆盖被劫持的 TCP/UDP；
#   ICMP 不经过代理，已绑定设备 `ping 国内 IP` 仍直连可达。本测试验证
#   nftables 兜底规则（set pw2t_cn_nets + pw2t_pre 链内的 ICMP drop）：
#     1. 已绑定设备的「国内 IPv4 ICMP」被丢弃（nft 规则计数器递增为证）；
#     2. 国外 ICMP 与国外 HTTPS 不受影响（不误伤）；
#     3. 国内 TCP/HTTPS 仍被 PassWall2 阻断（原能力不回退）；
#     4. cn_block=false 时国内 ICMP 恢复（集合被清空 -> 规则不匹配），再开启后恢复阻断；
#     5. 清理临时口令/虚拟设备后，用户数据（token/绑定/节点/ACL）与服务完好。
#
# 覆盖流程：netns 虚拟手机（MAC 02:aa:bb:cc:dd:0b / IP 192.168.1.241）
#   -> 门户 CGI 绑定临时口令（真实节点）-> 等待 PassWall2 就绪 -> ICMP/TCP 验证 -> 清理。
#
# 注意：测试会创建/删除 1 个临时口令，并触发 PassWall2 重启（每次约 10~20 秒），
#       期间虚拟设备与用户已绑定设备会短暂断网。不会修改用户绑定/节点。
# 可选环境变量：
#   ICMP_CN_SKIP_TOGGLE=1   跳过 cn_block=false 开关测试（少重启 2 次）
# 结果文件：/tmp/icmp_cn_test_result.json

CLI="lua /usr/share/pw2token/cli.lua"
CNLIST=/usr/share/pw2token/cnlist.sh
NS=pw2icmp
V0=pw2icmpv0
V1=pw2icmpv1
MAC=02:aa:bb:cc:dd:0b
IP=192.168.1.241
LAN=192.168.1.1
# 国内 ping 目标：必须是「本运营商上游会回 ICMP」的国内 IP（223.5.5.5/119.29.29.29/
# 180.76.76.76 实测可通；39.156.66.10、202.108.22.5 本身不回 ICMP，不能作基线）
CN_PING_IPS="223.5.5.5 119.29.29.29 180.76.76.76"
CN_PING_IPS_EXTRA="39.156.66.10 202.108.22.5"
FOREIGN_PING_IPS="8.8.8.8 1.1.1.1"
FOREIGN_URL="https://www.google.com/generate_204"
FOREIGN_URL2="https://api.ipify.org"
TMPJSON=/tmp/icmp_cn_test_result.json

PASS=0; FAIL=0; WARN=0
ok()   { PASS=$((PASS+1)); echo "  [PASS] $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  [FAIL] $*"; }
warn() { WARN=$((WARN+1)); echo "  [WARN] $*"; }
note() { echo "  ---- $*"; }
sec()  { echo; echo "== $* =="; }
ns()   { ip netns exec "$NS" "$@"; }

TEMP_TOKEN_ID=""
TEMP_SECTION=""
ORIG_CN_BLOCK="true"      # 测试前用户设置（true/false），结束时恢复
SKIP_TOGGLE=${ICMP_CN_SKIP_TOGGLE:-0}
CLEANED=0
cnt=0
CNT_DELTA=0

# ---------------------------------------------------------------- 工具函数
state_cn_block() {
	$CLI status 2>/dev/null | jsonfilter -e '@.cn_block' 2>/dev/null
}

set_cn_block() { # $1: 1/true = 开启；0/false = 关闭
	case "$1" in
		1|true) lua -e 'local c=require "pw2token"; c.set_settings({cn_block=true})' >/dev/null 2>&1 ;;
		*)      lua -e 'local c=require "pw2token"; c.set_settings({cn_block=false})' >/dev/null 2>&1 ;;
	esac
}

cn_rule_line() {
	nft list chain inet fw4 pw2t_pre 2>/dev/null | grep 'pw2t_cn_nets' | head -1
}

cn_rule_counter() {
	cn_rule_line | sed -n 's/.*counter packets \([0-9][0-9]*\) bytes.*/\1/p'
}

set_count() {
	c2=$(nft -j list set inet fw4 pw2t_cn_nets 2>/dev/null \
		| jsonfilter -e '@.nftables[*].set.elem[*]' 2>/dev/null | grep -c . 2>/dev/null)
	printf '%s\n' "${c2:-0}"
}

sync_cnlist() {
	PW2T_CN_VERBOSE=1 sh "$CNLIST" sync 2>&1 | sed 's/^/    /'
}

# 等待 PassWall2 就绪：ACL 实例 json 生成 + nft 已含测试 MAC + 核心数足够
#   $1 = 期望的临时 ACL 节点（wrapper 或真实节点；空=不校验）
wait_pw2_ready() {
	expect="$1"
	i=0
	while [ $i -lt 120 ]; do
		JSON_OK=0
		[ -f "/tmp/etc/passwall2/acl/$TEMP_SECTION.json" ] && JSON_OK=1
		NODE_OK=1
		if [ -n "$expect" ]; then
			cur=$(uci -q get "passwall2.$TEMP_SECTION.node")
			[ "$cur" = "$expect" ] || NODE_OK=0
		fi
		NFT_OK=0
		nft list table inet passwall2 2>/dev/null | grep -q "ether saddr $MAC" && NFT_OK=1
		CORES=$(busybox pgrep -f '/tmp/etc/passwall2/bin/sing-box' 2>/dev/null | wc -l)
		ACLS=$(grep -cE '^config acl_rule' /etc/config/passwall2 2>/dev/null)
		if [ "$JSON_OK" = "1" ] && [ "$NODE_OK" = "1" ] && [ "$NFT_OK" = "1" ] \
			&& [ "${CORES:-0}" -ge "${ACLS:-1}" ]; then
			sleep 3
			return 0
		fi
		sleep 1
		i=$((i + 1))
	done
	return 1
}

ping_ok() { # ping_ok <ip> <count> <timeout> [ns]
	if [ "$4" = "ns" ]; then
		ns ping -c "$2" -W "$3" "$1" >/dev/null 2>&1
	else
		ping -c "$2" -W "$3" "$1" >/dev/null 2>&1
	fi
}

cleanup() {
	[ "$CLEANED" = "1" ] && return 0
	CLEANED=1
	echo
	echo "== 清理 =="
	[ -n "$TEMP_TOKEN_ID" ] && $CLI delete-token "$TEMP_TOKEN_ID" >/dev/null 2>&1
	ip netns del "$NS" 2>/dev/null
	ip link del "$V0" 2>/dev/null
	rm -rf "/etc/netns/$NS" 2>/dev/null
	CUR=$(state_cn_block)
	if [ -n "$CUR" ] && [ "$CUR" != "$ORIG_CN_BLOCK" ]; then
		note "恢复 settings.cn_block=$ORIG_CN_BLOCK（测试期间被修改）"
		set_cn_block "$ORIG_CN_BLOCK"
	fi
	sleep 1
	sh "$CNLIST" sync >/dev/null 2>&1
	if [ "$ORIG_CN_BLOCK" = "true" ]; then
		note "已删除临时口令/虚拟设备，cn_block=true，ICMP 国内阻断保持生效（集合 $(set_count) 条）"
	else
		note "已删除临时口令/虚拟设备，cn_block 恢复为 false"
	fi
}

trap cleanup EXIT INT TERM

echo "=============================================="
echo " ICMP 国内阻断测试  $(date '+%Y-%m-%d %H:%M:%S')"
echo " 虚拟设备: MAC=$MAC IP=$IP netns=$NS"
echo "=============================================="

# ---------------------------------------------------------------- 0. 前置
sec "0. 前置检查"
[ -x /etc/init.d/passwall2 ] && ok "PassWall2 已安装" || bad "PassWall2 未安装"
busybox pgrep -f '/tmp/etc/passwall2/bin/sing-box' >/dev/null 2>&1 \
	&& ok "PassWall2 核心进程运行中" || bad "PassWall2 核心进程未运行"

cur_cn=$(state_cn_block)
if [ "$cur_cn" = "true" ]; then
	ORIG_CN_BLOCK="true"
	ok "口令器 cn_block=true（ICMP 国内阻断应在开启状态）"
else
	ORIG_CN_BLOCK="false"
	warn "口令器 cn_block 当前未开启（=$cur_cn）；临时开启以完成测试，结束会恢复为 false"
	set_cn_block 1
	sleep 2
fi

nft list chain inet fw4 pw2t_pre 2>/dev/null | grep -q 'iifname != @pw2t_lan_ifs' \
	&& ok "nft 链 inet fw4 pw2t_pre 已加载" || bad "nft 链 inet fw4 pw2t_pre 缺失（include 未加载）"
RULE_LINE=$(cn_rule_line)
if [ -n "$RULE_LINE" ]; then
	ok "ICMP 国内阻断规则存在"
	note "规则: $(echo "$RULE_LINE" | sed 's/^[ \t]*//' | cut -c1-200)"
else
	bad "pw2t_pre 中未找到引用 pw2t_cn_nets 的规则"
fi
nft list set inet fw4 pw2t_cn_nets >/dev/null 2>&1 \
	&& ok "nft 集合 pw2t_cn_nets 存在" || bad "nft 集合 pw2t_cn_nets 不存在"

# 规则顺序：ICMP drop 必须在 ether saddr @pw2t_bound_macs return 之前
DROP_LN=$(nft list chain inet fw4 pw2t_pre 2>/dev/null | grep -n 'pw2t_cn_nets' | head -1 | cut -d: -f1)
BOUND_LN=$(nft list chain inet fw4 pw2t_pre 2>/dev/null | grep -n 'ether saddr @pw2t_bound_macs return' | head -1 | cut -d: -f1)
if [ -n "$DROP_LN" ] && [ -n "$BOUND_LN" ] && [ "$DROP_LN" -lt "$BOUND_LN" ]; then
	ok "规则顺序正确：ICMP drop (line $DROP_LN) 在绑定放行 return (line $BOUND_LN) 之前"
else
	bad "规则顺序异常：drop_line=$DROP_LN bound_line=$BOUND_LN"
fi

# nft set 元素数（服务刚启动尚未同步时主动同步一次）
COUNT=$(set_count)
if [ "${COUNT:-0}" -lt 100 ]; then
	note "nft 集合元素偏少（$COUNT），主动执行 cnlist 同步..."
	sync_cnlist >/dev/null 2>&1
	COUNT=$(set_count)
fi
[ "${COUNT:-0}" -ge 100 ] && ok "nft 集合 pw2t_cn_nets 已灌入国内 CIDR：$COUNT 条" \
	|| bad "nft 集合元素数异常：$COUNT（期望 >=100）"

# 用户数据快照（清理后必须一致）
ORIG_TOKENS=$($CLI list 2>/dev/null | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
ORIG_BOUND=$($CLI list 2>/dev/null | jsonfilter -e '@.bound[*].mac' 2>/dev/null | wc -l)
ORIG_BOUND_LIST=$($CLI list 2>/dev/null | jsonfilter -e '@.bound[*].mac' 2>/dev/null | sort)
ORIG_NODES=$(grep -cE '^config nodes' /etc/config/passwall2 2>/dev/null)
ORIG_ACLS=$(grep -cE '^config acl_rule' /etc/config/passwall2 2>/dev/null)
ORIG_WRAPPERS=$(grep -cE "^config nodes 'pw2cn_" /etc/config/passwall2 2>/dev/null)
note "用户数据：token=$ORIG_TOKENS bound=$ORIG_BOUND nodes=$ORIG_NODES acl=$ORIG_ACLS wrapper=$ORIG_WRAPPERS"
[ "$ORIG_BOUND" -ge 1 ] && ok "存在用户已绑定设备（验证真实场景）" || warn "没有用户已绑定设备（仅验证临时设备场景）"
cp -p /etc/pw2token/state.json /tmp/icmp_cn_test_state.bak 2>/dev/null || true

# 上游基线（路由器本机不经 ACL/本规则，用于证明国内 ping 目标本身可达）
note "路由器本机 ICMP 基线（不受本规则影响）："
ROUTER_CN_PING_OK=0
ROUTER_FOREIGN_PING_OK=0
for ip in $CN_PING_IPS $FOREIGN_PING_IPS; do
	if ping -c2 -W2 "$ip" >/dev/null 2>&1; then
		note "  ping $ip -> 通"
		ROUTER_CN_PING_OK=$((ROUTER_CN_PING_OK + 1))
	else
		note "  ping $ip -> 不通"
	fi
done
[ "$ROUTER_CN_PING_OK" -ge 2 ] && ok "路由器本机可 ping 国内目标（上游 ICMP 可用，基线有效）" \
	|| warn "路由器本机 ping 国内目标多数失败（上游可能限制 ICMP），恢复测试将降级为 WARN"
for ip in $FOREIGN_PING_IPS; do
	ping_ok "$ip" 2 2 && ROUTER_FOREIGN_PING_OK=$((ROUTER_FOREIGN_PING_OK + 1))
done

# 虚拟设备 IP 冲突检查：先清理本脚本历史遗留的邻居缓存（上一轮测试会留下 STALE/FAILED
# 条目，直接 grep 会误判），再用 ping 判断真实占用；冲突则换备用 IP。
IP_OK=0
for cand in "$IP" 192.168.1.250 192.168.1.251; do
	ip neigh del "$cand" dev br-lan 2>/dev/null
	if ping -c1 -W1 "$cand" >/dev/null 2>&1; then
		note "IP $cand 已被占用，尝试下一个"
		continue
	fi
	IP=$cand
	IP_OK=1
	break
done
if [ "$IP_OK" != "1" ]; then
	bad "找不到空闲 IP 创建虚拟手机"; exit 1
fi
note "虚拟手机使用 IP=$IP"

# ---------------------------------------------------------------- 1. 虚拟手机
sec "1. 创建虚拟手机 (netns + veth, MAC=$MAC IP=$IP)"
ip netns del "$NS" 2>/dev/null; ip link del "$V0" 2>/dev/null
ip netns add "$NS" || { bad "netns 创建失败"; exit 1; }
mkdir -p "/etc/netns/$NS"
echo "nameserver $LAN" > "/etc/netns/$NS/resolv.conf"
ip link add "$V0" type veth peer name "$V1" || { bad "veth 创建失败"; exit 1; }
ip link set "$V0" master br-lan; ip link set "$V0" up
ip link set "$V1" netns "$NS"
ns ip link set lo up
ns ip link set "$V1" address "$MAC"
ns ip link set "$V1" up
ns ip addr add "$IP/24" dev "$V1"
ns ip route add default via "$LAN"
sleep 2
ns ip addr show "$V1" 2>/dev/null | grep -q "$IP" && ok "虚拟手机已接入 LAN ($IP / $MAC)" || bad "虚拟手机网络配置失败"
ns ping -c1 -W2 "$LAN" >/dev/null 2>&1 && ok "虚拟手机可以 ping 通网关" || bad "虚拟手机 ping 网关失败"

# ---------------------------------------------------------------- 2. 临时口令 + 门户绑定
sec "2. 创建临时口令并通过门户 CGI 绑定（真实节点）"
NODE_ID=""
FIRST_SEC=$(grep -E "^config acl_rule" /etc/config/passwall2 2>/dev/null | sed "s/.*'\(.*\)'/\1/" | head -1)
if [ -n "$FIRST_SEC" ]; then
	NODE_VAL=$(uci -q get "passwall2.$FIRST_SEC.node")
	case "$NODE_VAL" in
		pw2cn_*) NODE_ID=${NODE_VAL#pw2cn_} ;;
		_direct|"") : ;;
		*) NODE_ID=$NODE_VAL ;;
	esac
fi
[ -n "$NODE_ID" ] || NODE_ID=$($CLI nodes 2>/dev/null | jsonfilter -e '@.nodes[*].id' 2>/dev/null | grep -v '^_' | head -1)
[ -n "$NODE_ID" ] && ok "测试用真实节点: $NODE_ID" || { bad "找不到可用真实节点"; exit 1; }
WRAP="pw2cn_$NODE_ID"

OUT=$($CLI create "$NODE_ID" 1 0 2>/dev/null)
CODE=$(echo "$OUT" | jsonfilter -e '@.tokens[0].code' 2>/dev/null)
TEMP_TOKEN_ID=$(echo "$OUT" | jsonfilter -e '@.tokens[0].id' 2>/dev/null)
if [ -n "$CODE" ] && [ -n "$TEMP_TOKEN_ID" ]; then
	ok "临时口令已创建 (id=$TEMP_TOKEN_ID node=$NODE_ID)"
else
	bad "临时口令创建失败: $OUT"; exit 1
fi
TEMP_SECTION="pw2t_$TEMP_TOKEN_ID"

BIND=$(ns curl -s -m 40 -X POST -d "token=$CODE" "http://$LAN/cgi-bin/pw2token?action=bind" 2>/dev/null)
echo "$BIND" | grep -q '"ok":true' && ok "门户绑定接口返回成功" || { bad "门户绑定失败: $BIND"; exit 1; }
echo "$BIND" | grep -q "\"mac\":\"$MAC\"" && ok "门户识别到虚拟手机 MAC" || warn "绑定响应中未见到测试 MAC"

note "等待 PassWall2 应用 ACL、重启核心并重建 nft（最多 120 秒）..."
if wait_pw2_ready "$WRAP"; then
	ok "PassWall2 已接管虚拟设备（ACL=$WRAP、核心与 nft 就绪）"
else
	bad "等待超时：ACL 节点=$(uci -q get "passwall2.$TEMP_SECTION.node")，期望 $WRAP"
	exit 1
fi

# 等 daemon 把 MAC 同步进 pw2t_bound_macs（3 秒循环），否则兜底规则不匹配
i=0
while [ $i -lt 30 ]; do
	nft list set inet fw4 pw2t_bound_macs 2>/dev/null | grep -qi "$MAC" && break
	sleep 1; i=$((i + 1))
done
nft list set inet fw4 pw2t_bound_macs 2>/dev/null | grep -qi "$MAC" \
	&& ok "nft 集合 pw2t_bound_macs 已包含测试 MAC（兜底规则生效对象）" \
	|| bad "测试 MAC 未进入 pw2t_bound_macs 集合，兜底规则不会命中"
TEMP_NODE=$(uci -q get "passwall2.$TEMP_SECTION.node")
[ "$TEMP_NODE" = "$WRAP" ] && ok "临时设备 ACL 节点 = $WRAP（国内阻断映射生效）" \
	|| bad "临时设备 ACL 节点=$TEMP_NODE，期望 $WRAP"

# ---------------------------------------------------------------- 3. 已绑定设备：国内 ICMP 必须失败
sec "3. 已绑定设备：国内 IPv4 ICMP 应被 nftables 兜底丢弃"
CNT_BEFORE=$(cn_rule_counter)
note "ICMP drop 规则计数器（前）: ${CNT_BEFORE:-?}"
CN_PING_TOTAL=0
for ip in $CN_PING_IPS; do
	CN_PING_TOTAL=$((CN_PING_TOTAL + 1))
	if ns ping -c1 -W2 "$ip" >/dev/null 2>&1; then
		bad "国内 ICMP 未被阻断: ping $ip 成功"
	else
		ok "国内 ICMP 已被阻断: ping $ip 失败（超时）"
	fi
done
for ip in $CN_PING_IPS_EXTRA; do
	CN_PING_TOTAL=$((CN_PING_TOTAL + 1))
	if ns ping -c1 -W2 "$ip" >/dev/null 2>&1; then
		bad "国内 ICMP 未被阻断: ping $ip 成功"
	else
		ok "国内 ICMP 失败: ping $ip（该 IP 本身不回 ICMP，仅作参考）"
	fi
done
CNT_AFTER=$(cn_rule_counter)
CNT_DELTA=0
if [ -n "$CNT_BEFORE" ] && [ -n "$CNT_AFTER" ]; then
	CNT_DELTA=$((CNT_AFTER - CNT_BEFORE))
fi
note "ICMP drop 规则计数器（后）: ${CNT_AFTER:-?}  delta=$CNT_DELTA"
if [ "$CNT_DELTA" -ge "$CN_PING_TOTAL" ]; then
	ok "nft 规则计数器增长 +$CNT_DELTA（>= 发出的 $CN_PING_TOTAL 个国内 echo 请求）—— 丢弃由 pw2t_cn_nets 规则完成"
else
	bad "nft 规则计数器仅 +$CNT_DELTA（期望 >= $CN_PING_TOTAL）—— 国内 ping 失败可能不是本规则导致"
fi

# ---------------------------------------------------------------- 4. 不误伤：国外 ICMP / 国外 HTTPS
sec "4. 不误伤：国外 ICMP 与国外 HTTPS 应正常"
FOREIGN_PING_OK=0
for ip in $FOREIGN_PING_IPS; do
	if ns ping -c2 -W3 "$ip" >/dev/null 2>&1; then
		FOREIGN_PING_OK=$((FOREIGN_PING_OK + 1))
		ok "国外 ICMP 正常（不误伤）: ping $ip 通"
	else
		warn "国外 ICMP 失败: ping $ip（可能是运营商/目标限制）"
	fi
done
[ "$FOREIGN_PING_OK" -ge 1 ] && ok "已绑定设备国外 ICMP 可用（对照通过，证明未误伤全部 ICMP）" \
	|| warn "国外 ICMP 均失败，改用国外 HTTPS 作为对照"
FOREIGN_HTTP_OK=0
for u in "$FOREIGN_URL" "$FOREIGN_URL2"; do
	code=$(ns curl -s -m 12 -o /dev/null -w '%{http_code}' "$u" 2>/dev/null)
	case "$code" in
		200|204) FOREIGN_HTTP_OK=$((FOREIGN_HTTP_OK + 1)); ok "国外 HTTPS 正常（经代理）: $u (code=$code)";;
		*) warn "国外测试点不可用: $u (code=$code)";;
	esac
done
[ "$FOREIGN_HTTP_OK" -ge 1 ] || bad "所有国外测试点均失败，无法证明「国外正常」"

# ---------------------------------------------------------------- 5. 原有国内阻断能力不回退
sec "5. 原有国内 TCP/HTTPS 阻断能力不回退"
# 注意：223.5.5.5 在 PassWall2 内置直连白名单（psw2_direct，ISP DNS），TCP 仍直连可达
# （http 返回 404）。这是 §8 已知边界，不计入回退；国内 TCP 回退检查用非白名单国内 IP。
for u in "http://39.156.66.10/" "https://www.baidu.com/" "http://www.qq.com/"; do
	code=$(ns curl -s -m 8 -o /dev/null -w '%{http_code}' "$u" 2>/dev/null)
	[ "$code" = "000" ] && ok "国内 TCP/HTTPS 仍被阻断: $u (code=000)" \
		|| bad "国内 TCP/HTTPS 恢复可访问: $u (code=$code)"
done
code=$(ns curl -s -m 8 -o /dev/null -w '%{http_code}' "http://223.5.5.5/" 2>/dev/null)
note "223.5.5.5 属 PassWall2 直连白名单（已知边界，TCP 可达 code=$code，ICMP 已被本规则阻断）"

# 路由器本机（未绑定路径）不受影响
ping_ok 223.5.5.5 2 2 && ok "路由器本机 ping 国内 IP 正常（未误伤非绑定路径）" \
	|| warn "路由器本机 ping 国内 IP 失败（可能上游限制 ICMP）"

# ---------------------------------------------------------------- 6. 开关测试
sec "6. 开关测试：cn_block=false 时国内 ICMP 恢复，再开启后重新阻断"
if [ "$SKIP_TOGGLE" = "1" ]; then
	warn "ICMP_CN_SKIP_TOGGLE=1，跳过开关恢复测试"
else
	note "关闭 cn_block（会重启 PassWall2，约 10~20 秒）..."
	set_cn_block 0
	sync_cnlist >/dev/null 2>&1
	i=0
	while [ $i -lt 90 ]; do
		cnt=$(set_count)
		node_now=$(uci -q get "passwall2.$TEMP_SECTION.node")
		[ "${cnt:-1}" = "0" ] && [ "$node_now" = "$NODE_ID" ] && break
		sleep 1; i=$((i + 1))
	done
	cnt=$(set_count)
	[ "${cnt:-1}" = "0" ] && ok "cn_block=false：nft 集合已清空（$cnt 条）" \
		|| bad "cn_block=false 后集合仍有 $cnt 条"
	if wait_pw2_ready "$NODE_ID"; then
		ok "PassWall2 已切换到真实节点（国内阻断关闭）"
	else
		warn "等待 PassWall2 切换真实节点超时（继续尝试 ping 验证）"
	fi
	RECOVER_OK=0
	for ip in $CN_PING_IPS; do
		ns ping -c1 -W2 "$ip" >/dev/null 2>&1 && RECOVER_OK=$((RECOVER_OK + 1))
	done
	if [ "$RECOVER_OK" -ge 1 ]; then
		ok "cn_block=false 时国内 ICMP 恢复（$RECOVER_OK/3 个目标可 ping）—— 证明目标基线可达、失败由规则导致"
	else
		warn "cn_block=false 时国内 ICMP 仍不通（上游限制 ICMP）—— 以规则计数器为证"
	fi

	note "重新开启 cn_block（恢复用户原设置，会重启 PassWall2）..."
	set_cn_block 1
	sync_cnlist >/dev/null 2>&1
	i=0
	while [ $i -lt 90 ]; do
		cnt=$(set_count)
		node_now=$(uci -q get "passwall2.$TEMP_SECTION.node")
		[ "${cnt:-0}" -ge 100 ] && [ "$node_now" = "$WRAP" ] && break
		sleep 2; i=$((i + 2))
		sync_cnlist >/dev/null 2>&1
	done
	cnt=$(set_count)
	[ "${cnt:-0}" -ge 100 ] && ok "cn_block=true：nft 集合已重新灌入（$cnt 条）" \
		|| bad "重新开启后集合未灌入（$cnt 条）"
	if wait_pw2_ready "$WRAP"; then
		ok "PassWall2 已切回 wrapper（国内阻断重新开启）"
	else
		warn "等待 PassWall2 切回 wrapper 超时"
	fi
	CNT_B2=$(cn_rule_counter)
	REBLOCK_OK=1
	for ip in $CN_PING_IPS; do
		if ns ping -c1 -W2 "$ip" >/dev/null 2>&1; then
			REBLOCK_OK=0
			bad "重新开启后国内 ICMP 仍可通: ping $ip"
		fi
	done
	CNT_A2=$(cn_rule_counter)
	if [ "$REBLOCK_OK" = "1" ] && [ -n "$CNT_B2" ] && [ -n "$CNT_A2" ] && [ "$((CNT_A2 - CNT_B2))" -ge 3 ]; then
		ok "重新开启后国内 ICMP 再次被阻断（计数器 +$((CNT_A2 - CNT_B2))）"
	elif [ "$REBLOCK_OK" = "1" ]; then
		warn "重新开启后 ping 已失败，但计数器异常（$CNT_B2 -> $CNT_A2）"
	fi
fi

# ---------------------------------------------------------------- 7. 清理与数据校验
sec "7. 清理临时数据并校验用户数据完好"
$CLI delete-token "$TEMP_TOKEN_ID" >/dev/null 2>&1
ip netns del "$NS" 2>/dev/null
ip link del "$V0" 2>/dev/null
rm -rf "/etc/netns/$NS"
if [ -z "$(uci -q get "passwall2.$TEMP_SECTION.node")" ]; then
	ok "临时口令 ACL 段已删除"
else
	warn "临时 ACL 段仍在（清理可能延迟，后台会继续清理）"
fi
# 等 PassWall2 应用清理完毕（删除临时 ACL 段会触发核心重启；必须等重启完成再做服务检查）
note "等待 PassWall2 应用清理并重启完成（最多 120 秒）..."
# 先等几秒：delete-token 的 apply 是同步的，但 PassWall2 重启是延迟异步触发，
# 立刻检查会误判为「已就绪」，必须等重启真正开始再等它结束。
sleep 6
i=0
while [ $i -lt 120 ]; do
	ACLS=$(grep -cE '^config acl_rule' /etc/config/passwall2 2>/dev/null)
	CORES=$(busybox pgrep -f '/tmp/etc/passwall2/bin/sing-box' 2>/dev/null | wc -l)
	JSONS=$(ls /tmp/etc/passwall2/acl/pw2t_*.json 2>/dev/null | wc -l)
	NFT_MAC=$(nft list table inet passwall2 2>/dev/null | grep -c 'ether saddr')
	TMP_JSON=0
	[ -f "/tmp/etc/passwall2/acl/$TEMP_SECTION.json" ] && TMP_JSON=1
	if [ "${CORES:-0}" -ge "${ACLS:-1}" ] && [ "${JSONS:-0}" -ge "${ACLS:-1}" ] \
		&& [ "${NFT_MAC:-0}" -ge "${ACLS:-1}" ] && [ "$TMP_JSON" = "0" ]; then
		break
	fi
	sleep 2; i=$((i + 2))
done
sleep 2
note "清理后：ACL=$ACLS 核心=$CORES 实例json=$JSONS nft规则=$NFT_MAC"
LEFT=0
for secname in $(grep -E "^config acl_rule" /etc/config/passwall2 2>/dev/null | sed "s/.*'\(.*\)'/\1/"); do
	n=$(uci -q get "passwall2.$secname.node")
	case "$n" in pw2cn_*) : ;; *) LEFT=$((LEFT + 1)) ;; esac
done
[ "$LEFT" = "0" ] && ok "清理后所有已绑定设备仍为 wrapper 节点（国内阻断保持生效）" \
	|| bad "清理后有 $LEFT 个绑定设备不是 wrapper"
if [ "${CORES:-0}" -ge "${ACLS:-1}" ] && [ "${ACLS:-0}" -ge 3 ]; then
	ok "PassWall2 清理后核心实例已全部恢复（$CORES/$ACLS）"
else
	bad "PassWall2 核心实例未恢复（$CORES/$ACLS）"
fi

# 确保 cn 集合仍生效（用户默认 cn_block=true；若原本关闭则集合应为空）
CUR_CN=$(state_cn_block)
if [ "$CUR_CN" = "true" ]; then
	sh "$CNLIST" sync >/dev/null 2>&1
	cnt=$(set_count)
	[ "${cnt:-0}" -ge 100 ] && ok "测试结束：ICMP 国内阻断保持生效（集合 $cnt 条）" \
		|| bad "测试结束：集合元素异常（$cnt 条）"
	[ "$ORIG_CN_BLOCK" = "true" ] || bad "测试结束：cn_block 未恢复原值 true"
else
	[ "$ORIG_CN_BLOCK" = "false" ] && ok "测试结束：cn_block 恢复为用户原值 false（集合 $(set_count) 条）" \
		|| bad "测试结束：cn_block=$CUR_CN，未恢复 true"
fi
nft list chain inet fw4 pw2t_pre 2>/dev/null | grep -q 'pw2t_cn_nets' \
	&& ok "pw2t_pre 链中 ICMP 国内阻断规则保留" || bad "ICMP 国内阻断规则丢失"

# 用户数据完整性
CUR_TOKENS=$($CLI list 2>/dev/null | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
CUR_BOUND=$($CLI list 2>/dev/null | jsonfilter -e '@.bound[*].mac' 2>/dev/null | wc -l)
CUR_BOUND_LIST=$($CLI list 2>/dev/null | jsonfilter -e '@.bound[*].mac' 2>/dev/null | sort)
CUR_NODES=$(grep -cE '^config nodes' /etc/config/passwall2 2>/dev/null)
CUR_ACLS=$(grep -cE '^config acl_rule' /etc/config/passwall2 2>/dev/null)
CUR_WRAPPERS=$(grep -cE "^config nodes 'pw2cn_" /etc/config/passwall2 2>/dev/null)
[ "$CUR_TOKENS" = "$ORIG_TOKENS" ] && ok "口令总数不变：$ORIG_TOKENS" \
	|| bad "口令总数变化：$ORIG_TOKENS -> $CUR_TOKENS"
[ "$CUR_BOUND" = "$ORIG_BOUND" ] && ok "绑定设备数不变：$ORIG_BOUND" \
	|| bad "绑定设备数变化：$ORIG_BOUND -> $CUR_BOUND"
[ "$CUR_BOUND_LIST" = "$ORIG_BOUND_LIST" ] && ok "绑定 MAC 列表与测试前完全一致" \
	|| warn "绑定 MAC 列表有变化（可能有用户并发换绑）"
[ "$CUR_NODES" = "$ORIG_NODES" ] && ok "PassWall2 节点数不变：$ORIG_NODES" \
	|| bad "PassWall2 节点数变化：$ORIG_NODES -> $CUR_NODES"
[ "$CUR_ACLS" = "$ORIG_ACLS" ] && ok "PassWall2 ACL 段数不变：$ORIG_ACLS" \
	|| bad "PassWall2 ACL 段数变化：$ORIG_ACLS -> $CUR_ACLS"
[ "$CUR_WRAPPERS" = "$ORIG_WRAPPERS" ] && ok "国内阻断 wrapper 数不变：$ORIG_WRAPPERS" \
	|| warn "wrapper 数变化：$ORIG_WRAPPERS -> $CUR_WRAPPERS"

# 服务与核心
busybox pgrep -f 'cnlist.sh loop' >/dev/null 2>&1 && ok "cnlist 同步循环进程运行中" \
	|| bad "cnlist 同步循环进程未运行"
busybox pgrep -f 'redirectd.lua' >/dev/null 2>&1 && ok "门户重定向服务运行中" \
	|| warn "门户重定向服务未运行"
busybox pgrep -f 'pw2token/daemon.sh' >/dev/null 2>&1 && ok "状态同步守护进程运行中" \
	|| warn "状态同步守护进程未运行"
busybox pgrep -f '/tmp/etc/passwall2/bin/sing-box' >/dev/null 2>&1 && ok "PassWall2 核心进程运行中" \
	|| bad "PassWall2 核心进程未运行"
$CLI status >/dev/null 2>&1 && ok "口令器 CLI 正常响应" || bad "口令器 CLI 异常"

echo
echo "=============================================="
echo "  PASS=$PASS  FAIL=$FAIL  WARN=$WARN"
RESULT=FAIL
[ "$FAIL" = "0" ] && RESULT=OK
printf '{"time":"%s","pass":%d,"fail":%d,"warn":%d,"result":"%s","cn_set_count":%d,"cn_drop_counter_delta":%d}\n' \
	"$(date '+%Y-%m-%d %H:%M:%S')" "$PASS" "$FAIL" "$WARN" "$RESULT" "${cnt:-0}" "${CNT_DELTA:-0}" > "$TMPJSON"
if [ "$RESULT" = "OK" ]; then
	echo "  RESULT=OK  （已绑定设备国内 ICMP 被阻断，国外正常，开关可逆，用户数据完好）"
else
	echo "  RESULT=FAIL"
fi
echo "  结果文件: $TMPJSON"
echo "=============================================="

[ "$RESULT" = "OK" ] && exit 0 || exit 1
