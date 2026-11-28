#!/bin/sh
# PassWall2 口令器 —— 可选「阻断 WebRTC/STUN 泄漏」真机测试
#
# 在测试路由器上以 root 运行（先部署最新文件）：
#   sh /tmp/pw2token-install/tests/webrtc_block_test.sh
# 留证：
#   sh /tmp/pw2token-install/tests/webrtc_block_test.sh 2>&1 | tee /tmp/webrtc_block_test.out
#
# 测试内容（settings.block_webrtc，默认关闭）：
#   0. 前置检查 / 用户数据快照（token、绑定、授权、ACL、cn 集合）
#   1. 创建 netns + veth 虚拟手机（MAC 02:aa:bb:cc:dd:c7，LAN 内空闲 IP）
#   2. 关闭状态（默认）：nft 集合 pw2t_webrtc_ports 为空；规则存在但计数器不增长；
#      虚拟手机发 UDP 3478/5349 可被路由器本机 UDP 监听收到（不丢包）；UDP 53 DNS 正常
#   3. 开启：集合灌入 3478-3480/5349/19302-19303；规则位置正确
#      （allow_macs return 之后、bound_macs return 之前）；UDP 3478/5349 被 drop
#      （监听收不到 + nft 计数器增长）；UDP 53 不受影响
#   4. fw4 restart 后持久性：规则仍在、集合由守护进程在数秒内重新灌入、丢包仍生效
#   5. 已绑定设备路径（可选，WEBRTC_SKIP_BOUND=1 跳过）：
#      临时口令经门户 CGI 绑定虚拟 MAC -> 已绑定设备 UDP 3478 同样被丢弃 -> 清理临时口令
#   6. 关闭后恢复：集合清空、UDP 3478/5349 恢复可达
#   7. 现有功能回归：口令/绑定/授权/ACL/门户/cn 集合未受影响
#
# 说明：
#   - 本测试会短暂重启 fw4（不会重启 PassWall2，除第 5 节临时绑定/解绑会触发
#     PassWall2 异步重启）；结束后恢复原开关值与用户数据。
#   - 不修改/删除任何已有口令与绑定；第 5 节创建的口令在结束时删除。
#   - 结果：屏幕 PASS/FAIL 汇总；退出码 0=全部通过。
# 可选环境变量：
#   WEBRTC_SKIP_BOUND=1   跳过「已绑定设备路径」测试（少两次 PassWall2 重启）
#   WEBRTC_SKIP_FW4=1     跳过 fw4 restart 持久性测试

CLI="lua /usr/share/pw2token/cli.lua"
CNLIST=/usr/share/pw2token/cnlist.sh
SET=pw2t_webrtc_ports
CHAIN=pw2t_pre
NS=pw2webrtc
V0=pw2webv0
V1=pw2webv1
MAC=02:aa:bb:cc:dd:c7
TMP=/tmp/pw2t_webrtc_test
SKIP_BOUND=${WEBRTC_SKIP_BOUND:-0}
SKIP_FW4=${WEBRTC_SKIP_FW4:-0}

PASS=0; FAIL=0; WARN=0
ok()   { PASS=$((PASS+1)); echo "  [PASS] $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  [FAIL] $*"; }
warn() { WARN=$((WARN+1)); echo "  [WARN] $*"; }
note() { echo "  ---- $*"; }
sec()  { echo; echo "== $* =="; }
ns()   { ip netns exec "$NS" "$@"; }

CLEANED=0
LISTENER_PIDS=""
TEMP_TOKEN_ID=""
TEMP_TOKEN_CODE=""
ORIG_BLOCK=""
ORIG_TOKEN_TOTAL=""; ORIG_TOKEN_BOUND=""; ORIG_BOUND_HASH=""
ORIG_LICENSE_ACTIVE=""; ORIG_ACL_RULES=""; ORIG_CN_COUNT=""; ORIG_CN_BLOCK=""
ORIG_PORTAL_ENABLED=""; ORIG_BOUND_SET_COUNT=""
LAN_IF=""; LAN_IP=""; LAN_CIDR=""; TEST_IP=""; HAVE_V6=0

# ---------------------------------------------------------------- 工具函数
status_json() { $CLI status 2>/dev/null; }
status_field() { status_json | jsonfilter -e "$1" 2>/dev/null; }
list_json() { $CLI list 2>/dev/null; }
list_field() { list_json | jsonfilter -e "$1" 2>/dev/null; }
saved_block() { list_field '@.settings.block_webrtc'; }

set_block_webrtc() { # $1: 1/0
	$CLI set-block-webrtc "$1" >/dev/null 2>&1
}

set_raw() { nft list set inet fw4 "$SET" 2>/dev/null; }
set_exists() { nft list set inet fw4 "$SET" >/dev/null 2>&1; }
set_is_empty() {
	set_raw | grep -q 'elements' && return 1
	return 0
}
set_elements_text() {
	set_raw | tr '\n\t' '  ' | sed -n 's/.*elements = {[[:space:]]*\([^}]*\)}.*/\1/p' | tr -s ' '
}
port_member() { # $1: udp port
	nft get element inet fw4 "$SET" "{ $1 }" >/dev/null 2>&1
}
rule_line() { nft list chain inet fw4 "$CHAIN" 2>/dev/null | grep 'pw2t_webrtc_ports' | head -1; }
rule_counter() {
	rule_line | sed -n 's/.*counter packets \([0-9][0-9]*\) bytes.*/\1/p'
}
handle_of() { # $1: grep pattern -> handle number
	nft -a list chain inet fw4 "$CHAIN" 2>/dev/null | grep "$1" | head -1 \
		| sed -n 's/.*# handle \([0-9][0-9]*\)$/\1/p'
}
wait_rule() {
	i=0
	while [ $i -lt 15 ]; do
		[ -n "$(rule_line)" ] && return 0
		sleep 1; i=$((i + 1))
	done
	return 1
}
wait_set_populated() {
	i=0
	while [ $i -lt 20 ]; do
		if set_exists && ! set_is_empty; then return 0; fi
		sleep 1; i=$((i + 1))
	done
	return 1
}
wait_set_empty() {
	i=0
	while [ $i -lt 20 ]; do
		if set_exists && set_is_empty; then return 0; fi
		sleep 1; i=$((i + 1))
	done
	return 1
}
wait_bound_set_has() { # $1: mac  等待 pw2t_bound_macs 包含 MAC
	i=0
	while [ $i -lt 20 ]; do
		nft list set inet fw4 pw2t_bound_macs 2>/dev/null | grep -qi "$1" && return 0
		sleep 1; i=$((i + 1))
	done
	return 1
}
wait_bound_set_lacks() { # $1: mac
	i=0
	while [ $i -lt 20 ]; do
		nft list set inet fw4 pw2t_bound_macs 2>/dev/null | grep -qi "$1" || return 0
		sleep 1; i=$((i + 1))
	done
	return 1
}
cn_set_count() {
	nft -j list set inet fw4 pw2t_cn_nets 2>/dev/null \
		| jsonfilter -e '@.nftables[*].set.elem[*]' 2>/dev/null | grep -c . 2>/dev/null || true
}
bound_set_count() {
	nft -j list set inet fw4 pw2t_bound_macs 2>/dev/null \
		| jsonfilter -e '@.nftables[*].set.elem[*]' 2>/dev/null | grep -c . 2>/dev/null || true
}
bound_macs_hash() {
	list_json | jsonfilter -e '@.bound[*].mac' 2>/dev/null | sort | md5sum | awk '{print $1}'
}
jsonfile_ok() { printf '%s' "$1" | grep -q '"ok":true'; }

# UDP 监听 / 发送 / DNS 探针（nixio 实现；无需额外安装软件）
write_helpers() {
	mkdir -p "$TMP"
	cat > "$TMP/udp_listen.lua" <<'LUA'
-- 阻塞式 UDP 监听：lua udp_listen.lua <port> <outfile>（由 shell 在测试结束后 kill）
local nixio = require "nixio"
local port = tonumber(arg[1])
local out = arg[2]
local s = assert(nixio.socket("inet", "dgram"))
s:setsockopt("socket", "reuseaddr", 1)
assert(s:bind("0.0.0.0", port))
local fd = assert(io.open(out, "w"))
fd:write("LISTENING " .. tostring(port) .. "\n")
fd:flush()
local n = 0
while true do
	local data, host, p = s:recvfrom(2048)
	if data then
		n = n + 1
		fd:write(string.format("RECV %d from %s:%s len=%d\n", n, tostring(host), tostring(p), #data))
		fd:flush()
	end
end
LUA
	cat > "$TMP/udp_send.lua" <<'LUA'
-- UDP 发送：lua udp_send.lua <host> <port> <count>
local nixio = require "nixio"
local host, port = arg[1], tonumber(arg[2])
local count = tonumber(arg[3] or "3")
local s = assert(nixio.socket("inet", "dgram"))
local sent = 0
for i = 1, count do
	local n = s:sendto("PW2T-WEBRTC-PROBE#" .. i, host, port)
	if n then sent = sent + 1 end
end
s:close()
print("SENT " .. sent .. " -> " .. host .. ":" .. port)
LUA
	cat > "$TMP/udp_send6.lua" <<'LUA'
-- IPv6 UDP 发送：lua udp_send6.lua <host> <port> <count>
local nixio = require "nixio"
local host, port = arg[1], tonumber(arg[2])
local count = tonumber(arg[3] or "3")
local s = assert(nixio.socket("inet6", "dgram"))
local sent = 0
for i = 1, count do
	local n = s:sendto("PW2T-WEBRTC-V6PROBE#" .. i, host, port)
	if n then sent = sent + 1 end
end
s:close()
print("SENT6 " .. sent .. " -> [" .. host .. "]:" .. port)
LUA
	cat > "$TMP/dns_probe.lua" <<'LUA'
-- UDP 53 DNS 探针：向指定服务器发 A 查询并阻塞等待响应（收到任意 DNS 响应即证明 UDP 53 可达）
-- lua dns_probe.lua <server>；外部用 timeout 6 包裹，超时视为不可达
local nixio = require "nixio"
local server = arg[1]
local s = assert(nixio.socket("inet", "dgram"))
-- DNS header: id=0x1234, flags=0x0100(标准查询), qd=1
local q = string.char(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
for label in ("openwrt.org"):gmatch("[^.]+") do q = q .. string.char(#label) .. label end
q = q .. "\0" .. string.char(0x00, 0x01) .. string.char(0x00, 0x01)
if not s:sendto(q, server, 53) then
	print("DNS_SEND_FAIL")
	os.exit(2)
end
local data, host = s:recvfrom(2048)
if data and #data >= 12 and data:byte(1) == 0x12 and data:byte(2) == 0x34 then
	-- QR=1 表示响应报文
	local qr = math.floor(data:byte(3) / 128)
	print("DNS_RESPONSE len=" .. #data .. " qr=" .. qr .. " from=" .. tostring(host))
	s:close()
	os.exit(0)
end
print("DNS_BAD_PACKET")
s:close()
os.exit(1)
LUA
}

listener_start() { # $1=port $2=outfile
	rm -f "$2"
	lua "$TMP/udp_listen.lua" "$1" "$2" 8 >/dev/null 2>&1 &
	LISTENER_PIDS="$LISTENER_PIDS $!"
	i=0
	while [ $i -lt 10 ]; do
		grep -q LISTENING "$2" 2>/dev/null && return 0
		sleep 1; i=$((i + 1))
	done
	return 1
}
listener_stop() {
	for p in $LISTENER_PIDS; do kill "$p" 2>/dev/null; done
	LISTENER_PIDS=""
	sleep 1
}
listener_count() { # $1=outfile
	grep -c '^RECV' "$1" 2>/dev/null || true
}

send_stun() { # $1=count -> 向路由器本机 3478/5349 各发 $1 个 UDP
	ns lua "$TMP/udp_send.lua" "$LAN_IP" 3478 "$1" 2>/dev/null | sed 's/^/    /'
	ns lua "$TMP/udp_send.lua" "$LAN_IP" 5349 "$1" 2>/dev/null | sed 's/^/    /'
	sleep 1
}

# IPv6 覆盖检查：目的地址取链路本地网段外的任意 v6 地址 + 静态邻居（MAC=br-lan 自身），
# 使报文必然进入本机 prerouting（iifname=LAN 接口）从而命中真实 nft 规则；
# 不需要路由器/上游真实具备 IPv6 出网能力。
send_v6() { # $1=count $2=port
	ns lua "$TMP/udp_send6.lua" fd00:16::99 "$2" "$1" >/dev/null 2>&1
	sleep 1
}

dns_probe_once() {
	# 收不到响应时阻塞在 recvfrom，用 timeout 6 兜底（rc=124 表示不可达）
	ns timeout 6 lua "$TMP/dns_probe.lua" "$LAN_IP" 2>/dev/null
}

dns_probe() {
	# UDP 53 时延/丢包在真实路由器上偶发（dnsmasq 忙碌、上游抖动），重试至多 3 次；
	# 若被 nft 规则误伤则 3 次都会超时 —— 仍然能捕获真实的 DNS 回归。
	i=1
	while [ "$i" -le 3 ]; do
		OUT=$(dns_probe_once)
		if printf '%s' "$OUT" | grep -q '^DNS_RESPONSE'; then
			if [ "$i" -gt 1 ]; then
				echo "$OUT (第 $i 次尝试成功)"
			else
				echo "$OUT"
			fi
			return 0
		fi
		sleep 1
		i=$((i + 1))
	done
	echo "DNS_TIMEOUT_AFTER_3_TRIES"
	return 1
}

# ---------------------------------------------------------------- 清理
cleanup() {
	[ "$CLEANED" = "1" ] && return 0
	CLEANED=1
	echo
	echo "== 清理 =="
	listener_stop
	[ -n "$TEMP_TOKEN_ID" ] && $CLI delete-token "$TEMP_TOKEN_ID" >/dev/null 2>&1
	ip netns del "$NS" 2>/dev/null
	ip link del "$V0" 2>/dev/null
	rm -rf "/etc/netns/$NS" 2>/dev/null

	# 恢复测试前的开关值
	CUR_SAVED=$(saved_block)
	if [ -n "$ORIG_BLOCK" ] && [ "$CUR_SAVED" != "$ORIG_BLOCK" ]; then
		note "恢复 settings.block_webrtc=$ORIG_BLOCK（测试期间被修改）"
		if [ "$ORIG_BLOCK" = "true" ]; then set_block_webrtc 1; else set_block_webrtc 0; fi
	fi

	# 用户数据完整性兜底：口令/绑定数量不一致时从测试前备份恢复 state.json
	CUR_TOKENS=$(list_json | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
	CUR_BOUND=$(list_json | jsonfilter -e '@.bound[*].mac' 2>/dev/null | wc -l)
	if [ -f "$TMP/state.before.json" ]; then
		if [ "$CUR_TOKENS" != "$ORIG_TOKEN_TOTAL" ] || [ "$CUR_BOUND" != "$ORIG_TOKEN_BOUND" ]; then
			warn "口令/绑定数量与测试前不一致（token $CUR_TOKENS/$ORIG_TOKEN_TOTAL bound $CUR_BOUND/$ORIG_TOKEN_BOUND），从备份恢复 state.json"
			cp -f "$TMP/state.before.json" /etc/pw2token/state.json
			$CLI apply >/dev/null 2>&1
		else
			note "用户数据完好：口令 $CUR_TOKENS 个、绑定 $CUR_BOUND 台（与测试前一致）"
		fi
	fi
	rm -f "$TMP/udp_listen.lua" "$TMP/udp_send.lua" "$TMP/udp_send6.lua" "$TMP/dns_probe.lua" 2>/dev/null
	rm -f "$TMP"/*.pid 2>/dev/null
	if [ "$FAIL" = "0" ]; then
		note "结果留证文件：$TMP/result.txt"
	else
		note "结果留证文件：$TMP/result.txt（存在失败项）"
	fi
	echo "已清理 netns/veth、临时口令与测试脚本；开关恢复为 ${ORIG_BLOCK:-false}"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# ---------------------------------------------------------------- 0. 前置
echo "=============================================="
echo " WebRTC/STUN 泄漏阻断测试  $(date '+%Y-%m-%d %H:%M:%S')"
echo " 集合: inet fw4 $SET   规则: inet fw4 $CHAIN"
echo "=============================================="
sec "0. 前置检查与用户数据快照"

[ "$(id -u)" = "0" ] && ok "以 root 运行" || { bad "需要 root"; exit 1; }
LAN_IF=$(uci -q get network.lan.device || true)
[ -n "$LAN_IF" ] || LAN_IF=$(uci -q get network.lan.ifname || true)
[ -n "$LAN_IF" ] || LAN_IF=br-lan
LAN_CIDR=$(ip -4 addr show "$LAN_IF" 2>/dev/null | awk '/inet /{print $2; exit}')
LAN_IP=${LAN_CIDR%%/*}
[ -n "$LAN_IP" ] && ok "LAN 接口 $LAN_IF，网关 $LAN_IP（$LAN_CIDR）" || { bad "无法获取 LAN 网段"; exit 1; }
ip link show "$LAN_IF" >/dev/null 2>&1 && ok "LAN 接口存在" || bad "LAN 接口 $LAN_IF 不存在（虚拟手机无法接入）"

nft list chain inet fw4 "$CHAIN" >/dev/null 2>&1 \
	&& ok "nft 链 inet fw4 $CHAIN 已加载" || { bad "nft 链 $CHAIN 缺失（/etc/nftables.d/99-pw2token.nft 未加载）"; exit 1; }
nft list set inet fw4 "$SET" >/dev/null 2>&1 \
	&& ok "nft 集合 inet fw4 $SET 已声明" || { bad "nft 集合 $SET 缺失（新版本 nft 文件未部署）"; exit 1; }
RL=$(rule_line)
[ -n "$RL" ] && ok "WebRTC/STUN 丢弃规则存在" || bad "pw2t_pre 中未找到引用 pw2t_webrtc_ports 的规则"
[ -n "$RL" ] && note "规则: $(echo "$RL" | sed 's/^[ \t]*//' | cut -c1-190)"

# 规则位置：allow_macs return 之后、bound_macs return 之前
ALLOW_H=$(handle_of 'ether saddr @pw2t_allow_macs return')
RULE_H=$(handle_of 'pw2t_webrtc_ports')
BOUND_H=$(handle_of 'ether saddr @pw2t_bound_macs return')
note "规则 handle：allow=$ALLOW_H webrtc=$RULE_H bound_return=$BOUND_H"
if [ -n "$ALLOW_H" ] && [ -n "$RULE_H" ] && [ -n "$BOUND_H" ] \
	&& [ "$ALLOW_H" -lt "$RULE_H" ] && [ "$RULE_H" -lt "$BOUND_H" ]; then
	ok "规则位置正确：白名单放行($ALLOW_H) < WebRTC drop($RULE_H) < 已绑定放行($BOUND_H)"
else
	bad "规则位置异常（期望 allow < webrtc < bound，实际 $ALLOW_H/$RULE_H/$BOUND_H）"
fi
printf '%s\n' "$RL" | grep -q 'nfproto' \
	&& bad "规则限定了 nfproto（只会覆盖单一 IP 协议族）" \
	|| ok "规则未限定 nfproto（inet 表中 udp dport 同时匹配 IPv4/IPv6）"

ORIG_LICENSE_ACTIVE=$(status_field '@.licensed')
[ "$ORIG_LICENSE_ACTIVE" = "true" ] && ok "授权有效（licensed=true）" \
	|| warn "当前未授权（licensed=$ORIG_LICENSE_ACTIVE）：未授权时本功能强制关闭，测试结果可能不符合预期"
ORIG_TOKEN_TOTAL=$(list_json | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
ORIG_TOKEN_BOUND=$(list_json | jsonfilter -e '@.bound[*].mac' 2>/dev/null | wc -l)
ORIG_BOUND_HASH=$(bound_macs_hash)
ORIG_ACL_RULES=$(status_field '@.acl_rules')
ORIG_CN_BLOCK=$(status_field '@.cn_block')
ORIG_CN_COUNT=$(cn_set_count)
ORIG_PORTAL_ENABLED=$(status_field '@.enabled')
ORIG_BOUND_SET_COUNT=$(bound_set_count)
ORIG_BLOCK=$(saved_block)
[ -n "$ORIG_BLOCK" ] || ORIG_BLOCK=false
note "用户数据：口令=$ORIG_TOKEN_TOTAL 绑定=$ORIG_TOKEN_BOUND ACL规则=$ORIG_ACL_RULES 授权=$ORIG_LICENSE_ACTIVE"
note "测试前设置：block_webrtc=$ORIG_BLOCK cn_block=$ORIG_CN_BLOCK（cn 集合 $ORIG_CN_COUNT 条）"
cp -p /etc/pw2token/state.json "$TMP/state.before.json" 2>/dev/null || true
cp -p /etc/config/passwall2 "$TMP/passwall2.before" 2>/dev/null || true
write_helpers || { bad "无法写入测试辅助脚本到 $TMP"; exit 1; }

# ---------------------------------------------------------------- 1. 虚拟手机
sec "1. 创建虚拟手机（netns + veth 接入 $LAN_IF，MAC=$MAC）"
ip netns del "$NS" 2>/dev/null; ip link del "$V0" 2>/dev/null
IP_BASE=$(echo "$LAN_IP" | awk -F. '{print $1"."$2"."$3}')
TEST_IP=""
for cand in "$IP_BASE.240" "$IP_BASE.241" "$IP_BASE.242"; do
	ip neigh del "$cand" dev "$LAN_IF" 2>/dev/null
	grep -q " $cand " /tmp/dhcp.leases 2>/dev/null && { note "IP $cand 已在 DHCP 租约中，跳过"; continue; }
	ping -c1 -W1 "$cand" >/dev/null 2>&1 && { note "IP $cand 已被占用，跳过"; continue; }
	TEST_IP="$cand"; break
done
[ -n "$TEST_IP" ] || { bad "找不到空闲 IP 创建虚拟手机"; exit 1; }
note "虚拟手机使用 IP=$TEST_IP"
ip netns add "$NS" || { bad "netns 创建失败"; exit 1; }
mkdir -p "/etc/netns/$NS"
echo "nameserver $LAN_IP" > "/etc/netns/$NS/resolv.conf"
ip link add "$V0" type veth peer name "$V1" || { bad "veth 创建失败"; exit 1; }
ip link set "$V0" master "$LAN_IF"; ip link set "$V0" up
ip link set "$V1" netns "$NS"
ns ip link set lo up
ns ip link set "$V1" address "$MAC"
ns ip link set "$V1" up
ns ip addr add "$TEST_IP/24" dev "$V1"
ns ip route add default via "$LAN_IP"
sleep 2
ns ip addr show "$V1" 2>/dev/null | grep -q "$TEST_IP" && ok "虚拟手机已接入 LAN ($TEST_IP / $MAC)" || bad "虚拟手机网络配置失败"
ns ping -c1 -W2 "$LAN_IP" >/dev/null 2>&1 && ok "虚拟手机可以 ping 通网关" || { bad "虚拟手机 ping 网关失败"; exit 1; }
# IPv6 覆盖检查所需的最小双栈环境（不动路由器配置）：
#   给虚拟手机加一个链路外 v6 地址，并静态指定目的 MAC = LAN 接口自身，
#   报文会进入 br-lan 本机栈的 prerouting（iifname=LAN 接口），可命中真实 nft 规则。
BRMAC=$(cat "/sys/class/net/$LAN_IF/address" 2>/dev/null)
if [ -n "$BRMAC" ] && ns ip -6 addr add fd00:16::2/64 dev "$V1" 2>/dev/null; then
	ns ip -6 neigh add fd00:16::99 lladdr "$BRMAC" dev "$V1" nud permanent 2>/dev/null
	HAVE_V6=1
	ok "虚拟手机已配置 IPv6 测试地址（fd00:16::2/64，静态邻居指向 $LAN_IF）"
else
	warn "虚拟手机 IPv6 配置失败，跳过 IPv6 覆盖检查"
fi
page=$(ns curl -s -m 10 -o /dev/null -w '%{http_code}' "http://$LAN_IP/pw2token/" 2>/dev/null)
[ "$page" = "200" ] && ok "虚拟手机可访问门户页（HTTP $page）" || warn "门户页访问异常（HTTP $page）"

# ---------------------------------------------------------------- 2. 关闭状态（默认）
sec "2. 关闭状态（默认）：集合为空、规则不命中、UDP 不丢包"
if [ "$ORIG_BLOCK" = "true" ]; then
	warn "测试前 block_webrtc=true；先临时关闭以验证默认行为（结束会恢复）"
	set_block_webrtc 0
	wait_set_empty || warn "关闭后集合未在 20s 内清空"
fi
CUR=$(saved_block)
[ "$CUR" = "false" ] && ok "settings.block_webrtc=false（默认关闭）" || bad "默认值异常：block_webrtc=$CUR"
EFF=$(status_field '@.block_webrtc')
[ "$EFF" = "false" ] && ok "status.block_webrtc=false（有效状态关闭）" || bad "status.block_webrtc=$EFF（期望 false）"
set_exists && ok "集合 $SET 存在（由 nft 文件声明）" || bad "集合 $SET 不存在"
set_is_empty && ok "关闭时集合为空（$(set_raw | tr '\n\t' ' ' | cut -c1-100)…）" || bad "关闭时集合仍有元素：$(set_elements_text)"
CNT_OFF0=$(rule_counter)
note "nft 规则计数器（关闭，前）：${CNT_OFF0:-?}"
listener_start 3478 "$TMP/recv_off_3478.txt" || warn "本机 3478/udp 监听启动失败（可能端口被占用）"
listener_start 5349 "$TMP/recv_off_5349.txt" || warn "本机 5349/udp 监听启动失败（可能端口被占用）"
send_stun 5
listener_stop
N3478=$(listener_count "$TMP/recv_off_3478.txt")
N5349=$(listener_count "$TMP/recv_off_5349.txt")
[ "${N3478:-0}" -ge 5 ] && ok "关闭时 UDP 3478 未被丢弃：本机监听收到 ${N3478} 个包（发出 5）" \
	|| bad "关闭时 UDP 3478 未收到（收到 ${N3478:-0}/5，可能被其他规则/服务影响）"
[ "${N5349:-0}" -ge 5 ] && ok "关闭时 UDP 5349 未被丢弃：本机监听收到 ${N5349} 个包（发出 5）" \
	|| bad "关闭时 UDP 5349 未收到（收到 ${N5349:-0}/5）"
CNT_OFF1=$(rule_counter)
DELTA=$(( ${CNT_OFF1:-0} - ${CNT_OFF0:-0} ))
[ "$DELTA" = "0" ] && ok "关闭时规则计数器不增长（delta=$DELTA）—— 空集合不匹配流量" \
	|| bad "关闭时规则计数器仍增长 +$DELTA —— 规则意外生效"
if [ "$HAVE_V6" = "1" ]; then
	CV0=$(rule_counter); send_v6 4 3478; CV1=$(rule_counter)
	DV=$(( ${CV1:-0} - ${CV0:-0} ))
	[ "$DV" = "0" ] && ok "关闭时 IPv6 UDP 3478 不命中规则（delta=$DV）" \
		|| bad "关闭时 IPv6 UDP 3478 命中规则（delta=$DV）"
fi
DNSOUT=$(dns_probe)
echo "$DNSOUT" | grep -q '^DNS_RESPONSE' && ok "关闭时 UDP 53 DNS 正常（$DNSOUT）" || bad "关闭时 UDP 53 DNS 异常：$DNSOUT"

# ---------------------------------------------------------------- 3. 开启
sec "3. 开启：集合灌入端口、规则命中、UDP 3478/5349 被丢弃、UDP 53 不受影响"
set_block_webrtc 1
CUR=$(saved_block)
[ "$CUR" = "true" ] && ok "settings.block_webrtc=true（已开启）" || bad "开启失败：block_webrtc=$CUR"
EFF=$(status_field '@.block_webrtc')
[ "$EFF" = "true" ] && ok "status.block_webrtc=true（有效状态开启）" || bad "status.block_webrtc=$EFF（期望 true）"
if wait_set_populated; then
	ok "集合 $SET 已灌入端口：$(set_elements_text)"
else
	bad "开启后集合 20s 内仍为空"
fi
PORTS_OK=0; PORTS_BAD=""
for p in 3478 3479 3480 5349 19302 19303; do
	if port_member "$p"; then PORTS_OK=$((PORTS_OK + 1)); else PORTS_BAD="$PORTS_BAD $p"; fi
done
[ "$PORTS_OK" = "6" ] && ok "集合包含全部 6 个常见 STUN/TURN 端口（3478/3479/3480/5349/19302/19303）" \
	|| bad "集合缺少端口：$PORTS_BAD"
port_member 53 && bad "集合意外包含 UDP 53（会误伤 DNS）" || ok "集合不包含 UDP 53（不误伤 DNS）"
ALLOW_H=$(handle_of 'ether saddr @pw2t_allow_macs return')
RULE_H=$(handle_of 'pw2t_webrtc_ports')
BOUND_H=$(handle_of 'ether saddr @pw2t_bound_macs return')
if [ -n "$ALLOW_H" ] && [ -n "$RULE_H" ] && [ -n "$BOUND_H" ] \
	&& [ "$ALLOW_H" -lt "$RULE_H" ] && [ "$RULE_H" -lt "$BOUND_H" ]; then
	ok "开启后规则位置仍正确：allow($ALLOW_H) < drop($RULE_H) < bound($BOUND_H)"
else
	bad "开启后规则位置异常：$ALLOW_H/$RULE_H/$BOUND_H"
fi
CNT_ON0=$(rule_counter)
note "nft 规则计数器（开启，前）：${CNT_ON0:-?}"
listener_start 3478 "$TMP/recv_on_3478.txt" || warn "本机 3478/udp 监听启动失败"
listener_start 5349 "$TMP/recv_on_5349.txt" || warn "本机 5349/udp 监听启动失败"
send_stun 5
listener_stop
N3478=$(listener_count "$TMP/recv_on_3478.txt")
N5349=$(listener_count "$TMP/recv_on_5349.txt")
CNT_ON1=$(rule_counter)
DELTA=$(( ${CNT_ON1:-0} - ${CNT_ON0:-0} ))
[ "${N3478:-0}" = "0" ] && ok "开启时 UDP 3478 被丢弃：本机监听收到 0 个包（发出 5）" \
	|| bad "开启时 UDP 3478 未被丢弃：监听收到 ${N3478:-0} 个包"
[ "${N5349:-0}" = "0" ] && ok "开启时 UDP 5349 被丢弃：本机监听收到 0 个包（发出 5）" \
	|| bad "开启时 UDP 5349 未被丢弃：监听收到 ${N5349:-0} 个包"
[ "$DELTA" -ge 10 ] && ok "nft 规则计数器增长 +$DELTA（>= 发出的 10 个 STUN 包）—— 丢包由本规则完成" \
	|| bad "nft 规则计数器仅增长 +$DELTA（期望 >=10）"
DNSOUT=$(dns_probe)
echo "$DNSOUT" | grep -q '^DNS_RESPONSE' && ok "开启时 UDP 53 DNS 仍正常（$DNSOUT）" || bad "开启时 UDP 53 DNS 异常：$DNSOUT"
CNT_ON2=$(rule_counter)
DELTA2=$(( ${CNT_ON2:-0} - ${CNT_ON1:-0} ))
[ "$DELTA2" = "0" ] && ok "DNS 查询未被 WebRTC 规则命中（计数器 delta=$DELTA2）" \
	|| bad "DNS 查询后规则计数器增长 +$DELTA2（可能误伤 53）"
if [ "$HAVE_V6" = "1" ]; then
	CV0=$(rule_counter); send_v6 4 3478; CV1=$(rule_counter)
	DV=$(( ${CV1:-0} - ${CV0:-0} ))
	[ "$DV" -ge 4 ] && ok "开启时 IPv6 UDP 3478 命中真实规则（delta=$DV）—— 同时覆盖 IPv6" \
		|| bad "开启时 IPv6 UDP 3478 未命中规则（delta=$DV）"
	CV0=$(rule_counter); send_v6 2 53; CV1=$(rule_counter)
	DV2=$(( ${CV1:-0} - ${CV0:-0} ))
	[ "$DV2" = "0" ] && ok "开启时 IPv6 UDP 53 不被误伤（delta=$DV2）" \
		|| bad "开启时 IPv6 UDP 53 命中规则（delta=$DV2）"
fi
page=$(ns curl -s -m 10 -o /dev/null -w '%{http_code}' "http://$LAN_IP/pw2token/" 2>/dev/null)
[ "$page" = "200" ] && ok "开启时门户页仍可访问（HTTP $page）" || bad "开启时门户页访问异常（HTTP $page）"

# ---------------------------------------------------------------- 4. fw4 restart 持久性
sec "4. fw4 restart 后规则仍生效（集合由守护进程自动重新灌入）"
if [ "$SKIP_FW4" = "1" ]; then
	warn "WEBRTC_SKIP_FW4=1，跳过 fw4 restart 持久性测试"
else
	fw4 restart >/tmp/pw2t16-fw4.log 2>&1
	ok "已执行 fw4 restart"
	wait_rule || bad "fw4 restart 后未重新找到 WebRTC 规则"
	[ -n "$(rule_line)" ] && ok "fw4 restart 后规则重新加载" || bad "fw4 restart 后规则缺失"
	if wait_set_populated; then
		ok "fw4 restart 后集合被自动重新灌入：$(set_elements_text)"
	else
		bad "fw4 restart 后集合 20s 内未恢复"
	fi
	PORTS_OK=0; PORTS_BAD=""
	for p in 3478 3479 3480 5349 19302 19303; do
		if port_member "$p"; then PORTS_OK=$((PORTS_OK + 1)); else PORTS_BAD="$PORTS_BAD $p"; fi
	done
	[ "$PORTS_OK" = "6" ] && ok "fw4 restart 后 6 个端口仍全部在集合中" || bad "fw4 restart 后集合缺少端口：$PORTS_BAD"
	ALLOW_H=$(handle_of 'ether saddr @pw2t_allow_macs return')
	RULE_H=$(handle_of 'pw2t_webrtc_ports')
	BOUND_H=$(handle_of 'ether saddr @pw2t_bound_macs return')
	if [ -n "$ALLOW_H" ] && [ -n "$RULE_H" ] && [ -n "$BOUND_H" ] \
		&& [ "$ALLOW_H" -lt "$RULE_H" ] && [ "$RULE_H" -lt "$BOUND_H" ]; then
		ok "fw4 restart 后规则位置仍正确：allow($ALLOW_H) < drop($RULE_H) < bound($BOUND_H)"
	else
		bad "fw4 restart 后规则位置异常：$ALLOW_H/$RULE_H/$BOUND_H"
	fi
	CNT0=$(rule_counter)
	listener_start 3478 "$TMP/recv_fw4.txt" || warn "本机 3478/udp 监听启动失败"
	ns lua "$TMP/udp_send.lua" "$LAN_IP" 3478 3 >/dev/null 2>&1
	sleep 1
	listener_stop
	N=$(listener_count "$TMP/recv_fw4.txt")
	CNT1=$(rule_counter)
	DELTA=$(( ${CNT1:-0} - ${CNT0:-0} ))
	[ "${N:-0}" = "0" ] && [ "$DELTA" -ge 3 ] \
		&& ok "fw4 restart 后丢包仍生效：监听 0 个包、规则计数器 +$DELTA" \
		|| bad "fw4 restart 后丢包失效：监听 ${N:-0} 个包、计数器 +$DELTA"
	# fw4 restart 会清空 cn 集合（由 cnlist 每 60s 恢复），这里主动同步一次避免影响用户
	sh "$CNLIST" sync >/dev/null 2>&1 || true
	CN_NOW=$(cn_set_count)
	if [ "$ORIG_CN_BLOCK" = "true" ]; then
		[ "${CN_NOW:-0}" -ge 100 ] && ok "cn 集合已恢复（$CN_NOW 条，ICMP 国内阻断不受影响）" \
			|| warn "cn 集合恢复异常：$CN_NOW 条"
	fi
fi

# ---------------------------------------------------------------- 5. 已绑定设备路径
sec "5. 已绑定设备路径（临时口令绑定虚拟手机，验证 bound 之前同样被 drop）"
if [ "$SKIP_BOUND" = "1" ]; then
	warn "WEBRTC_SKIP_BOUND=1，跳过已绑定设备路径测试（规则位置已证明覆盖已绑定设备）"
else
	NODE_ID=$($CLI nodes 2>/dev/null | jsonfilter -e '@.nodes[*].id' 2>/dev/null | grep -v '^_' | head -1)
	if [ -z "$NODE_ID" ]; then
		warn "没有可用 PassWall2 节点，跳过已绑定设备路径测试"
	else
		note "使用真实节点 $NODE_ID 创建临时口令"
		OUT=$($CLI create "$NODE_ID" 1 0 2>/dev/null)
		TEMP_TOKEN_CODE=$(printf '%s' "$OUT" | jsonfilter -e '@.tokens[0].code' 2>/dev/null)
		TEMP_TOKEN_ID=$(printf '%s' "$OUT" | jsonfilter -e '@.tokens[0].id' 2>/dev/null)
		if [ -z "$TEMP_TOKEN_ID" ] || [ -z "$TEMP_TOKEN_CODE" ]; then
			warn "临时口令创建失败：$OUT"
		else
			ok "临时口令已创建（id=$TEMP_TOKEN_ID，结束删除）"
			BIND=$(ns curl -s -m 60 -X POST -d "token=$TEMP_TOKEN_CODE" \
				"http://$LAN_IP/cgi-bin/pw2token?action=bind" 2>/dev/null)
			if jsonfile_ok "$BIND"; then
				ok "门户绑定成功（临时口令 -> $MAC）"
				if wait_bound_set_has "$MAC"; then
					ok "已绑定 MAC 已进入 nft 集合 pw2t_bound_macs（测试设备成为已绑定设备）"
					CNT0=$(rule_counter)
					listener_start 3478 "$TMP/recv_bound.txt" || warn "本机 3478/udp 监听启动失败"
					ns lua "$TMP/udp_send.lua" "$LAN_IP" 3478 3 >/dev/null 2>&1
					sleep 1
					listener_stop
					N=$(listener_count "$TMP/recv_bound.txt")
					CNT1=$(rule_counter)
					DELTA=$(( ${CNT1:-0} - ${CNT0:-0} ))
					[ "${N:-0}" = "0" ] && [ "$DELTA" -ge 3 ] \
						&& ok "已绑定设备 UDP 3478 同样被丢弃：监听 0 个包、规则计数器 +$DELTA" \
						|| bad "已绑定设备 UDP 3478 未被丢弃：监听 ${N:-0} 个包、计数器 +$DELTA"
				else
					warn "$MAC 未在 20s 内进入 pw2t_bound_macs（PassWall2/守护进程可能较慢），跳过已绑定路径发包测试"
				fi
			else
				warn "门户绑定接口未返回成功：$(printf '%s' "$BIND" | cut -c1-160)"
			fi
			$CLI delete-token "$TEMP_TOKEN_ID" >/dev/null 2>&1
			TEMP_TOKEN_ID=""
			if wait_bound_set_lacks "$MAC"; then
				ok "临时口令/绑定已清理，测试 MAC 已从 pw2t_bound_macs 移除"
			else
				warn "测试 MAC 仍在 pw2t_bound_macs 中（daemon 同步较慢，稍后会自动移除）"
			fi
		fi
	fi
fi

# ---------------------------------------------------------------- 6. 关闭后恢复
sec "6. 关闭后恢复：集合清空、UDP 3478/5349 恢复可达"
set_block_webrtc 0
CUR=$(saved_block)
[ "$CUR" = "false" ] && ok "settings.block_webrtc=false（已关闭）" || bad "关闭失败：block_webrtc=$CUR"
EFF=$(status_field '@.block_webrtc')
[ "$EFF" = "false" ] && ok "status.block_webrtc=false" || bad "status.block_webrtc=$EFF"
wait_set_empty && ok "关闭后集合已清空" || bad "关闭后集合 20s 内未清空：$(set_elements_text)"
CNT0=$(rule_counter)
listener_start 3478 "$TMP/recv_off2_3478.txt" || warn "本机 3478/udp 监听启动失败"
listener_start 5349 "$TMP/recv_off2_5349.txt" || warn "本机 5349/udp 监听启动失败"
send_stun 5
listener_stop
N3478=$(listener_count "$TMP/recv_off2_3478.txt")
N5349=$(listener_count "$TMP/recv_off2_5349.txt")
CNT1=$(rule_counter)
DELTA=$(( ${CNT1:-0} - ${CNT0:-0} ))
[ "${N3478:-0}" -ge 5 ] && ok "关闭后 UDP 3478 恢复可达：监听收到 ${N3478} 个包" \
	|| bad "关闭后 UDP 3478 仍未收到（${N3478:-0}/5）"
[ "${N5349:-0}" -ge 5 ] && ok "关闭后 UDP 5349 恢复可达：监听收到 ${N5349} 个包" \
	|| bad "关闭后 UDP 5349 仍未收到（${N5349:-0}/5）"
[ "$DELTA" = "0" ] && ok "关闭后规则计数器不再增长（delta=$DELTA）" \
	|| bad "关闭后规则计数器仍增长 +$DELTA"
DNSOUT=$(dns_probe)
echo "$DNSOUT" | grep -q '^DNS_RESPONSE' && ok "关闭后 UDP 53 DNS 正常（$DNSOUT）" || bad "关闭后 UDP 53 DNS 异常：$DNSOUT"

# ---------------------------------------------------------------- 7. 回归
sec "7. 现有功能回归：口令/绑定/授权/门户/ACL/cn 集合未受影响"
TOKENS_NOW=$(list_json | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
BOUND_NOW=$(list_json | jsonfilter -e '@.bound[*].mac' 2>/dev/null | wc -l)
BOUND_HASH_NOW=$(bound_macs_hash)
[ "$TOKENS_NOW" = "$ORIG_TOKEN_TOTAL" ] && ok "口令总数未变：$TOKENS_NOW" \
	|| bad "口令总数变化：$TOKENS_NOW（测试前 $ORIG_TOKEN_TOTAL）"
[ "$BOUND_NOW" = "$ORIG_TOKEN_BOUND" ] && ok "绑定设备数量未变：$BOUND_NOW" \
	|| bad "绑定设备数量变化：$BOUND_NOW（测试前 $ORIG_TOKEN_BOUND）"
[ "$BOUND_HASH_NOW" = "$ORIG_BOUND_HASH" ] && ok "绑定设备 MAC 列表未变（md5=$BOUND_HASH_NOW）" \
	|| bad "绑定设备 MAC 列表变化"
LIC_NOW=$(status_field '@.licensed')
[ "$LIC_NOW" = "$ORIG_LICENSE_ACTIVE" ] && ok "授权状态未变：licensed=$LIC_NOW" \
	|| bad "授权状态变化：$LIC_NOW（测试前 $ORIG_LICENSE_ACTIVE）"
ACL_NOW=$(status_field '@.acl_rules')
[ "$ACL_NOW" = "$ORIG_ACL_RULES" ] && ok "ACL 规则数未变：$ACL_NOW" \
	|| bad "ACL 规则数变化：$ACL_NOW（测试前 $ORIG_ACL_RULES）"
PORTAL_NOW=$(status_field '@.enabled')
[ "$PORTAL_NOW" = "$ORIG_PORTAL_ENABLED" ] && ok "强制门户开关未变：enabled=$PORTAL_NOW" \
	|| bad "强制门户开关变化：$PORTAL_NOW（测试前 $ORIG_PORTAL_ENABLED）"
CN_NOW=$(cn_set_count)
if [ "$ORIG_CN_BLOCK" = "true" ]; then
	[ "${CN_NOW:-0}" -ge 100 ] && ok "cn 集合仍正常（$CN_NOW 条）" || bad "cn 集合异常：$CN_NOW 条"
else
	note "cn_block=false，cn 集合元素数=$CN_NOW（不强制要求）"
fi
BS_NOW=$(bound_set_count)
[ "$BS_NOW" = "$ORIG_BOUND_SET_COUNT" ] && ok "nft bound 集合数量未变：$BS_NOW" \
	|| warn "nft bound 集合数量变化：$BS_NOW（测试前 $ORIG_BOUND_SET_COUNT）"
if [ -n "$(rule_line)" ]; then
	ok "pw2t_pre 链完整（WebRTC 规则仍在，门户/绑定/CN 规则共存）"
else
	bad "pw2t_pre 链异常：WebRTC 规则丢失"
fi
nft list chain inet fw4 "$CHAIN" 2>/dev/null | grep -q 'ether saddr @pw2t_bound_macs return' \
	&& ok "已绑定设备放行规则仍在" || bad "已绑定设备放行规则丢失"
nft list chain inet fw4 "$CHAIN" 2>/dev/null | grep -q 'ip daddr @pw2t_cn_nets' \
	&& ok "国内 ICMP 兜底规则仍在" || bad "国内 ICMP 兜底规则丢失"
JSON_S=$(status_json)
printf '%s' "$JSON_S" | grep -q '"licensed"' && ok "status 接口 JSON 正常" || bad "status 接口异常：$(printf '%s' "$JSON_S" | cut -c1-120)"
printf '%s' "$JSON_S" | grep -q '"block_webrtc_ports"' \
	&& ok "status 返回 block_webrtc_ports 字段（管理页状态卡可用）" \
	|| bad "status 缺 block_webrtc_ports 字段"
state_block=$(saved_block)
[ -n "$state_block" ] && ok "state.json 已写入 block_webrtc=$state_block（旧 state 自动补默认）" \
	|| bad "state.json 缺少 block_webrtc 字段"
page=$(ns curl -s -m 10 -o /dev/null -w '%{http_code}' "http://$LAN_IP/pw2token/" 2>/dev/null)
[ "$page" = "200" ] && ok "门户页最终可访问（HTTP $page）" || bad "门户页访问异常（HTTP $page）"

# ---------------------------------------------------------------- 汇总
{
	echo "date=$(date '+%Y-%m-%d %H:%M:%S')"
	echo "lan=$LAN_IF $LAN_IP $LAN_CIDR test_ip=$TEST_IP mac=$MAC"
	echo "orig_block=$ORIG_BLOCK result_block=$(saved_block)"
	echo "rule=$(rule_line)"
	echo "set=$(set_raw | tr '\n\t' '  ')"
	echo "PASS=$PASS FAIL=$FAIL WARN=$WARN"
} > "$TMP/result.txt" 2>/dev/null

echo
echo "=============================="
echo "PASS=$PASS FAIL=$FAIL WARN=$WARN"
if [ "$FAIL" = "0" ]; then
	echo "RESULT=OK"
	exit 0
fi
echo "RESULT=FAIL"
exit 1
