#!/bin/sh
# PassWall2 口令器 —— 国内域名/国内 IP 阻断测试
# 在路由器上以 root 运行： sh /tmp/pw2token-install/tests/cn_block_test.sh
#
# 覆盖内容：
#   1. 前置检查：PassWall2 运行、cn_block 分流规则存在、口令器 cn_block 开关=开、有已绑定设备
#   2. 配置级验证：所有已绑定设备的 ACL 实例生成配置含 geosite:cn / geoip:cn / action=reject
#   3. 端到端验证：ip netns + veth 虚拟手机（MAC 02:aa:bb:cc:dd:02）＋临时口令（走门户 CGI 绑定），
#      验证国内域名（DNS 与 HTTP/HTTPS）被阻断、国内纯 IP 被 reject、国外站点可正常访问
#   4. 清理：删除临时口令、删除虚拟手机，确认用户原有绑定恢复到 wrapper 节点且数据完好
#
# 注意：测试会创建/删除一个临时口令，并触发 PassWall2 重启（每次约 10~20 秒），期间该绑定设备会短暂断网。
# 不会开启强制门户，不影响未绑定设备。

CLI="lua /usr/share/pw2token/cli.lua"
NS=pw2cn
V0=pw2cnv0
V1=pw2cnv1
MAC=02:aa:bb:cc:dd:02
IP=192.168.1.222
LAN=192.168.1.1
CN_IP=39.156.66.10          # 百度国内 IP（不在 PassWall2 直连白名单里）
FOREIGN_URL="https://www.google.com/generate_204"
FOREIGN_URL2="https://api.ipify.org"
TMPJSON=/tmp/cn_block_test_result.json

PASS=0; FAIL=0; WARN=0
ok()   { PASS=$((PASS+1)); echo "  [PASS] $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  [FAIL] $*"; }
warn() { WARN=$((WARN+1)); echo "  [WARN] $*"; }
note() { echo "  ---- $*"; }
sec()  { echo; echo "== $* =="; }
ns()   { ip netns exec $NS "$@"; }

TEMP_TOKEN_ID=""
TEMP_SECTION=""

cleanup() {
	[ -n "$TEMP_TOKEN_ID" ] && $CLI delete-token "$TEMP_TOKEN_ID" >/dev/null 2>&1
	ip netns del "$NS" 2>/dev/null
	ip link del "$V0" 2>/dev/null
	rm -rf "/etc/netns/$NS" 2>/dev/null
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------- 0. 前置
sec "0. 前置检查"
[ -x /etc/init.d/passwall2 ] && ok "PassWall2 已安装" || bad "PassWall2 未安装"
busybox pgrep -f '/tmp/etc/passwall2/bin/sing-box' >/dev/null 2>&1 && ok "PassWall2 核心进程运行中" || bad "PassWall2 核心进程未运行"
if command -v nft >/dev/null 2>&1 && nft list table inet passwall2 >/dev/null 2>&1; then
	ok "nftables 表 inet passwall2 存在"
else
	bad "nftables 表 inet passwall2 缺失"
fi

CN_DOMAIN=$(uci -q get passwall2.cn_block.domain_list)
CN_IPLIST=$(uci -q get passwall2.cn_block.ip_list)
[ "$CN_DOMAIN" = "geosite:cn" ] && ok "分流规则段 cn_block.domain_list=geosite:cn" || bad "分流规则段 cn_block 缺失/不正确 (domain_list=$CN_DOMAIN)"
[ "$CN_IPLIST" = "geoip:cn" ] && ok "分流规则段 cn_block.ip_list=geoip:cn" || bad "分流规则段 cn_block.ip_list 不正确 (ip_list=$CN_IPLIST)"

STATUS=$($CLI status 2>/dev/null)
echo "$STATUS" | grep -q '"cn_block":true' && ok "口令器 cn_block 开关=开启" || bad "口令器 cn_block 开关未开启（先运行: lua -e 'local c=require \"pw2token\"; c.set_settings({cn_block=true})'）"

ORIG_TOKENS=$($CLI list 2>/dev/null | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
ORIG_BOUND=$($CLI list 2>/dev/null | jsonfilter -e '@.bound[*].mac' 2>/dev/null | wc -l)
note "原有口令数=$ORIG_TOKENS, 已绑定设备数=$ORIG_BOUND"
[ "$ORIG_BOUND" -ge 1 ] && ok "存在已绑定设备（可验证 ACL 实例套用规则）" || bad "没有已绑定设备，无法验证绑定设备场景"

# 选一个真实节点（优先用现有绑定设备的真实节点，保证其 wrapper 已存在）
NODE_ID=""
FIRST_SEC=$(grep -E "^config acl_rule" /etc/config/passwall2 | sed "s/.*'\(.*\)'/\1/" | head -1)
if [ -n "$FIRST_SEC" ]; then
	NODE_VAL=$(uci -q get "passwall2.$FIRST_SEC.node")
	case "$NODE_VAL" in
		pw2cn_*) NODE_ID=${NODE_VAL#pw2cn_} ;;
		_direct|"") : ;;
		*) NODE_ID=$NODE_VAL ;;
	esac
fi
[ -n "$NODE_ID" ] || NODE_ID=$($CLI nodes 2>/dev/null | jsonfilter -e '@.nodes[*].id' 2>/dev/null | grep -v '^_' | head -1)
[ -n "$NODE_ID" ] && ok "测试用真实节点: $NODE_ID" || { bad "找不到可用真实节点"; echo; echo "RESULT=FAIL"; exit 1; }
WRAP="pw2cn_$NODE_ID"

# ---------------------------------------------------------------- 1. 虚拟手机
sec "1. 创建虚拟手机 (netns + veth, MAC=$MAC IP=$IP)"
ip netns del "$NS" 2>/dev/null; ip link del "$V0" 2>/dev/null
ip netns add "$NS" || { bad "netns 创建失败"; echo; echo "RESULT=FAIL"; exit 1; }
mkdir -p "/etc/netns/$NS"
echo "nameserver $LAN" > "/etc/netns/$NS/resolv.conf"
ip link add "$V0" type veth peer name "$V1" || { bad "veth 创建失败"; echo; echo "RESULT=FAIL"; exit 1; }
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
# 绑定前是直连（未在 ACL 中），用于证明测试起点网络正常
if ns nslookup www.baidu.com >/dev/null 2>&1; then
	ok "绑定前：虚拟手机 DNS 解析正常（直连基线）"
else
	warn "绑定前：虚拟手机 DNS 解析异常（后续结果可能受影响）"
fi

# ---------------------------------------------------------------- 2. 临时口令
sec "2. 创建临时口令并通过门户绑定"
OUT=$($CLI create "$NODE_ID" 1 0 2>/dev/null)
CODE=$(echo "$OUT" | jsonfilter -e '@.tokens[0].code' 2>/dev/null)
TEMP_TOKEN_ID=$(echo "$OUT" | jsonfilter -e '@.tokens[0].id' 2>/dev/null)
if [ -n "$CODE" ] && [ -n "$TEMP_TOKEN_ID" ]; then
	ok "临时口令已创建 (id=$TEMP_TOKEN_ID code=$CODE node=$NODE_ID)"
else
	bad "临时口令创建失败: $OUT"; cleanup; echo; echo "RESULT=FAIL"; exit 1
fi
TEMP_SECTION="pw2t_$TEMP_TOKEN_ID"

BIND=$(ns curl -s -m 40 -X POST -d "token=$CODE" "http://$LAN/cgi-bin/pw2token?action=bind" 2>/dev/null)
echo "$BIND" | grep -q '"ok":true' && ok "门户绑定接口返回成功" || { bad "门户绑定失败: $BIND"; cleanup; echo; echo "RESULT=FAIL"; exit 1; }
echo "$BIND" | grep -q "\"mac\":\"$MAC\"" && ok "门户识别到虚拟手机 MAC" || warn "绑定响应中未见到测试 MAC"

note "等待 PassWall2 应用新 ACL、重启核心并重建 nft 规则（最多 120 秒）..."
i=0
NFT_OK=0
while [ $i -lt 120 ]; do
	JSON_OK=0
	if [ -f "/tmp/etc/passwall2/acl/$TEMP_SECTION.json" ] && grep -q '"action": "reject"' "/tmp/etc/passwall2/acl/$TEMP_SECTION.json" 2>/dev/null; then
		JSON_OK=1
	fi
	if [ "$JSON_OK" = "1" ] && nft list table inet passwall2 2>/dev/null | grep -q "ether saddr $MAC"; then
		NFT_OK=1
		break
	fi
	sleep 1; i=$((i+1))
done
if [ "$NFT_OK" = "1" ]; then
	# nft 规则出现后 PassWall2 还需 1~3 秒收尾，避免刚启动时 DNS 仍走直连
	sleep 3
	ok "PassWall2 已应用生效（等待 ${i}s，核心与 nft 规则就绪）"
else
	bad "等待 120 秒后临时设备仍未被 PassWall2 接管（json_ok=$JSON_OK nft_ok=$NFT_OK）"
fi
if nft list table inet passwall2 2>/dev/null | grep -q "ether saddr $MAC.*dport 53"; then
	ok "nft 已把该设备的 DNS 劫持到专属 dnsmasq（绑定设备生效）"
else
	warn "nft 中未找到该设备的 DNS 劫持规则"
fi
TEMP_NODE=$(uci -q get "passwall2.$TEMP_SECTION.node")
[ "$TEMP_NODE" = "$WRAP" ] && ok "临时设备 ACL 节点 = $WRAP（wrapper 已映射）" || bad "临时设备 ACL 节点=$TEMP_NODE，期望 $WRAP"

# ---------------------------------------------------------------- 3. 配置级验证
sec "3. 配置级验证（ACL 实例生成配置）"
for f in /tmp/etc/passwall2/acl/pw2t_*.json; do
	[ -f "$f" ] || continue
	name=$(basename "$f" .json)
	rej=$(grep -c '"action": "reject"' "$f" 2>/dev/null)
	gs=$(grep -c 'geosite-cn' "$f" 2>/dev/null)
	gi=$(grep -c 'geoip-cn' "$f" 2>/dev/null)
	if [ "$rej" -ge 1 ] && [ "$gs" -ge 1 ] && [ "$gi" -ge 1 ]; then
		ok "实例 $name: 含 geosite-cn+geoip-cn reject 规则"
	else
		bad "实例 $name: 缺少阻断规则 (reject=$rej geosite=$gs geoip=$gi)"
	fi
	if /usr/bin/sing-box check -c "$f" >/dev/null 2>&1; then
		:
	else
		bad "实例 $name: sing-box check 失败"
	fi
done
# 用户原有已绑定设备也必须指向 wrapper
for secname in $(grep -E "^config acl_rule" /etc/config/passwall2 | sed "s/.*'\(.*\)'/\1/"); do
	n=$(uci -q get "passwall2.$secname.node")
	case "$n" in
		pw2cn_*) ok "绑定设备 ACL 段 $secname -> $n（套用国内阻断）" ;;
		*) bad "绑定设备 ACL 段 $secname -> $n（未套用 wrapper）" ;;
	esac
done

# ---------------------------------------------------------------- 4. 端到端功能验证
sec "4. 虚拟手机访问测试（绑定后）"

# 4.1 国内域名 DNS 应被阻断（返回空，无 A 记录）
DNS_CN=$(ns nslookup www.baidu.com 2>&1)
if echo "$DNS_CN" | grep -E '^Address: [0-9]' | grep -vq "$LAN"; then
	bad "国内域名 www.baidu.com 仍能解析出 IP: $(echo "$DNS_CN" | grep -E '^Address: [0-9]' | head -2 | tr '\n' ' ')"
else
	ok "国内域名 www.baidu.com DNS 解析被阻断（无 A 记录）"
fi
NS_CN=$(ns nslookup www.qq.com 2>&1)
if echo "$NS_CN" | grep -E '^Address: [0-9]' | grep -vq "$LAN"; then
	bad "国内域名 www.qq.com 仍能解析出 IP"
else
	ok "国内域名 www.qq.com DNS 解析被阻断"
fi

# 4.2 国内域名 HTTP/HTTPS 应失败
for u in http://www.baidu.com/ https://www.baidu.com/ http://www.qq.com/ https://www.taobao.com/; do
	code=$(ns curl -s -m 8 -o /dev/null -w '%{http_code}' "$u" 2>/dev/null)
	if [ "$code" = "000" ]; then
		ok "国内域名连接被阻断: $u (code=000)"
	else
		bad "国内域名仍可访问: $u (code=$code)"
	fi
done

# 4.3 国内纯 IP（http 直连 IP，不经 DNS）应被 reject
code=$(ns curl -s -m 8 -o /dev/null -w '%{http_code}' "http://$CN_IP/" 2>/dev/null)
if [ "$code" = "000" ]; then
	ok "国内纯 IP 连接被 reject: http://$CN_IP/ (code=000)"
else
	bad "国内纯 IP 仍可访问: http://$CN_IP/ (code=$code)"
fi
code=$(ns curl -s -m 8 -o /dev/null -w '%{http_code}' "http://202.108.22.5/" 2>/dev/null)
[ "$code" = "000" ] && ok "国内纯 IP 连接被 reject: http://202.108.22.5/ (code=000)" || bad "国内纯 IP 仍可访问: http://202.108.22.5/ (code=$code)"

# 4.4 国外应正常（走代理）
DNS_EN=$(ns nslookup www.google.com 2>&1)
if echo "$DNS_EN" | grep -q 'Address: ' ; then
	ADDR=$(echo "$DNS_EN" | grep -E '^Address: [0-9]' | head -1)
	[ -n "$ADDR" ] && ok "国外域名 DNS 可解析: www.google.com ($ADDR)" || warn "国外域名 DNS 输出异常"
else
	warn "国外域名 DNS 未解析（可能节点不通）"
fi
G_OK=0
code=$(ns curl -s -m 12 -o /dev/null -w '%{http_code}' "$FOREIGN_URL" 2>/dev/null)
case "$code" in 200|204) G_OK=1; ok "国外站点可访问（经代理）: $FOREIGN_URL (code=$code)";; *) warn "国外测试点不可用（节点/网络原因）: $FOREIGN_URL (code=$code)";; esac
code=$(ns curl -s -m 12 -o /dev/null -w '%{http_code}' "$FOREIGN_URL2" 2>/dev/null)
case "$code" in 200|204) G_OK=1; ok "国外站点可访问（经代理）: $FOREIGN_URL2 (code=$code)";; *) warn "国外测试点不可用（节点/网络原因）: $FOREIGN_URL2 (code=$code)";; esac
if [ "$G_OK" = "1" ]; then
	EXIT_IP=$(ns curl -s -m 10 "$FOREIGN_URL2" 2>/dev/null | head -c 64)
	note "代理落地 IP: $EXIT_IP"
else
	bad "所有国外测试点均失败，无法证明“国外正常”"
fi

# 4.5 未绑定路径不受影响（路由器本机直连国内应正常）
code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' http://www.baidu.com/ 2>/dev/null)
[ "$code" = "200" ] && ok "未绑定路径（路由器直连）访问国内正常，未误伤" || warn "路由器直连国内返回 code=$code（不影响绑定设备结论）"

# ---------------------------------------------------------------- 5. 清理
sec "5. 清理测试数据"
$CLI delete-token "$TEMP_TOKEN_ID" >/dev/null 2>&1
[ -z "$(uci -q get "passwall2.$TEMP_SECTION.node")" ] && ok "临时口令与 ACL 段已清理" || warn "临时 ACL 段仍在，清理可能延迟"
CUR_TOKENS=$($CLI list 2>/dev/null | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
[ "$CUR_TOKENS" = "$ORIG_TOKENS" ] && ok "口令总数恢复为 $ORIG_TOKENS（用户数据完好）" || bad "口令总数变化: $ORIG_TOKENS -> $CUR_TOKENS"
ip netns del "$NS" 2>/dev/null; ip link del "$V0" 2>/dev/null; rm -rf "/etc/netns/$NS"
ok "虚拟手机已删除"
note "等待 PassWall2 应用清理并重启（最多 90 秒）..."
i=0
while [ $i -lt 90 ]; do
	LEFT=0
	for secname in $(grep -E "^config acl_rule" /etc/config/passwall2 | sed "s/.*'\(.*\)'/\1/"); do
		n=$(uci -q get "passwall2.$secname.node")
		case "$n" in pw2cn_*) : ;; *) LEFT=$((LEFT+1));; esac
	done
	[ "$LEFT" = "0" ] && break
	sleep 1; i=$((i+1))
done
LEFT=0
for secname in $(grep -E "^config acl_rule" /etc/config/passwall2 | sed "s/.*'\(.*\)'/\1/"); do
	n=$(uci -q get "passwall2.$secname.node")
	case "$n" in pw2cn_*) : ;; *) LEFT=$((LEFT+1));; esac
done
[ "$LEFT" = "0" ] && ok "清理后所有已绑定设备仍为 wrapper 节点（阻断保持生效）" || bad "清理后有 $LEFT 个绑定设备不是 wrapper"
CUR_BOUND=$($CLI list 2>/dev/null | jsonfilter -e '@.bound[*].mac' 2>/dev/null | wc -l)
[ "$CUR_BOUND" = "$ORIG_BOUND" ] && ok "绑定设备数恢复为 $ORIG_BOUND（用户绑定完好）" || warn "绑定设备数变化: $ORIG_BOUND -> $CUR_BOUND（可能有用户/其他操作并发）"

echo
echo "=============================================="
echo "  PASS=$PASS  FAIL=$FAIL  WARN=$WARN"
RESULT=FAIL
[ "$FAIL" = "0" ] && RESULT=OK
printf '{"time":"%s","pass":%d,"fail":%d,"warn":%d,"result":"%s"}\n' \
	"$(date '+%Y-%m-%d %H:%M:%S')" "$PASS" "$FAIL" "$WARN" "$RESULT" > "$TMPJSON"
if [ "$RESULT" = "OK" ]; then
	echo "  RESULT=OK  （国内域名/IP 阻断对已绑定设备生效，国外正常，用户数据完好）"
else
	echo "  RESULT=FAIL"
fi
echo "  结果文件: $TMPJSON"
echo "=============================================="
[ "$RESULT" = "OK" ] && exit 0 || exit 1
