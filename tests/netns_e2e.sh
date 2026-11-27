#!/bin/sh
# PassWall2 口令器 —— 虚拟客户端(netns) 端到端测试
# 在路由器本机运行：sh /tmp/pw2token-install/tests/netns_e2e.sh
# 会在 br-lan 上挂一个虚拟网卡作为模拟手机，验证 门户/断网/绑定/解绑 全流程。
# 注意：测试会临时开启强制门户（结束后关闭），期间未绑定设备会被断网。

CLI="lua /usr/share/pw2token/cli.lua"
NS=pw2c
V0=pw2v0
V1=pw2v1
MAC=02:aa:bb:cc:dd:01
IP=192.168.1.222
LAN=192.168.1.1
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  [PASS] $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  [FAIL] $*"; }
note() { echo "  ---- $*"; }

cleanup() {
	ip netns del $NS 2>/dev/null
	ip link del $V0 2>/dev/null
	rm -rf /etc/netns/$NS 2>/dev/null
}
cleanup

echo "== 1. 创建虚拟客户端 =="
ip netns add $NS || { echo "netns 创建失败"; exit 1; }
mkdir -p /etc/netns/$NS
echo "nameserver $LAN" > /etc/netns/$NS/resolv.conf
ip link add $V0 type veth peer name $V1 || { echo "veth 创建失败"; exit 1; }
ip link set $V0 master br-lan
ip link set $V0 up
ip link set $V1 netns $NS
ip netns exec $NS ip link set lo up
ip netns exec $NS ip link set $V1 address $MAC
ip netns exec $NS ip link set $V1 up
ip netns exec $NS ip addr add $IP/24 dev $V1
ip netns exec $NS ip route add default via $LAN
sleep 2
ip netns exec $NS ip addr show $V1 | grep -q $IP && ok "客户端就绪 ($IP / $MAC)" || bad "客户端网络配置失败"
ip netns exec $NS ping -c1 -W1 $LAN >/dev/null 2>&1 && ok "可以 ping 通网关" || bad "ping 网关失败"

echo "== 2. 开启强制门户 =="
$CLI set-enabled 1 >/dev/null 2>&1
sleep 4
nft list set inet fw4 pw2t_enforce_nets 2>/dev/null | grep -q '192.168.1.0/24' && ok "enforce 集合已包含 LAN 网段" || bad "enforce 集合未生效"
$CLI status | grep -q '"enabled":true' && ok "门户开关=开启" || bad "门户开关状态异常"

echo "== 3. 未绑定设备应当断网 + 可访问门户 =="
ip netns exec $NS ping -c1 -W2 223.5.5.5 >/dev/null 2>&1 && bad "未绑定设备竟然还能 ping 外网" || ok "未绑定设备 ping 外网被阻断"
# 未绑定的 HTTP(80) 会被重定向到本机门户（弹出认证页的机制），返回本机页面
ip netns exec $NS curl -s -m5 "http://223.5.5.5/" > /tmp/pw2t_ext80.txt 2>/dev/null
grep -q 'pw2token' /tmp/pw2t_ext80.txt && ok "未绑定设备 HTTP 被重定向到门户" || bad "未绑定设备 HTTP 未重定向到门户"
# HTTPS 与其他端口直接丢弃
ip netns exec $NS curl -sk -m5 -o /dev/null -w '%{http_code}' https://223.5.5.5/ > /tmp/pw2t_ext443.txt 2>/dev/null
[ "$(cat /tmp/pw2t_ext443.txt 2>/dev/null)" = "000" ] && ok "未绑定设备外网 443 被拦截" || bad "未绑定设备外网 443 未被拦截"
# CPD 探测路径：应被 HTTP 重定向到门户探针页
ip netns exec $NS curl -s -m5 http://223.5.5.5/generate_204 2>/dev/null | grep -q 'pw2token' && ok "HTTP 探测路径被重定向到口令页" || bad "HTTP 探测路径未重定向"
ip netns exec $NS curl -s -m5 "http://$LAN/cgi-bin/pw2token?action=status" > /tmp/pw2t_status.json 2>/dev/null
grep -q '"in_lan":true' /tmp/pw2t_status.json && ok "门户接口识别到 LAN 客户端" || bad "门户接口未识别 LAN 客户端"
grep -q '"bound":false' /tmp/pw2t_status.json && ok "状态为未绑定" || bad "状态异常"
ip netns exec $NS curl -s -m5 -o /dev/null -w '%{http_code}' "http://$LAN/pw2token/" > /tmp/pw2t_page.txt 2>/dev/null
[ "$(cat /tmp/pw2t_page.txt 2>/dev/null)" = "200" ] && ok "口令页可以打开" || bad "口令页打开失败"
ip netns exec $NS nslookup www.baidu.com 2>/dev/null | grep -q 'Address' && ok "未绑定设备 DNS 解析可用" || bad "未绑定设备 DNS 不可用"

echo "== 4. 使用口令绑定 =="
CODE=$($CLI list | jsonfilter -e '@.tokens[0].code' 2>/dev/null)
NOTE=$($CLI list | jsonfilter -e '@.tokens[0].node_name' 2>/dev/null)
if [ -z "$CODE" ]; then
	NODE=$($CLI nodes | jsonfilter -e '@.nodes[*].id' 2>/dev/null | grep -v '^_direct$' | head -1)
	[ -n "$NODE" ] || NODE=_direct
	$CLI create "$NODE" 1 0 >/dev/null 2>&1
	CODE=$($CLI list | jsonfilter -e '@.tokens[0].code' 2>/dev/null)
	NOTE=$($CLI list | jsonfilter -e '@.tokens[0].node_name' 2>/dev/null)
fi
note "测试口令: $CODE ($NOTE)"
if [ -z "$CODE" ]; then
	bad "没有可用口令，请先在管理页生成"
	cleanup; exit 1
fi
ip netns exec $NS curl -s -m 15 -X POST -d "token=$CODE" "http://$LAN/cgi-bin/pw2token?action=bind" > /tmp/pw2t_bind.json 2>/dev/null
grep -q '"ok":true' /tmp/pw2t_bind.json && ok "绑定接口返回成功" || bad "绑定失败: $(cat /tmp/pw2t_bind.json)"
sleep 1
nft list set inet fw4 pw2t_bound_macs 2>/dev/null | grep -qi "$MAC" && ok "nft 已放行该 MAC" || bad "nft 未放行该 MAC"
uci -q show passwall2 | grep -q 'pw2t_' && ok "已写入 PassWall2 ACL 规则" || bad "未写入 PassWall2 ACL 规则"
uci -q get passwall2.@global[0].acl_enable | grep -q '^1$' && ok "PassWall2 访问控制总开关已打开" || bad "访问控制总开关未打开"
SEC=$(uci -q show passwall2 | grep '=acl_rule' | head -1 | cut -d. -f2 | cut -d= -f1)
note "ACL 段: $SEC"
[ -n "$SEC" ] && uci -q show passwall2.$SEC

echo "== 5. 绑定后应当可以上网 =="
ip netns exec $NS ping -c1 -W2 223.5.5.5 >/dev/null 2>&1 && ok "绑定后可以 ping 外网" || bad "绑定后仍无法 ping 外网"
ip netns exec $NS curl -s -m8 -o /dev/null -w '%{http_code}' http://223.5.5.5/ > /tmp/pw2t_ext80b.txt 2>/dev/null
c80=$(cat /tmp/pw2t_ext80b.txt 2>/dev/null)
[ "$c80" != "000" ] && ok "绑定后外网 80 可用 (HTTP $c80)" || bad "绑定后外网 80 仍不可用"
ip netns exec $NS curl -s -m8 -o /dev/null -w '%{http_code}' http://www.baidu.com/ > /tmp/pw2t_baidub.txt 2>/dev/null
cb=$(cat /tmp/pw2t_baidub.txt 2>/dev/null)
[ "$cb" != "000" ] && ok "绑定后 DNS+外网可用 (HTTP $cb)" || bad "绑定后 DNS+外网不可用"

echo "== 6. 解绑后应当立即断网 =="
$CLI unbind-mac $MAC >/dev/null 2>&1
sleep 1
ip netns exec $NS ping -c1 -W2 223.5.5.5 >/dev/null 2>&1 && bad "解绑后仍能 ping 外网" || ok "解绑后 ping 外网被阻断"
ip netns exec $NS curl -s -m5 "http://223.5.5.5/" > /tmp/pw2t_ext80c.txt 2>/dev/null
grep -q 'pw2token' /tmp/pw2t_ext80c.txt && ok "解绑后 HTTP 重新被重定向到门户" || bad "解绑后 HTTP 未被重定向到门户"
uci -q show passwall2 | grep -q 'pw2t_' && bad "解绑后 ACL 规则未清理" || ok "解绑后 ACL 规则已清理"

echo "== 7. 清理 =="
cleanup
$CLI set-enabled 0 >/dev/null 2>&1 || true
echo "=============================="
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = "0" ] && echo "RESULT=OK" || echo "RESULT=FAIL"
