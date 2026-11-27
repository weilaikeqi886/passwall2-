#!/bin/sh
# 只验证“未绑定设备重定向”新方案，不改动任何口令/绑定数据
NS=pw2v; V0=pw2vv0; V1=pw2vv1
MAC=02:aa:bb:cc:dd:02; IP=192.168.1.233; LAN=192.168.1.1
PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); echo "  [PASS] $*"; }
bad(){ FAIL=$((FAIL+1)); echo "  [FAIL] $*"; }
cleanup(){ ip netns del $NS 2>/dev/null; ip link del $V0 2>/dev/null; rm -rf /etc/netns/$NS; }
cleanup
ip netns add $NS
mkdir -p /etc/netns/$NS; echo "nameserver $LAN" > /etc/netns/$NS/resolv.conf
ip link add $V0 type veth peer name $V1
ip link set $V0 master br-lan; ip link set $V0 up
ip link set $V1 netns $NS
ip netns exec $NS ip link set lo up
ip netns exec $NS ip link set $V1 address $MAC
ip netns exec $NS ip link set $V1 up
ip netns exec $NS ip addr add $IP/24 dev $V1
ip netns exec $NS ip route add default via $LAN
sleep 2

echo "== 1. 安卓 CPD 路径 =="
ip netns exec $NS curl -s -i -m6 "http://223.5.5.5/generate_204" > /tmp/v2res1.txt 2>/dev/null
head -1 /tmp/v2res1.txt | grep -q '302' && ok "generate_204 返回 302" || bad "generate_204 非 302: $(head -1 /tmp/v2res1.txt)"
grep -qi 'Content-Type: text/html' /tmp/v2res1.txt && ok "Content-Type 是 text/html（不会当文件下载）" || bad "Content-Type 异常"
grep -qi "Location: http://$LAN/pw2token/" /tmp/v2res1.txt && ok "Location 指向口令页" || bad "Location 异常"

echo "== 2. 任意路径 / 常见探测路径 =="
for p in "/hotspot-detect.html" "/ncsi.txt" "/whatever/path?x=1" "/"; do
  code=$(ip netns exec $NS curl -s -o /dev/null -m6 -w '%{http_code}' "http://223.5.5.5$p")
  [ "$code" = "302" ] && ok "路径 $p -> 302" || bad "路径 $p -> $code"
done

echo "== 3. 门户页与接口直连访问（不应被重定向） =="
ip netns exec $NS curl -s -i -m6 "http://$LAN/pw2token/" > /tmp/v2page.txt 2>/dev/null
grep -q '200 OK' /tmp/v2page.txt && ok "门户页 200 OK" || bad "门户页异常"
grep -qi 'Content-Type: text/html' /tmp/v2page.txt && ok "门户页 text/html" || bad "门户页类型异常"
ip netns exec $NS curl -s -m6 "http://$LAN/cgi-bin/pw2token?action=status" | grep -q '"in_lan":true' && ok "门户接口正常（识别 LAN 客户端）" || bad "门户接口异常"

echo "== 4. 未绑定仍禁止其余外网 =="
ip netns exec $NS curl -sk -m5 -o /dev/null -w '%{http_code}' https://223.5.5.5/ > /tmp/v2https.txt
[ "$(cat /tmp/v2https.txt)" = "000" ] && ok "HTTPS 被阻断" || bad "HTTPS 未被阻断"
ip netns exec $NS ping -c1 -W2 223.5.5.5 >/dev/null 2>&1 && bad "ICMP 未被阻断" || ok "ICMP 被阻断"

echo "== 5. 用户现有绑定与 PassWall2 状态未受影响 =="
lua -e 'local c=require "pw2token"; local st=c.load(); local b=c.bound_list(st); if #b>0 then print("bound_ok", b[1].mac, b[1].node_name) else print("no_bound") end' > /tmp/v2bound.txt
grep -q 'bound_ok' /tmp/v2bound.txt && ok "用户已绑定设备仍在（$(cat /tmp/v2bound.txt)）" || echo "  [INFO] 当前没有绑定设备"
pgrep -f '/tmp/etc/passwall2/bin/xray' >/dev/null && ok "PassWall2/xray 运行中" || bad "PassWall2/xray 未运行"
pgrep -f redirectd.lua >/dev/null && ok "重定向服务运行中" || bad "重定向服务未运行"

cleanup
echo "=============================="
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = "0" ] && echo "RESULT=OK" || echo "RESULT=FAIL"
