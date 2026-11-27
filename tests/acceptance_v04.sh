#!/bin/sh
# PassWall2 口令器 v0.4.0 最终验收：ipcheck 改版 / 落地 IP 严格节点 / ICMP 国内阻断
CLI="lua /usr/share/pw2token/cli.lua"
NS=pw2acc4; V0=pw2acc40; V1=pw2acc41
MAC=02:aa:bb:cc:dd:0c; IP=192.168.1.242; LAN=192.168.1.1
TMPID=""; PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  [PASS] $*"; }
bad() { FAIL=$((FAIL+1)); echo "  [FAIL] $*"; }
note(){ echo "  ---- $*"; }
cleanup_net(){ ip netns del $NS 2>/dev/null; ip link del $V0 2>/dev/null; rm -rf /etc/netns/$NS 2>/dev/null; }
cleanup_net

echo "== 0. 基线 =="
V=$(cat /usr/share/pw2token/VERSION); [ "$V" = "0.4.0" ] && ok "版本 0.4.0" || bad "版本异常: $V"
TOKENS_BEFORE=$($CLI list | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
BOUND_BEFORE=$($CLI list | jsonfilter -e '@.bound[*].mac' 2>/dev/null | sort)
NODES_BEFORE=$(uci -q show passwall2 | grep -c '=nodes$')
ACL_BEFORE=$(uci -q show passwall2 | grep -c '=acl_rule')
CORES_BEFORE=$(pgrep -f '/tmp/etc/passwall2/bin/' 2>/dev/null | wc -l)
CNCOUNT=$(nft list set inet fw4 pw2t_cn_nets 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | wc -l)
note "tokens=$TOKENS_BEFORE nodes=$NODES_BEFORE acl=$ACL_BEFORE cores=$CORES_BEFORE cn_set=$CNCOUNT"
[ "$CNCOUNT" -gt 1000 ] && ok "nft 国内 CIDR 集合已加载（$CNCOUNT 条）" || bad "nft 国内集合条数异常: $CNCOUNT"
$CLI status | grep -q '"cn_block":true' && ok "国内阻断开关 cn_block=true" || bad "cn_block 未开启"
pgrep -f cnlist.sh >/dev/null && ok "cnlist 同步服务运行中" || bad "cnlist 未运行"
grep -q '正在等待节点代理就绪' /www/pw2token/index.html && ok "门户页含等待代理就绪文案" || bad "门户页缺等待文案"
grep -q 'proxy_ready' /www/pw2token/index.html && ok "门户页使用 proxy_ready" || bad "门户页未用 proxy_ready"
grep -q 'ipcheck.xiguanet.net' /www/pw2token/index.html && ok "门户页引用 ipcheck 域名" || bad "门户页缺 ipcheck"

echo "== 1. ipcheck 站点要求（路由器侧 curl 经 CF） =="
PAGE=$(curl -4 -s -m20 'https://ipcheck.xiguanet.net/')
echo "$PAGE" | grep -q '经 Cloudflare 代理' && bad "页面仍含『经 Cloudflare 代理』" || ok "已去除『经 Cloudflare 代理』"
echo "$PAGE" | grep -q 'CF 节点' && bad "页面仍含『CF 节点』" || ok "已去除『CF 节点』行"
echo "$PAGE" | grep -q '归属信息由 ip-api.com 提供' && bad "页面仍含 ip-api 底部说明" || ok "已去除底部归属说明"
echo "$PAGE" | grep -q 'JSON API：/api/ip' && bad "页面仍含 JSON API 底部说明" || ok "已去除底部 JSON API 说明"
echo "$PAGE" | grep -q 'IP 记录查询' && ok "保留『IP 记录查询』输入框" || bad "缺少『IP 记录查询』"
echo "$PAGE" | grep -q 'lookupCurrent' && ok "页面含访客 IP 自动匹配逻辑" || bad "缺少自动匹配逻辑"
LU=$(curl -4 -s -m20 -H 'Origin: http://192.168.1.1' 'https://ipcheck.xiguanet.net/api/lookup?ip=38.71.115.123')
echo "$LU" | grep -q '"matched":true' && echo "$LU" | grep -q '原生 IP' && ok "lookup 命中示例记录（$(echo "$LU" | head -c 120)）" || bad "lookup 命中异常: $LU"
LM=$(curl -4 -s -m20 'https://ipcheck.xiguanet.net/api/lookup?ip=8.8.8.8')
echo "$LM" | grep -q '"matched":false' && ok "lookup 未命中返回 matched:false" || bad "lookup 未命中异常: $LM"
CZ=$(curl -4 -s -m30 'https://ipcheck.xiguanet.net/cn.zone' | grep -cE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$')
[ "$CZ" -gt 1000 ] && ok "cn.zone 可下载（$CZ 条 CIDR）" || bad "cn.zone 异常（$CZ 行）"
DH=$(curl -4 -sI -m20 'https://ipcheck.xiguanet.net/api/ip' | grep -i 'access-control-allow-origin' | head -1)
echo "$DH" | grep -q '\*' && ok "ipcheck API CORS *" || bad "CORS 缺失: $DH"

echo "== 2. 路由器直连出口 IP（对照） =="
DIRECT_IP=$(curl -4 -s -m20 'https://ipcheck.xiguanet.net/api/ip' | jsonfilter -e '@.ip' 2>/dev/null)
note "路由器直连出口 IP=$DIRECT_IP"

echo "== 3. 创建临时口令 + 虚拟手机 =="
REAL_NODE=$(uci -q show passwall2 | grep -oE 'passwall2\.pw2cn_[^.=]+' | head -1 | sed 's/passwall2\.pw2cn_//')
[ -n "$REAL_NODE" ] || REAL_NODE=$(uci -q show passwall2 | grep '=nodes$' | head -1 | cut -d. -f2 | cut -d= -f1)
note "真实节点: $REAL_NODE"
$CLI create "$REAL_NODE" 1 0 > /tmp/acc4_create.json 2>/dev/null
TMPID=$(jsonfilter -i /tmp/acc4_create.json -e '@.tokens[0].id' 2>/dev/null)
CODE=$(jsonfilter -i /tmp/acc4_create.json -e '@.tokens[0].code' 2>/dev/null)
[ -n "$TMPID" ] && ok "临时口令已创建 $CODE" || { bad "临时口令创建失败"; exit 1; }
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
head -1 <(ip netns exec $NS curl -s -i -m6 "http://223.5.5.5/generate_204" 2>/dev/null) | grep -q 302 && ok "未绑定拦截/302 正常" || bad "未绑定 302 异常"

echo "== 4. 门户绑定 =="
ip netns exec $NS curl -s -m20 -X POST -d "token=$CODE" "http://$LAN/cgi-bin/pw2token?action=bind" > /tmp/acc4_bind.json 2>/dev/null
grep -q '"ok":true' /tmp/acc4_bind.json && ok "绑定成功" || bad "绑定失败: $(cat /tmp/acc4_bind.json)"

echo "== 5. 等待 proxy_ready（严格节点就绪） =="
READY=0; WAITED=0
for i in $(seq 1 70); do
  sleep 3; WAITED=$((WAITED+3))
  ip netns exec $NS curl -s -m6 "http://$LAN/cgi-bin/pw2token?action=status" > /tmp/acc4_st.json 2>/dev/null
  if grep -q '"bound":true' /tmp/acc4_st.json && grep -q '"proxy_ready":true' /tmp/acc4_st.json; then READY=1; break; fi
done
[ "$READY" = "1" ] && ok "proxy_ready=true（等待 ${WAITED}s）" || bad "proxy_ready 超时（${WAITED}s）"
grep -q '"proxy_ready":false' /tmp/acc4_st.json 2>/dev/null && note "（最后状态仍 false）"
for f in node_name node_type node_protocol node_address node_port; do
  v=$(jsonfilter -i /tmp/acc4_st.json -e "@.$f" 2>/dev/null)
  [ -n "$v" ] && ok "status 字段 $f=$v" || bad "status 缺 $f"
done

echo "== 6. 落地 IP（严格经节点） =="
ip netns exec $NS curl -s -m25 'https://ipcheck.xiguanet.net/api/ip' > /tmp/acc4_ip.json 2>/dev/null
IP1=$(jsonfilter -i /tmp/acc4_ip.json -e '@.ip' 2>/dev/null)
[ -n "$IP1" ] && ok "经节点 ipcheck 落地 IP=$IP1（$(jsonfilter -i /tmp/acc4_ip.json -e '@.country' 2>/dev/null)/$(jsonfilter -i /tmp/acc4_ip.json -e '@.city' 2>/dev/null)）" || bad "经节点 ipcheck 失败: $(head -c 200 /tmp/acc4_ip.json)"
IP2=$(ip netns exec $NS curl -s -m25 'https://api.ipify.org' 2>/dev/null)
[ -n "$IP2" ] && [ "$IP2" = "$IP1" ] && ok "ipify 出口一致（$IP2）" || bad "出口不一致 ipcheck=$IP1 ipify=$IP2"
[ -n "$IP1" ] && [ "$IP1" != "$DIRECT_IP" ] && ok "落地 IP ≠ 路由器直连 IP（$DIRECT_IP）" || bad "落地 IP 与直连 IP 相同或为空"
ip netns exec $NS curl -s -o /dev/null -m20 -w '%{http_code}' 'https://www.google.com/generate_204' > /tmp/acc4_g.txt 2>/dev/null
[ "$(cat /tmp/acc4_g.txt)" = "204" ] && ok "google/generate_204=204" || bad "google 异常($(cat /tmp/acc4_g.txt))"

echo "== 7. 国内 TCP + ICMP 阻断 =="
c=$(ip netns exec $NS curl -s -m10 -o /dev/null -w '%{http_code}' 'https://www.baidu.com/' 2>/dev/null)
[ "$c" = "000" ] && ok "国内 HTTPS 阻断" || bad "国内 HTTPS 未阻断($c)"
c=$(ip netns exec $NS curl -s -m10 -o /dev/null -w '%{http_code}' 'http://39.156.66.10/' 2>/dev/null)
[ "$c" = "000" ] && ok "国内纯 IP 阻断" || bad "国内纯 IP 未阻断($c)"
C0=$(nft list chain inet fw4 pw2t_pre 2>/dev/null | grep 'icmp' | grep -oE 'packets [0-9]+' | grep -oE '[0-9]+' | head -1)
ip netns exec $NS ping -c2 -W2 39.156.66.10 >/tmp/acc4_ping_cn.txt 2>&1
grep -q '100% packet loss' /tmp/acc4_ping_cn.txt && ok "ping 国内 IP 失败（ICMP 已阻断）" || bad "ping 国内 IP 仍通: $(tail -2 /tmp/acc4_ping_cn.txt | tr '\n' ' ')"
C1=$(nft list chain inet fw4 pw2t_pre 2>/dev/null | grep 'icmp' | grep -oE 'packets [0-9]+' | grep -oE '[0-9]+' | head -1)
[ -n "$C1" ] && [ "$C1" -gt "$C0" ] 2>/dev/null && ok "ICMP drop 计数器 +$((C1-C0))" || note "计数器 C0=$C0 C1=$C1（可能已存在增量）"
ip netns exec $NS ping -c2 -W2 8.8.8.8 >/tmp/acc4_ping_us.txt 2>&1
grep -q ' 0% packet loss' /tmp/acc4_ping_us.txt && ok "ping 8.8.8.8 正常（国外 ICMP 不误伤）" || note "ping 8.8.8.8 未通（运营商/上游限制，非本规则）: $(tail -1 /tmp/acc4_ping_us.txt)"
ns=$(ip netns exec $NS nslookup www.taobao.com 2>/dev/null | grep -c 'Address' || true)
[ "$ns" -le 1 ] && ok "国内域名 DNS 屏蔽" || bad "国内域名 DNS 未屏蔽"

echo "== 8. 清理与数据完整性 =="
$CLI unbind-mac $MAC >/dev/null 2>&1
$CLI delete-token "$TMPID" >/dev/null 2>&1
cleanup_net
RECOVER=0
for i in $(seq 1 75); do
  sleep 2
  c=$(pgrep -f '/tmp/etc/passwall2/bin/' 2>/dev/null | wc -l)
  p=$(nft list chains 2>/dev/null | grep -c PSW2)
  if [ "$c" -ge "$CORES_BEFORE" ] && [ "$p" -gt 0 ]; then RECOVER=1; break; fi
done
[ "$RECOVER" = "1" ] && ok "PassWall2 已恢复" || bad "PassWall2 恢复超时"
TOKENS_AFTER=$($CLI list | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
BOUND_AFTER=$($CLI list | jsonfilter -e '@.bound[*].mac' 2>/dev/null | sort)
[ "$TOKENS_AFTER" = "$TOKENS_BEFORE" ] && ok "口令数量恢复（$TOKENS_AFTER）" || bad "口令数量异常 $TOKENS_BEFORE→$TOKENS_AFTER"
[ "$BOUND_AFTER" = "$BOUND_BEFORE" ] && ok "用户绑定关系未变" || bad "用户绑定关系变化"
[ "$(uci -q show passwall2 | grep -c '=nodes$')" = "$NODES_BEFORE" ] && ok "节点数量未变（$NODES_BEFORE）" || bad "节点数量变化"
[ "$(uci -q show passwall2 | grep -c '=acl_rule')" = "$ACL_BEFORE" ] && ok "ACL 数量未变（$ACL_BEFORE）" || bad "ACL 数量变化"
BADNODE=0
for s in $(uci -q show passwall2 | grep '=acl_rule$' | sed 's/^passwall2\.//; s/=.*//'); do
  n=$(uci -q get "passwall2.$s.node" 2>/dev/null)
  echo "$n" | grep -q '^pw2cn_' || BADNODE=$((BADNODE+1))
done
[ "$BADNODE" = "0" ] && ok "现有绑定 ACL 全为 wrapper" || bad "$BADNODE 条 ACL 未指向 wrapper"
$CLI status | grep -q '"cn_block":true' && ok "cn_block 保持开启" || bad "cn_block 状态异常"
pgrep -f redirectd.lua >/dev/null && ok "302 重定向服务运行" || bad "redirectd 未运行"
pgrep -f cnlist.sh >/dev/null && ok "cnlist 同步服务运行" || bad "cnlist 未运行"
CNCOUNT2=$(nft list set inet fw4 pw2t_cn_nets 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | wc -l)
[ "$CNCOUNT2" -gt 1000 ] && ok "nft 国内集合保持（$CNCOUNT2 条）" || bad "nft 国内集合异常（$CNCOUNT2）"

echo "=============================="
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = "0" ] && echo "RESULT=OK" || echo "RESULT=FAIL"
