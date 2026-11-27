#!/bin/sh
# PassWall2 口令器 v0.3.0 最终端到端验收（临时 netns 虚拟手机 + 临时口令）
CLI="lua /usr/share/pw2token/cli.lua"
NS=pw2acc; V0=pw2acc0; V1=pw2acc1
MAC=02:aa:bb:cc:dd:0a; IP=192.168.1.240; LAN=192.168.1.1
TMPID=""
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  [PASS] $*"; }
bad() { FAIL=$((FAIL+1)); echo "  [FAIL] $*"; }
note(){ echo "  ---- $*"; }
cleanup_net(){ ip netns del $NS 2>/dev/null; ip link del $V0 2>/dev/null; rm -rf /etc/netns/$NS 2>/dev/null; }
cleanup_net

echo "== 0. 基线快照 =="
TOKENS_BEFORE=$($CLI list | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
BOUND_BEFORE=$($CLI list | jsonfilter -e '@.bound[*].mac' 2>/dev/null | sort)
NODES_BEFORE=$(uci -q show passwall2 | grep -c '=nodes$')
ACL_BEFORE=$(uci -q show passwall2 | grep -c '=acl_rule')
CORES_BEFORE=$(pgrep -f '/tmp/etc/passwall2/bin/' 2>/dev/null | wc -l)
note "tokens=$TOKENS_BEFORE nodes=$NODES_BEFORE acl=$ACL_BEFORE cores=$CORES_BEFORE"
$CLI status | grep -q '"cn_block":true' && ok "国内阻断开关 cn_block=true" || bad "cn_block 未开启"
cnb=$(uci -q show passwall2 | grep -c 'cn_block')
[ "$cnb" -ge 1 ] && ok "PassWall2 cn_block 分流规则组存在" || bad "cn_block 分流规则组缺失"
grep -q 'ipcheck.xiguanet.net' /www/pw2token/index.html && ok "门户页引用 ipcheck.xiguanet.net" || bad "门户页未引用 ipcheck"
grep -q 'btn-ip-retry' /www/pw2token/index.html && ok "门户页含落地 IP 检测/重试逻辑" || bad "门户页缺少落地 IP 检测"
grep -q 'set-cn-block' /www/pw2token/admin.html && ok "管理页含国内阻断开关" || bad "管理页缺少国内阻断开关"

echo "== 1. 创建临时口令 =="
# 从已被绑定的 wrapper 中反推一个真实节点 id（保证该节点已被使用、wrapper 规则已生成）
REAL_NODE=$(uci -q show passwall2 | grep -oE 'passwall2\.pw2cn_[^.=]+' | head -1 | sed 's/passwall2\.pw2cn_//')
[ -n "$REAL_NODE" ] || REAL_NODE=$(uci -q show passwall2 | grep '=nodes$' | head -1 | cut -d. -f2 | cut -d= -f1)
note "使用真实节点: $REAL_NODE"
$CLI create "$REAL_NODE" 1 0 > /tmp/acc_create.json 2>/dev/null
TMPID=$(jsonfilter -i /tmp/acc_create.json -e '@.tokens[0].id' 2>/dev/null)
CODE=$(jsonfilter -i /tmp/acc_create.json -e '@.tokens[0].code' 2>/dev/null)
NODENAME=$(jsonfilter -i /tmp/acc_create.json -e '@.tokens[0].node_name' 2>/dev/null)
[ -n "$TMPID" ] && ok "临时口令已创建 $CODE ($NODENAME)" || { bad "临时口令创建失败"; exit 1; }

echo "== 2. 虚拟手机 + 未绑定状态 =="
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
ip netns exec $NS curl -s -m6 "http://$LAN/cgi-bin/pw2token?action=status" > /tmp/acc_st0.json 2>/dev/null
grep -q '"in_lan":true' /tmp/acc_st0.json && ok "未绑定：CGI 识别 LAN 客户端" || bad "未绑定：CGI 状态异常"
grep -q '"bound":false' /tmp/acc_st0.json && ok "未绑定：bound=false" || bad "未绑定：状态异常"
head -1 <(ip netns exec $NS curl -s -i -m6 "http://223.5.5.5/generate_204" 2>/dev/null) | grep -q 302 && ok "未绑定：HTTP 302 到门户" || bad "未绑定：HTTP 重定向异常"

echo "== 3. 门户绑定 =="
ip netns exec $NS curl -s -m20 -X POST -d "token=$CODE" "http://$LAN/cgi-bin/pw2token?action=bind" > /tmp/acc_bind.json 2>/dev/null
grep -q '"ok":true' /tmp/acc_bind.json && ok "绑定接口成功" || bad "绑定失败: $(cat /tmp/acc_bind.json)"
echo "  等待 PassWall2 重启并加载新实例（最多 150s）..."
READY=0
for i in $(seq 1 75); do
  sleep 2
  has_nft=$(nft list chain inet passwall2 PSW2_NAT 2>/dev/null | grep -ci "$MAC")
  cores_now=$(pgrep -f '/tmp/etc/passwall2/bin/' 2>/dev/null | wc -l)
  if [ "$has_nft" -ge 1 ] && [ "$cores_now" -gt "$CORES_BEFORE" ]; then READY=1; note "就绪耗时 ${i}0s 左右 (cores=$cores_now)"; break; fi
done
[ "$READY" = "1" ] && ok "PassWall2 新实例就绪" || bad "PassWall2 重启超时"

echo "== 4. ACL 指向分流 wrapper =="
SEC=$(uci -q show passwall2 | grep -E '=acl_rule$' | while read -r l; do s=${l%%=*}; s=${s##*.}; uci -q get "passwall2.$s.sources" | grep -qi "$MAC" && echo "$s"; done | head -1)
note "ACL 段: $SEC"
ACL_NODE=$(uci -q get "passwall2.$SEC.node" 2>/dev/null)
echo "$ACL_NODE" | grep -q "^pw2cn_$REAL_NODE$" && ok "ACL node 映射到 wrapper ($ACL_NODE)" || bad "ACL node 异常: $ACL_NODE"
for f in /tmp/etc/passwall2/acl/${SEC}.json; do
  [ -f "$f" ] && grep -q 'geosite-cn' "$f" && grep -q 'geoip-cn' "$f" && grep -q 'reject' "$f" && ok "生成配置含 geosite:cn/geoip:cn → reject" || bad "生成配置缺少国内 reject 规则"
done

echo "== 5. 门户状态：节点详情字段 =="
ip netns exec $NS curl -s -m6 "http://$LAN/cgi-bin/pw2token?action=status" > /tmp/acc_st1.json 2>/dev/null
grep -q '"bound":true' /tmp/acc_st1.json && ok "状态 bound=true" || bad "状态 bound 异常"
for f in node_name node_type node_protocol node_address node_port; do
  v=$(jsonfilter -i /tmp/acc_st1.json -e "@.$f" 2>/dev/null)
  [ -n "$v" ] && ok "状态包含 $f=$v" || bad "状态缺少 $f"
done
grep -q 'ipcheck.xiguanet.net' /www/pw2token/index.html && ok "门户页含 ipcheck 域名" || bad "门户页缺 ipcheck"

echo "== 6. 落地 IP 检测（经节点） =="
ip netns exec $NS curl -s -m20 "https://ipcheck.xiguanet.net/api/ip" > /tmp/acc_ipcheck.json 2>/dev/null
IP1=$(jsonfilter -i /tmp/acc_ipcheck.json -e '@.ip' 2>/dev/null)
OK1=$(jsonfilter -i /tmp/acc_ipcheck.json -e '@.ok' 2>/dev/null)
[ "$OK1" = "true" ] && [ -n "$IP1" ] && ok "ipcheck API 返回落地 IP=$IP1（$(jsonfilter -i /tmp/acc_ipcheck.json -e '@.country' 2>/dev/null)/$(jsonfilter -i /tmp/acc_ipcheck.json -e '@.city' 2>/dev/null)）" || bad "ipcheck API 失败: $(head -c 200 /tmp/acc_ipcheck.json)"
IP2=$(ip netns exec $NS curl -s -m20 "https://api.ipify.org" 2>/dev/null)
[ -n "$IP2" ] && [ "$IP2" = "$IP1" ] && ok "ipify 出口 IP 一致 ($IP2)" || bad "出口 IP 不一致 ipcheck=$IP1 ipify=$IP2"

echo "== 7. 国外可访问 =="
c=$(ip netns exec $NS curl -s -m20 -o /dev/null -w '%{http_code}' "https://www.google.com/generate_204" 2>/dev/null)
[ "$c" = "204" ] && ok "google/generate_204=204" || bad "google 异常 ($c)"

echo "== 8. 国内域名/IP 全部阻断 =="
c=$(ip netns exec $NS curl -s -m10 -o /dev/null -w '%{http_code}' "https://www.baidu.com/" 2>/dev/null)
[ "$c" = "000" ] && ok "https://www.baidu.com 被阻断 (000)" || bad "baidu https 未阻断 ($c)"
c=$(ip netns exec $NS curl -s -m10 -o /dev/null -w '%{http_code}' "http://www.qq.com/" 2>/dev/null)
[ "$c" = "000" ] && ok "http://www.qq.com 被阻断 (000)" || bad "qq http 未阻断 ($c)"
c=$(ip netns exec $NS curl -s -m10 -o /dev/null -w '%{http_code}' "http://39.156.66.10/" 2>/dev/null)
[ "$c" = "000" ] && ok "国内纯 IP 39.156.66.10 被阻断 (000)" || bad "国内纯 IP 未阻断 ($c)"
ns=$(ip netns exec $NS nslookup www.taobao.com 2>/dev/null | grep -c 'Address' || true)
[ "$ns" -le 1 ] && ok "国内域名 DNS 被屏蔽（无有效 A 记录）" || bad "国内域名 DNS 未被屏蔽"

echo "== 9. 清理临时数据并校验用户数据 =="
$CLI unbind-mac $MAC >/dev/null 2>&1
$CLI delete-token "$TMPID" >/dev/null 2>&1
cleanup_net
echo "  等待 PassWall2 恢复..."
RECOVER=0
for i in $(seq 1 75); do
  sleep 2
  c=$(pgrep -f '/tmp/etc/passwall2/bin/' 2>/dev/null | wc -l)
  p=$(nft list chains 2>/dev/null | grep -c PSW2)
  if [ "$c" -ge "$CORES_BEFORE" ] && [ "$p" -gt 0 ]; then RECOVER=1; note "恢复耗时约 $((i*2))s (cores=$c PSW2=$p)"; break; fi
done
[ "$RECOVER" = "1" ] && ok "PassWall2 已恢复运行" || bad "PassWall2 恢复超时"
TOKENS_AFTER=$($CLI list | jsonfilter -e '@.tokens[*].id' 2>/dev/null | wc -l)
BOUND_AFTER=$($CLI list | jsonfilter -e '@.bound[*].mac' 2>/dev/null | sort)
[ "$TOKENS_AFTER" = "$TOKENS_BEFORE" ] && ok "口令数量已恢复（$TOKENS_AFTER）" || bad "口令数量异常 $TOKENS_BEFORE -> $TOKENS_AFTER"
[ "$BOUND_AFTER" = "$BOUND_BEFORE" ] && ok "用户绑定关系未变（$(echo $BOUND_AFTER | tr '\n' ' ')）" || bad "用户绑定关系变化"
NODES_AFTER=$(uci -q show passwall2 | grep -c '=nodes$')
[ "$NODES_AFTER" = "$NODES_BEFORE" ] && ok "节点数量未变（$NODES_AFTER）" || bad "节点数量变化 $NODES_BEFORE -> $NODES_AFTER"
# 用户已绑定设备仍指向 wrapper
BADNODE=0
for s in $(uci -q show passwall2 | grep '=acl_rule$' | sed 's/^passwall2\.//; s/=.*//'); do
  n=$(uci -q get "passwall2.$s.node" 2>/dev/null)
  echo "$n" | grep -q '^pw2cn_' || BADNODE=$((BADNODE+1))
done
[ "$BADNODE" = "0" ] && ok "现有绑定 ACL 全部指向 wrapper" || bad "$BADNODE 条用户 ACL 未指向 wrapper"
pgrep -f redirectd.lua >/dev/null && ok "302 重定向服务运行中" || bad "redirectd 未运行"
pgrep -f '/tmp/etc/passwall2/bin/' >/dev/null && ok "PassWall2 核心运行中" || bad "PassWall2 核心未运行"

echo "=============================="
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = "0" ] && echo "RESULT=OK" || echo "RESULT=FAIL"
