#!/bin/sh
# PassWall2 口令器 —— 功能测试（CLI + 管理接口）
# 运行: sh /tmp/pw2token-install/tests/features_test.sh
# 覆盖: 批量生成/多节点/口令换绑/设备换口令/有效期/白名单/关闭门户/管理接口

CLI="lua /usr/share/pw2token/cli.lua"
BASE=http://127.0.0.1
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  [PASS] $*"; }
bad() { FAIL=$((FAIL+1)); echo "  [FAIL] $*"; }

q() { $CLI "$@"; }
AF() { # API helper: AF '<json>' -> prints response
	curl -s -m 20 -b /tmp/pw2t_lc.txt -H 'Content-Type: application/json' -d "$1" "$BASE/cgi-bin/luci/admin/services/pw2token/api"
}

cleanup_all() {
	# 删除测试期间创建的口令
	for id in $($CLI list | jsonfilter -e '@.tokens[*].id' 2>/dev/null); do
		$CLI delete-token "$id" >/dev/null 2>&1
	done
	$CLI unbind-mac 02:aa:bb:cc:dd:02 >/dev/null 2>&1
	$CLI unbind-mac 02:aa:bb:cc:dd:03 >/dev/null 2>&1
	$CLI set-enabled 0 >/dev/null 2>&1
}

echo "== 0. 登录管理接口 =="
rm -f /tmp/pw2t_lc.txt
curl -s -o /dev/null -c /tmp/pw2t_lc.txt -d 'luci_username=root&luci_password=root' "$BASE/cgi-bin/luci/"
grep -q sysauth /tmp/pw2t_lc.txt && ok "登录成功" || { bad "登录失败"; exit 1; }
cleanup_all
$CLI set-enabled 1 >/dev/null 2>&1

echo "== 1. 批量生成口令（多节点 + 直连 + 有效期） =="
NODES=$($CLI nodes | jsonfilter -e '@.nodes[*].id' 2>/dev/null | grep -v '^_direct$' | head -2 | tr '\n' ',' | sed 's/,$//')
note_nodes=$NODES
[ -n "$NODES" ] && ok "取到节点: $NODES" || bad "没有 PassWall2 节点"
AF "{\"action\":\"create\",\"nodes\":\"$NODES,_direct\",\"count\":2,\"validity\":30}" > /tmp/pw2t_create.json
CNT=$(jsonfilter -i /tmp/pw2t_create.json -e '@.count' 2>/dev/null)
[ "$CNT" = "6" ] && ok "批量生成 6 个口令（2 节点 x2 + 直连 x2）" || bad "生成数量异常: $CNT ($(cat /tmp/pw2t_create.json))"
# 校验有效期字段落库
V=$(jsonfilter -i /tmp/pw2t_create.json -e '@.tokens[0].validity_min' 2>/dev/null)
[ "$V" = "30" ] && ok "有效期字段=30 分钟" || bad "有效期字段异常: $V"

echo "== 2. 口令绑定 → 换绑 =="
T1=$($CLI list | jsonfilter -e '@.tokens[0].code' 2>/dev/null)
T1NODE=$($CLI list | jsonfilter -e '@.tokens[0].node_id' 2>/dev/null)
T2=$($CLI list | jsonfilter -e '@.tokens[1].code' 2>/dev/null)
T1ID=$($CLI list | jsonfilter -e '@.tokens[0].id' 2>/dev/null)
$CLI bind "$T1" 02:aa:bb:cc:dd:02 192.168.1.222 phone-A >/dev/null 2>&1
MAC1=$($CLI list | jsonfilter -e '@.bound[0].mac' 2>/dev/null)
[ "$MAC1" = "02:aa:bb:cc:dd:02" ] && ok "口令 T1 绑定到 phone-A" || bad "绑定失败: $MAC1"
# 另一台设备用同一口令 → 拒绝（不顶替）
BIND_ERR=$($CLI bind "$T1" 02:aa:bb:cc:dd:03 192.168.1.223 phone-B 2>&1)
echo "$BIND_ERR" | grep -q '已被' && ok "同口令换设备被拒绝并提示" || bad "同口令换设备未被拒绝: $BIND_ERR"
MAC2=$($CLI list | jsonfilter -e '@.bound[0].mac' 2>/dev/null)
[ "$MAC2" = "02:aa:bb:cc:dd:02" ] && ok "原绑定 phone-A 未被顶替" || bad "原绑定被改动: $MAC2"
# phone-B 用未使用的 T2 绑定 → 成功；两设备各保留一条绑定
$CLI bind "$T2" 02:aa:bb:cc:dd:03 192.168.1.223 phone-B >/dev/null 2>&1
BN=$($CLI list | jsonfilter -e '@.bound[*].mac' 2>/dev/null)
echo "$BN" | grep -q "02:aa:bb:cc:dd:03" && ok "phone-B 改用 T2 绑定成功" || bad "phone-B 绑定 T2 失败"
echo "$BN" | grep -q "02:aa:bb:cc:dd:02" && ok "phone-A 仍保留 T1 绑定" || bad "phone-A 绑定丢失"

echo "== 3. ACL 规则内容校验 =="
SEC=$(uci -q show passwall2 | grep "pw2t_$T1ID" | head -1 | cut -d. -f2 | cut -d= -f1)
[ -n "$SEC" ] || SEC=$($CLI list | jsonfilter -e '@.bound[0].id' 2>/dev/null)
SEC="pw2t_$SEC"
uci -q show passwall2.$SEC 2>/dev/null | grep -q "node='$T1NODE'" && ok "ACL 指向正确节点 ($T1NODE)" || bad "ACL 节点不正确"
uci -q get passwall2.@global[0].acl_enable | grep -q 1 && ok "ACL 总开关=1" || bad "ACL 总开关未开"

echo "== 4. 直连口令 → ACL mode=0 =="
TDC=$(lua -e 'local c = require "pw2token"; local st = c.load(); for _, t in ipairs(st.tokens) do if t.node_id == "_direct" and t.state == "unused" then print(t.code); break end end' 2>/dev/null)
if [ -n "$TDC" ]; then
	$CLI bind "$TDC" 02:aa:bb:cc:dd:02 192.168.1.222 phone-A >/dev/null 2>&1
	DSEC=$(uci -q show passwall2 | grep -F "口令器 $TDC" | head -1 | cut -d. -f2 | cut -d= -f1)
	if [ -n "$DSEC" ]; then
		mode=$(uci -q get passwall2.$DSEC.mode)
		[ "$mode" = "0" ] && ok "直连口令 ACL mode=0（不代理）" || bad "直连口令 mode 异常: $mode"
	else
		bad "未找到直连口令的 ACL 段"
	fi
	$CLI unbind-mac 02:aa:bb:cc:dd:02 >/dev/null 2>&1
else
	bad "未找到直连口令"
fi

echo "== 5. 有效期过期自动解绑 =="
TEXP=$($CLI list | jsonfilter -e '@.tokens[1].id' 2>/dev/null)
TEXPC=$($CLI list | jsonfilter -e '@.tokens[1].code' 2>/dev/null)
$CLI bind "$TEXPC" 02:aa:bb:cc:dd:05 192.168.1.225 phone-C >/dev/null 2>&1
lua -e '
local core = require "pw2token"
local st = core.load()
for _, t in ipairs(st.tokens) do
  if t.state == "bound" then t.expires_at = os.time() - 5 end
end
core.save(st)
' >/dev/null 2>&1
$CLI sync >/dev/null 2>&1
sleep 1
BOUND=$($CLI list | jsonfilter -e '@.bound[*].mac' 2>/dev/null)
echo "$BOUND" | grep -q '02:aa:bb:cc:dd:05' && bad "过期口令没有自动解绑" || ok "过期口令已自动解绑"

echo "== 6. 白名单 =="
AF '{"action":"settings_save","enabled":"1","token_length":"6","default_validity_min":"0","portal_title":"网络口令绑定","portal_desc":"请输入管理员提供的口令","portal_footer":"联系管理员","whitelist":"aa:bb:cc:dd:ee:ff\n11:22:33:44:55:66"}' >/dev/null
nft list set inet fw4 pw2t_allow_macs 2>/dev/null | grep -qi 'aa:bb:cc:dd:ee:ff' && ok "白名单 MAC 已进入防火墙集合" || bad "白名单未生效"
WL=$($CLI settings | jsonfilter -e '@.settings.whitelist[0]' 2>/dev/null)
[ "$WL" = "aa:bb:cc:dd:ee:ff" ] && ok "白名单已持久化" || bad "白名单持久化异常: $WL"

echo "== 7. 关闭门户后应放行所有设备 =="
$CLI set-enabled 0 >/dev/null 2>&1
sleep 1
nft list set inet fw4 pw2t_enforce_nets 2>/dev/null | grep -q '192.168.1.0/24' && bad "关闭后 enforce 集合仍存在" || ok "关闭门户后不再强制阻断"
$CLI set-enabled 1 >/dev/null 2>&1

echo "== 8. 管理接口动作 =="
AF '{"action":"extend","id":"'"$T1ID"'","minutes":60}' > /tmp/pw2t_ext.json
jsonfilter -i /tmp/pw2t_ext.json -e '@.ok' 2>/dev/null | grep -q true && ok "延长有效期接口正常" || bad "延长接口异常"
AF '{"action":"unbind","ids":"'"$T1ID"'"}' > /tmp/pw2t_unb.json
jsonfilter -i /tmp/pw2t_unb.json -e '@.ok' 2>/dev/null | grep -q true && ok "解绑接口正常" || bad "解绑接口异常"
AF '{"action":"repair"}' > /tmp/pw2t_rep.json
jsonfilter -i /tmp/pw2t_rep.json -e '@.ok' 2>/dev/null | grep -q true && ok "修复接口正常" || bad "修复接口异常"
AF '{"action":"delete","ids":"'"$T1ID"'"}' > /tmp/pw2t_del.json
jsonfilter -i /tmp/pw2t_del.json -e '@.ok' 2>/dev/null | grep -q true && ok "删除口令接口正常" || bad "删除接口异常"

echo "== 9. 清理 =="
cleanup_all
echo "=============================="
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = "0" ] && echo "RESULT=OK" || echo "RESULT=FAIL"
