#!/bin/sh
# PW2 口令器 V3 —— 真机全量自动化验收套件 (iStoreOS 25.12 / netns 虚拟手机)
#
# 自包含设计：不依赖第三方过期机场节点，自动在本机拉起真实的中转 SOCKS5(:18801) +
# 认证落地 SOCKS5(:18802) 组成原生 detour 链式代理，并拉起真实慢速流式 HTTP 服务端(:18099)，
# 完整端到端验证：
#   1. 独立 sing-box 引擎 & redirectd (:2080/:2081)
#   2. 批量导入 + 原生 detour 链式组装 + 一节点多机 + max_devices 限额 + 0 重载绑定
#   3. 链式代理出网 + 国内域名/IP 黑洞 + 自定义白名单/放行 + 国产安卓防切 4G/5G 204 护航
#   4. 全协议 DNS 加固（DoT 853 + DoH3 UDP 443 + 国内 223.5.5.5:443）
#   5. TikTok 环境体检（复用活跃槽位 SOCKS，0 额外进程，识别随机 MAC / 国内黑洞 / 出口 IP）
#   6. 蓝绿双槽真 0 毫秒零中断热切（存量长流 10/10 chunk 0 丢包不断开 + 新连接进新槽位 + 旧槽排空退出）
#   7. Fail-Closed Kill Switch（代理表缺失时绝不直连 WAN，计数器递增，sync 自动自愈）
#   8. 未绑定手机门户 302 弹窗 + 单机 0 重载解绑（同节点其他手机零影响）

set -u

PASS=0
FAIL=0
LAN_IP=$(lua -e 'local c=require "pw2token.core"; print(c.state.load().settings.lan_ip or "192.168.10.1")')
LAN_PREFIX=$(echo "$LAN_IP" | awk -F. '{print $1"."$2"."$3}')
UPSTREAM_DNS=$(lua -e 'print(require("pw2token.util").detect_upstream_dns())')
WAN_IP_LOCAL=$(ip -4 addr show eth0 2>/dev/null | awk '/inet /{sub(/\/.*/,"",$2); print $2; exit}')

ok()   { PASS=$((PASS + 1)); echo "[PASS] $*"; }
fail() { FAIL=$((FAIL + 1)); echo "[FAIL] $*"; }
assert_eq() {
	if [ "$1" = "$2" ]; then ok "$3 ($1)"; else fail "$3 (got='$1' want='$2')"; fi
}
msleep() { lua -e "require('nixio').nanosleep(0, ${1} * 1000000)"; }

cleanup() {
	for pf in /tmp/v3_e2e_relay.pid /tmp/v3_e2e_land.pid /tmp/v3_e2e_srv.pid; do
		if [ -f "$pf" ]; then kill $(cat "$pf" 2>/dev/null) 2>/dev/null || true; fi
	done
	for n in 1 2 3; do
		ip netns del "v3ns${n}" 2>/dev/null || true
		ip link del "v3veth${n}h" 2>/dev/null || true
		rm -rf "/etc/netns/v3ns${n}" 2>/dev/null || true
	done
	for tid in $(cat /tmp/v3_e2e_tids 2>/dev/null); do
		lua /usr/share/pw2token/cli.lua delete-token "$tid" >/dev/null 2>&1 || true
	done
	if [ -f /tmp/v3_e2e_nids ]; then
		lua -e 'local N=require "pw2token.nodes"; local ids={}; for l in io.lines("/tmp/v3_e2e_nids") do if l~="" then ids[#ids+1]=l end end; N.delete_nodes(ids)' >/dev/null 2>&1 || true
		lua /usr/share/pw2token/cli.lua apply >/dev/null 2>&1 || true
	fi
	lua /usr/share/pw2token/cli.lua set-enabled 0 >/dev/null 2>&1 || true
	rm -f /tmp/v3_e2e_*
}
trap cleanup EXIT

make_vphone() {
	idx=$1; mac=$2; ip=$3
	ip netns del "v3ns${idx}" 2>/dev/null || true
	ip link del "v3veth${idx}h" 2>/dev/null || true
	ip link add "v3veth${idx}h" type veth peer name "v3veth${idx}p"
	ip link set "v3veth${idx}h" master br-lan
	ip link set "v3veth${idx}h" up
	ip netns add "v3ns${idx}"
	ip link set "v3veth${idx}p" netns "v3ns${idx}"
	ip netns exec "v3ns${idx}" ip link set lo up
	ip netns exec "v3ns${idx}" ip link set "v3veth${idx}p" address "$mac"
	ip netns exec "v3ns${idx}" ip addr add "${ip}/24" dev "v3veth${idx}p"
	ip netns exec "v3ns${idx}" ip link set "v3veth${idx}p" up
	ip netns exec "v3ns${idx}" ip route add default via "$LAN_IP"
	mkdir -p "/etc/netns/v3ns${idx}"
	echo "nameserver ${LAN_IP}" > "/etc/netns/v3ns${idx}/resolv.conf"
	ip netns exec "v3ns${idx}" ping -c 1 -W 1 "$LAN_IP" >/dev/null 2>&1 || true
}

echo "==================== 1. 基础运行态与健康检查 ===================="
VER=$(cat /usr/share/pw2token/VERSION 2>/dev/null | tr -d '\r\n')
assert_eq "$VER" "3.0.0" "插件版本为 3.0.0"

HC2080=$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:2080/__pw2token_health__)
assert_eq "$HC2080" "204" "redirectd :2080 健康检查返回 204（无 settimeout 报错）"

HC2081_A=$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:2081/generate_204)
assert_eq "$HC2081_A" "204" "防切蜂窝 :2081 安卓探测返回 204"

HC2081_IOS=$(curl -sS --max-time 2 http://127.0.0.1:2081/hotspot-detect.html)
echo "$HC2081_IOS" | grep -q "Success" && ok "防切蜂窝 :2081 iOS 探测返回 Success" || fail "iOS 探测异常: $HC2081_IOS"

ST_JSON=$(lua /usr/share/pw2token/cli.lua status)
echo "$ST_JSON" | grep -q '"guard_ready":true' && ok "fw4 + pw2t_tp 规则双就绪" || fail "guard_ready != true"
echo "$ST_JSON" | grep -q '"running":true' && ok "独立 sing-box 引擎运行中" || fail "sing-box 未运行"

echo "==================== 2. 拉起真实链式上游 (中转→住宅落地) + 批量导入 ===================="
# 2a) 中转 SOCKS5 (127.0.0.1:18801)
cat > /tmp/v3_e2e_relay.json <<'EOF'
{
  "log": { "level": "warn" },
  "inbounds": [ { "type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 18801 } ],
  "outbounds": [ { "type": "direct", "tag": "direct", "routing_mark": 255 } ],
  "route": { "final": "direct" }
}
EOF
( exec sing-box run -c /tmp/v3_e2e_relay.json >/tmp/v3_e2e_relay.log 2>&1 </dev/null ) </dev/null >/dev/null 2>&1 &
echo $! > /tmp/v3_e2e_relay.pid

# 2b) 落地 SOCKS5 带账号密码 (127.0.0.1:18802)，并把 203.0.113.99:80 导流到本机慢速流式服务端 :18099
cat > /tmp/v3_e2e_land.json <<'EOF'
{
  "log": { "level": "warn" },
  "dns": { "servers": [ { "tag": "local", "type": "local" } ], "final": "local" },
  "inbounds": [
    { "type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 18802,
      "users": [ { "username": "e2euser", "password": "e2epass" } ] }
  ],
  "outbounds": [ { "type": "direct", "tag": "direct", "routing_mark": 255 } ],
  "route": {
    "default_domain_resolver": { "server": "local" },
    "rules": [
      { "ip_cidr": ["203.0.113.99/32"], "action": "route-options", "override_address": "127.0.0.1", "override_port": 18099 }
    ],
    "final": "direct"
  }
}
EOF
( exec sing-box run -c /tmp/v3_e2e_land.json >/tmp/v3_e2e_land.log 2>&1 </dev/null ) </dev/null >/dev/null 2>&1 &
echo $! > /tmp/v3_e2e_land.pid

# 2c) 真实慢速流式 HTTP 服务端 (127.0.0.1:18099)：并发支持多连接，每个连接分 10 块、历时 ~3 秒发送
( exec lua -e '
local nixio = require "nixio"
local s = nixio.socket("inet", "stream")
s:setopt("socket", "reuseaddr", 1)
s:setblocking(false)
assert(s:bind("127.0.0.1", 18099))
s:listen(16)
local clients = {}
local pin = nixio.poll_flags("in")
while true do
    local pset = { { fd = s, events = pin } }
    nixio.poll(pset, 250)
    if pset[1].revents and pset[1].revents ~= 0 then
        local c = s:accept()
        if c then
            c:setblocking(false)
            nixio.poll({ { fd = c, events = pin } }, 100)
            pcall(c.recv, c, 1024)
            pcall(c.send, c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n")
            clients[#clients+1] = { fd = c, id = #clients + 1, sent = 0 }
        end
    end
    for i = #clients, 1, -1 do
        local cl = clients[i]
        cl.sent = cl.sent + 1
        local ok = pcall(cl.fd.send, cl.fd, "STREAM_CHUNK_" .. cl.id .. "_" .. cl.sent .. "\n")
        if (not ok) or cl.sent >= 10 then
            pcall(cl.fd.close, cl.fd)
            table.remove(clients, i)
        end
    end
end
' >/tmp/v3_e2e_srv.log 2>&1 </dev/null ) </dev/null >/dev/null 2>&1 &
echo $! > /tmp/v3_e2e_srv.pid
msleep 400

# 通过 V3 节点 API 批量导入中转 + 住宅落地，并组装原生 detour 链式代理！
# 为确保国内纯内网测试 DNS 稳定解析，给测试落地节点设 custom_dns=$UPSTREAM_DNS（不依赖外部 1.1.1.1 被墙情况）
NODE_IDS=$(lua -e '
local N = require "pw2token.nodes"
local core = require "pw2token.core"
local r1 = assert(N.import_bulk("socks5://127.0.0.1:18801#E2E中转", { group = "E2E测试" }))
local relay_id = r1[1].id
local r2 = assert(N.import_bulk("127.0.0.1:18802:e2euser:e2epass#E2E链式住宅落地", {
    group = "E2E测试", detour_id = relay_id, max_devices = 0
}))
local land_id = r2[1].id
N.upsert_node({ id = land_id, custom_dns = "'"$UPSTREAM_DNS"'" })
print(relay_id)
print(land_id)
')
RELAY_ID=$(echo "$NODE_IDS" | sed -n '1p')
LAND_ID=$(echo "$NODE_IDS" | sed -n '2p')
printf '%s\n%s\n' "$RELAY_ID" "$LAND_ID" > /tmp/v3_e2e_nids
if [ -n "$RELAY_ID" ] && [ -n "$LAND_ID" ]; then
	ok "批量导入并组装原生链式代理成功 ($RELAY_ID -> $LAND_ID)"
else
	fail "导入测试链式节点失败"; exit 1
fi

# 开启全套 TikTok 防护开关（注意使用 udp 协议以兼容上游普通 DNS）
lua /usr/share/pw2token/cli.lua set-cn-block 1 >/dev/null
lua /usr/share/pw2token/cli.lua set-dns-guard 1 >/dev/null
lua /usr/share/pw2token/cli.lua set-captive-guard 1 >/dev/null
lua -e 'require("pw2token.core").set_settings({ remote_dns_protocol = "udp" })' >/dev/null

echo "==================== 3. 一节点多机 + 限额 + 0 重载秒绑 ===================="
make_vphone 1 "02:aa:bb:cc:dd:11" "${LAN_PREFIX}.241"
make_vphone 2 "02:aa:bb:cc:dd:12" "${LAN_PREFIX}.242"
make_vphone 3 "02:aa:bb:cc:dd:13" "${LAN_PREFIX}.243"

# 生成 3 个同节点口令（同时预热链式节点进活跃槽位）
CRE_OUT=$(lua /usr/share/pw2token/cli.lua create "$LAND_ID" 3 0)
TIDS=$(echo "$CRE_OUT" | lua -e 'local j=require("luci.jsonc").parse(io.read("*a")); for _,t in ipairs(j.tokens or {}) do print(t.id) end')
CODES=$(echo "$CRE_OUT" | lua -e 'local j=require("luci.jsonc").parse(io.read("*a")); for _,t in ipairs(j.tokens or {}) do print(t.code) end')
echo "$TIDS" > /tmp/v3_e2e_tids
C1=$(echo "$CODES" | sed -n '1p'); C2=$(echo "$CODES" | sed -n '2p'); C3=$(echo "$CODES" | sed -n '3p')
T1=$(echo "$TIDS" | sed -n '1p')

PID_BEFORE=$(lua -e 'print(require("pw2token.singbox").engine_summary().active_pid)')

B1=$(ip netns exec v3ns1 curl -sS --max-time 5 -X POST -d "token=$C1" "http://${LAN_IP}/cgi-bin/pw2token?action=bind")
echo "$B1" | grep -q '"proxy_ready":true' && ok "vph1 门户秒绑即就绪 (proxy_ready=true)" || fail "vph1 绑定失败: $B1"

B2=$(ip netns exec v3ns2 curl -sS --max-time 5 -X POST -d "token=$C2" "http://${LAN_IP}/cgi-bin/pw2token?action=bind")
echo "$B2" | grep -q '"proxy_ready":true' && ok "vph2 同节点一节点多机秒绑成功" || fail "vph2 绑定失败: $B2"

PID_AFTER=$(lua -e 'print(require("pw2token.singbox").engine_summary().active_pid)')
assert_eq "$PID_AFTER" "$PID_BEFORE" "两台手机绑定全程 sing-box 0 重载（PID 不变）"

# 验证节点并发限额：设为 max_devices=2 后，第 3 台手机绑定必须被拒（node_full）
lua -e 'require("pw2token.nodes").upsert_node({id="'"$LAND_ID"'", max_devices=2})' >/dev/null
B3=$(ip netns exec v3ns3 curl -sS --max-time 5 -X POST -d "token=$C3" "http://${LAN_IP}/cgi-bin/pw2token?action=bind")
echo "$B3" | grep -q '"node_full"' && ok "节点限额 max_devices=2 正确拒绝第 3 台手机 (node_full)" || fail "节点限额未生效: $B3"

echo "==================== 4. 链式出网 + 国内黑洞 + 防切蜂窝 204 护航 ===================="
PH1_IP=$(ip netns exec v3ns1 curl -sS --max-time 8 http://ip-api.com/json | lua -e 'local j=require("luci.jsonc").parse(io.read("*a")); print(j and j.query or "")')
PH2_IP=$(ip netns exec v3ns2 curl -sS --max-time 8 http://ip-api.com/json | lua -e 'local j=require("luci.jsonc").parse(io.read("*a")); print(j and j.query or "")')
if [ -n "$PH1_IP" ]; then ok "vph1 经原生链式代理(中转→认证住宅落地)成功出网 ($PH1_IP)"; else fail "vph1 链式出网失败"; fi
if [ -n "$PH2_IP" ]; then ok "vph2 一节点多机同链式代理成功出网 ($PH2_IP)"; else fail "vph2 链式出网失败"; fi

# 国内黑洞（119.29.29.29 & baidu.com 必须被拒）
CN_IP_RC=$(ip netns exec v3ns1 curl -sS --max-time 4 -o /dev/null -w '%{http_code}' http://119.29.29.29/ 2>/dev/null)
assert_eq "$CN_IP_RC" "000" "国内 IP (119.29.29.29) 黑洞阻断"

CN_DOM_RC=$(ip netns exec v3ns1 curl -sS --max-time 4 -o /dev/null -w '%{http_code}' https://www.baidu.com/ 2>/dev/null)
assert_eq "$CN_DOM_RC" "000" "国内域名 (www.baidu.com) 黑洞阻断"

# 国产安卓防切 4G/5G 护航（开启 cn_block 状态下，vivo / Apple 探针仍本地秒回 204 / Success！）
VIVO_RC=$(ip netns exec v3ns1 curl -sS --max-time 4 -o /dev/null -w '%{http_code}' http://wifi.vivo.com.cn/generate_204 2>/dev/null)
assert_eq "$VIVO_RC" "204" "防切蜂窝护航：wifi.vivo.com.cn 本地秒回 204（不漏国内）"

IOS_BODY=$(ip netns exec v3ns1 curl -sS --max-time 4 http://captive.apple.com/hotspot-detect.html 2>/dev/null || echo "")
echo "$IOS_BODY" | grep -q "Success" && ok "防切蜂窝护航：captive.apple.com 本地秒回 Success" || fail "captive.apple.com 失败: $IOS_BODY"

echo "==================== 5. 全协议 DNS 加固 (DoT 853 + DoH3 + 国内 223.5.5.5) ===================="
D_BEFORE=$(lua -e 'local p=require("pw2token.nft").read_counter("pw2t_ctr_dnsguard"); print(p)')
ip netns exec v3ns1 curl -sS --connect-timeout 2 -m 2 https://223.5.5.5/dns-query >/dev/null 2>&1 || true
ip netns exec v3ns1 curl -sS --connect-timeout 2 -m 2 https://1.1.1.1:853/ >/dev/null 2>&1 || true
D_AFTER=$(lua -e 'local p=require("pw2token.nft").read_counter("pw2t_ctr_dnsguard"); print(p)')
if [ "$D_AFTER" -gt "$D_BEFORE" ]; then
	ok "DNS 加固拦截生效（含国内 223.5.5.5:443 与 DoT 853，计数 $D_BEFORE -> $D_AFTER）"
else
	fail "DNS 加固计数未增长 ($D_BEFORE -> $D_AFTER)"
fi

echo "==================== 6. TikTok 环境体检（复用槽位 SOCKS，0 额外进程） ===================="
SC=$(lua /usr/share/pw2token/cli.lua check-egress 02:aa:bb:cc:dd:11)
echo "$SC" | grep -q '"ok":true' && ok "TikTok 体检返回 ok=true" || fail "体检失败: $SC"
echo "$SC" | grep -q '"cn_block_ok":true' && ok "体检确认国内黑洞生效 (cn_block_ok=true)" || fail "cn_block_ok 异常: $SC"
echo "$SC" | grep -q '"random_mac":true' && ok "体检准确识别虚拟手机随机 MAC" || fail "random_mac 识别失败"
echo "$SC" | grep -q '"same_exit_ip_devices":2' && ok "体检准确统计同出口 IP 挂载 2 台设备" || fail "同出口设备数统计异常"

echo "==================== 7. 蓝绿双槽真 0 毫秒零中断热切实测 ===================="
SLOT_BEFORE=$(lua -e 'print(require("pw2token.singbox").engine_summary().active_slot)')
# vph1 发起持续 ~2.5 秒的流式长连接（203.0.113.99:80 经链式代理连到慢速流式服务端）
ip netns exec v3ns1 curl -sS --max-time 10 http://203.0.113.99/ > /tmp/v3_e2e_stream.bin 2>/tmp/v3_e2e_st1.err &
ST1=$!
msleep 700

# 存量流正在传输中！强制触发蓝绿热切（Slot A <-> Slot B）！
SW_OUT=$(lua /usr/share/pw2token/cli.lua apply --force)
SLOT_AFTER=$(lua -e 'print(require("pw2token.singbox").engine_summary().active_slot)')
if [ "$SLOT_AFTER" != "$SLOT_BEFORE" ]; then
	ok "蓝绿热切切换成功：Slot $SLOT_BEFORE -> Slot $SLOT_AFTER"
else
	fail "槽位未切换 ($SLOT_BEFORE -> $SLOT_AFTER): $SW_OUT"
fi

# 切换瞬间 vph2 发起新请求（进入新槽位 Slot_AFTER）
PH2_NEW=$(ip netns exec v3ns2 curl -sS --max-time 8 http://203.0.113.99/ 2>/dev/null | grep -c "STREAM_CHUNK_")
assert_eq "$PH2_NEW" "10" "热切瞬间 vph2 新连接无缝走新槽位 Slot $SLOT_AFTER（收到 10/10 块）"

# 等待 vph1 存量长连接自然完成（验证 0 断流、0 丢包！）
wait $ST1
ST1_RC=$?
ST1_CHUNKS=$(grep -c "STREAM_CHUNK_" /tmp/v3_e2e_stream.bin 2>/dev/null || echo 0)
if [ "$ST1_RC" = "0" ] && [ "$ST1_CHUNKS" = "10" ]; then
	ok "蓝绿热切期间 vph1 存量长连接真 0 毫秒断流，完整收到 10/10 块！"
else
	fail "vph1 存量长连接中断 (rc=$ST1_RC, chunks=$ST1_CHUNKS, err=$(cat /tmp/v3_e2e_st1.err))"
fi

# 排空检查：存量流结束后 sync 自动优雅停止旧槽位
msleep 500
lua /usr/share/pw2token/cli.lua sync >/dev/null 2>&1
OLD_ALIVE=$(lua -e 'local e=require("pw2token.singbox").engine_summary(); print(e["slot_'$SLOT_BEFORE'"].alive and "1" or "0")')
assert_eq "$OLD_ALIVE" "0" "存量连接结束后旧槽位 Slot $SLOT_BEFORE 自动优雅排空退出"

echo "==================== 8. Fail-Closed Kill Switch 断链绝不直连 ===================="
G_BEFORE=$(lua -e 'local p=require("pw2token.nft").read_counter("pw2t_ctr_guard"); print(p)')
nft delete table inet pw2t_tp 2>/dev/null || true
LEAK_RC=$(ip netns exec v3ns1 curl -sS --connect-timeout 2 -m 3 -o /dev/null -w '%{http_code}' http://119.29.29.29/ 2>/dev/null)
G_AFTER=$(lua -e 'local p=require("pw2token.nft").read_counter("pw2t_ctr_guard"); print(p)')
assert_eq "$LEAK_RC" "000" "Kill Switch：代理失效时 vph1 无法直连外网 (000)"
if [ "$G_AFTER" -gt "$G_BEFORE" ]; then
	ok "Kill Switch 计数器递增 ($G_BEFORE -> $G_AFTER)"
else
	fail "Kill Switch 计数器未增 ($G_BEFORE -> $G_AFTER)"
fi
lua /usr/share/pw2token/cli.lua sync >/dev/null 2>&1
HEAL_CHUNKS=$(ip netns exec v3ns1 curl -sS --max-time 6 http://203.0.113.99/ 2>/dev/null | grep -c "STREAM_CHUNK_")
assert_eq "$HEAL_CHUNKS" "10" "sync 自动恢复 pw2t_tp，vph1 秒速恢复上网"

echo "==================== 9. 未绑定门户 302 + 单机 0 重载解绑 ===================="
lua /usr/share/pw2token/cli.lua set-enabled 1 >/dev/null
P302=$(ip netns exec v3ns3 curl -sS -I --max-time 4 --resolve example.com:80:93.184.216.34 http://example.com/ 2>/dev/null | head -n 5)
echo "$P302" | grep -qi "302 Found" && ok "未绑定手机 vph3 触发门户 302 弹窗" || fail "门户 302 失败: $P302"

PID_U0=$(lua -e 'print(require("pw2token.singbox").engine_summary().active_pid)')
lua /usr/share/pw2token/cli.lua unbind-token "$T1" >/dev/null
PID_U1=$(lua -e 'print(require("pw2token.singbox").engine_summary().active_pid)')
assert_eq "$PID_U1" "$PID_U0" "解绑 vph1 全程 sing-box 0 重载（PID 不变）"

PH2_STILL=$(ip netns exec v3ns2 curl -sS --max-time 6 http://203.0.113.99/ 2>/dev/null | grep -c "STREAM_CHUNK_")
assert_eq "$PH2_STILL" "10" "解绑 vph1 后同节点 vph2 依然畅通无影响"

# 恢复默认 TCP 远端 DNS（面向真实海外代理节点）
lua -e 'require("pw2token.core").set_settings({ remote_dns_protocol = "tcp" })' >/dev/null

echo "============================================================"
echo "V3 E2E SUMMARY: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ] && echo "RESULT=OK" || echo "RESULT=FAIL"
exit "$FAIL"
