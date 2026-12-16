-- PW2 口令器 V3 —— nftables 规则与蓝绿双槽 O(1) TPROXY 分发模块
--
-- 两张表协同工作：
--   1. table inet fw4（由 /etc/nftables.d/99-pw2token.nft 静态声明）：
--      - pw2t_pre   (raw -300)    白名单 / WebRTC / 国内ICMP / DNS加固(含DoH3+国产DoH) / SUPL / 未绑定拦截
--      - pw2t_fwd   (forward +10) 已绑定非直连设备的 Fail-Closed 出口兜底 & IPv6 转发阻断
--      - pw2t_redir (dstnat -5)   未绑定设备 HTTP 80 -> :2080 门户 302
--   2. table inet pw2t_tp（独立动态表，不依赖 fw4 重载）：
--      - 使用 `ether saddr vmap @active_mac_jump` O(1) 哈希分发到当前活跃槽位的节点 TPROXY 端口
--      - 使用 `socket transparent 1` + `ct mark vmap @ct_slot_jump` 让旧槽位存量 TCP/UDP 连接 0 毫秒中断平滑排空

local U = require "pw2token.util"
local SB = require "pw2token.singbox"

local M = {}

M.TPROXY_TABLE_ID = 200
M.TPROXY_RULE_PREF = 100
M.WEBRTC_PORTS = { "3478-3480", "5349", "19302-19303" }
M.WEBRTC_PORTS_TEXT = "3478/3479/3480、5349、19302/19303"
M.DNS_GUARD_PORTS_TEXT = "853/TCP+UDP（IPv4/v6）、常见国际与国内 DoH 的 443 TCP+UDP(DoH3)"

M.HASH_FW4_FILE = "/var/run/pw2token/fw4.hash"
M.HASH_TP_FILE = "/var/run/pw2token/tp.hash"
M.PORTAL_HOST_IP = "198.18.0.205"
M.HOSTS_FILE = "/tmp/hosts/pw2token"

-- 同步内置门户短域名到 OpenWrt dnsmasq 自动加载的 /tmp/hosts/pw2token（不改 /etc/config/dhcp，HUP 零中断）
function M.sync_portal_hosts(st)
	local dom = U.trim(st and st.settings and st.settings.portal_domain or ""):lower()
	local want = ""
	if dom ~= "" then
		want = string.format("%s %s www.%s\n", M.PORTAL_HOST_IP, dom, dom)
	end
	local cur = U.read_file(M.HOSTS_FILE) or ""
	if cur == want then return true end
	if want == "" then
		os.remove(M.HOSTS_FILE)
	else
		U.mkdir_p("/tmp/hosts")
		U.write_file_atomic(M.HOSTS_FILE, want)
	end
	U.exec_quiet("kill -HUP $(pidof dnsmasq 2>/dev/null)")
	return true
end

function M.remove_portal_hosts()
	if U.file_exists(M.HOSTS_FILE) then
		os.remove(M.HOSTS_FILE)
		U.exec_quiet("kill -HUP $(pidof dnsmasq 2>/dev/null)")
	end
end

-- 确保 TPROXY 策略路由（fwmark 0x20000000/0x20000000 -> table 200 -> local lo）就绪
function M.ensure_policy_route()
	local rules = U.exec("ip -4 rule show")
	if not rules:find("0x20000000", 1, true) then
		U.exec_quiet(string.format(
			"ip -4 rule add pref %d fwmark 0x20000000/0x20000000 table %d",
			M.TPROXY_RULE_PREF, M.TPROXY_TABLE_ID
		))
	end
	local routes = U.exec("ip -4 route show table " .. tostring(M.TPROXY_TABLE_ID))
	if not routes:find("local default", 1, true) then
		U.exec_quiet(string.format(
			"ip -4 route replace local 0.0.0.0/0 dev lo table %d",
			M.TPROXY_TABLE_ID
		))
	end
end

function M.cleanup_policy_route()
	U.exec_quiet(string.format(
		"ip -4 rule del pref %d fwmark 0x20000000/0x20000000 table %d",
		M.TPROXY_RULE_PREF, M.TPROXY_TABLE_ID
	))
	U.exec_quiet("ip -4 route flush table " .. tostring(M.TPROXY_TABLE_ID))
end

-- ---------------------------------------------------------------------------
-- 1) inet fw4 集合更新（哈希未变化且链就绪时跳过，杜绝每 3 秒盲刷）
-- ---------------------------------------------------------------------------

local function set_add_line(name, elems)
	if not elems or #elems == 0 then return "" end
	return string.format("add element inet fw4 %s { %s }\n", name, table.concat(elems, ", "))
end

local function uniq_sorted(list)
	local seen, out = {}, {}
	for _, v in ipairs(list or {}) do
		if v and v ~= "" and not seen[v] then
			seen[v] = true
			out[#out + 1] = v
		end
	end
	table.sort(out)
	return out
end

function M.fw4_chains_ready()
	local out = U.exec("nft list chain inet fw4 pw2t_pre >/dev/null 2>&1 && nft list chain inet fw4 pw2t_fwd >/dev/null 2>&1 && echo OK")
	return U.trim(out) == "OK"
end

function M.build_fw4_batch(st)
	local settings = st.settings or {}
	local bound, bound_ips, direct, dnsguard, supl, allow = {}, {}, {}, {}, {}, {}
	local dns_guard_on = (settings.dns_guard == true)
	local supl_on = (settings.block_supl == true)

	for _, t in ipairs(st.tokens or {}) do
		if t.state == "bound" and t.mac then
			bound[#bound + 1] = t.mac
			if t.node_id == "_direct" then
				direct[#direct + 1] = t.mac
			else
				if dns_guard_on then dnsguard[#dnsguard + 1] = t.mac end
				if supl_on then supl[#supl + 1] = t.mac end
			end
			local ip = U.ip_normalize(t.ip)
			if ip then bound_ips[#bound_ips + 1] = ip end
		end
	end
	for _, m in ipairs(settings.whitelist or {}) do
		local nm = U.mac_normalize(m)
		if nm then allow[#allow + 1] = nm end
	end

	bound = uniq_sorted(bound)
	bound_ips = uniq_sorted(bound_ips)
	direct = uniq_sorted(direct)
	dnsguard = uniq_sorted(dnsguard)
	supl = uniq_sorted(supl)
	allow = uniq_sorted(allow)

	local enforce = {}
	if settings.enabled and settings.lan_cidr and settings.lan_cidr ~= "" then
		enforce[1] = settings.lan_cidr
	end
	local webrtc = settings.block_webrtc and M.WEBRTC_PORTS or {}

	local lines = {
		"flush set inet fw4 pw2t_bound_macs",
		set_add_line("pw2t_bound_macs", bound),
		"flush set inet fw4 pw2t_bound_ips",
		set_add_line("pw2t_bound_ips", bound_ips),
		"flush set inet fw4 pw2t_direct_macs",
		set_add_line("pw2t_direct_macs", direct),
		"flush set inet fw4 pw2t_allow_macs",
		set_add_line("pw2t_allow_macs", allow),
		"flush set inet fw4 pw2t_enforce_nets",
		set_add_line("pw2t_enforce_nets", enforce),
		"flush set inet fw4 pw2t_router_ips",
		set_add_line("pw2t_router_ips", settings.lan_ip and { settings.lan_ip } or {}),
		"flush set inet fw4 pw2t_lan_nets",
		set_add_line("pw2t_lan_nets", settings.lan_cidr and { settings.lan_cidr } or {}),
		"flush set inet fw4 pw2t_lan_ifs",
		set_add_line("pw2t_lan_ifs", settings.lan_if and { '"' .. settings.lan_if .. '"' } or {}),
		"flush set inet fw4 pw2t_webrtc_ports",
		set_add_line("pw2t_webrtc_ports", webrtc),
		"flush set inet fw4 pw2t_dnsguard_macs",
		set_add_line("pw2t_dnsguard_macs", dnsguard),
		"flush set inet fw4 pw2t_supl_macs",
		set_add_line("pw2t_supl_macs", supl),
	}
	return table.concat(lines, "\n") .. "\n"
end

function M.apply_fw4(st, force)
	local batch = M.build_fw4_batch(st)
	local h = U.str_hash(batch)
	local ready = M.fw4_chains_ready()
	if (not force) and ready and U.trim(U.read_file(M.HASH_FW4_FILE) or "") == h then
		-- 确认 fw4 没被外部重启清空（抽查 pw2t_lan_ifs 非空）
		local chk = U.exec("nft list set inet fw4 pw2t_lan_ifs 2>/dev/null")
		if chk:find("elements", 1, true) then
			return true
		end
	end

	if not ready then
		U.exec("fw4 restart")
		if not M.fw4_chains_ready() then
			return false, "fw4 规则链未加载（请检查 /etc/nftables.d/99-pw2token.nft）"
		end
	end

	local tmp = string.format("/tmp/pw2t-fw4.%d.nft", U.getpid())
	U.write_file(tmp, batch)
	local out, rc = U.exec("nft -f " .. U.shell_quote(tmp))
	os.remove(tmp)
	if rc ~= 0 then
		return false, "应用 fw4 集合失败: " .. U.trim(out):sub(1, 200)
	end
	U.mkdir_p(SB.RUNTIME_DIR)
	U.write_file_atomic(M.HASH_FW4_FILE, h)
	return true
end

-- ---------------------------------------------------------------------------
-- 2) 独立蓝绿 TPROXY 表：table inet pw2t_tp（零中断原子切换）
-- ---------------------------------------------------------------------------

function M.tp_table_exists()
	local _, rc = U.exec("nft list table inet pw2t_tp")
	return rc == 0
end

function M.remove_tp_table()
	U.exec_quiet("nft delete table inet pw2t_tp")
	os.remove(M.HASH_TP_FILE)
end

-- 生成完整的 table inet pw2t_tp 声明：
--   - 同时包含当前活跃槽位 + 排空中旧槽位的所有节点跳转链，确保旧连接绝不丢包；
--   - active_mac_jump O(1) 将新建连接指向活跃槽位对应节点端口；
--   - 若无任何已绑定非直连设备或引擎未运行，清空 active_mac_jump（设备由 pw2t_fwd fail-closed 兜底）。
function M.build_tp_script(st, rt)
	local settings = st.settings or {}
	local lan_if = settings.lan_if or "br-lan"
	local lan_ip = settings.lan_ip or "192.168.10.1"
	local lan_cidr = settings.lan_cidr or "192.168.10.0/24"

	local active_name = (rt and rt.active_slot) or "A"
	local active_sl = rt and rt.slots and rt.slots[active_name] or nil
	local active_alive = active_sl and (active_sl.pid or 0) > 0 and U.pid_alive(active_sl.pid)

	-- 收集所有存活槽位（活跃 + 排空中）需要保留的 (slot_name, port, mark) 链
	local slot_chains = {}
	local ct_vmap_elems = {}
	local port_chain_name = {} -- [slot_name][node_id] = { chain_new, chain_exec, mark, port }

	for _, sname in ipairs({ "A", "B" }) do
		local sl = rt and rt.slots and rt.slots[sname] or nil
		port_chain_name[sname] = {}
		if sl and (sl.pid or 0) > 0 and U.pid_alive(sl.pid) and type(sl.node_ports) == "table" then
			local node_ids = {}
			for nid in pairs(sl.node_ports) do node_ids[#node_ids + 1] = nid end
			table.sort(node_ids)
			for _, nid in ipairs(node_ids) do
				local np = sl.node_ports[nid]
				if np and np.port and np.mark then
					local c_new = string.format("s%s_p%d_new", sname, np.port)
					local c_exec = string.format("s%s_p%d_exec", sname, np.port)
					port_chain_name[sname][nid] = {
						c_new = c_new, c_exec = c_exec, port = np.port, mark = np.mark
					}
					slot_chains[#slot_chains + 1] = string.format([[
	chain %s {
		ct mark set %s
		jump %s
	}
	chain %s {
		meta l4proto tcp tproxy ip to :%d meta mark set 0x20000000 accept
		meta l4proto udp tproxy ip to :%d meta mark set 0x20000000 accept
	}]], c_new, np.mark, c_exec, c_exec, np.port, np.port)
					ct_vmap_elems[#ct_vmap_elems + 1] = string.format("%s : jump %s", np.mark, c_exec)
				end
			end
		end
	end

	-- 收集已绑定非直连 MAC -> 活跃槽位节点链
	local mac_vmap_elems = {}
	local active_macs = {}
	if active_alive then
		local bound_pairs = {}
		for _, t in ipairs(st.tokens or {}) do
			if t.state == "bound" and t.mac and t.node_id and t.node_id ~= "_direct" then
				local entry = port_chain_name[active_name][t.node_id]
				if entry then
					bound_pairs[#bound_pairs + 1] = { mac = t.mac, c_new = entry.c_new }
				end
			end
		end
		table.sort(bound_pairs, function(a, b) return a.mac < b.mac end)
		local seen = {}
		for _, bp in ipairs(bound_pairs) do
			if not seen[bp.mac] then
				seen[bp.mac] = true
				active_macs[#active_macs + 1] = bp.mac
				mac_vmap_elems[#mac_vmap_elems + 1] = string.format("%s : jump %s", bp.mac, bp.c_new)
			end
		end
	end

	local lines = {
		"table inet pw2t_tp",
		"delete table inet pw2t_tp",
		"table inet pw2t_tp {",
		"	set proxy_macs {",
		"		type ether_addr",
	}
	if #active_macs > 0 then
		lines[#lines + 1] = "		elements = { " .. table.concat(active_macs, ", ") .. " }"
	end
	lines[#lines + 1] = "	}"

	lines[#lines + 1] = "	map active_mac_jump {"
	lines[#lines + 1] = "		type ether_addr : verdict"
	if #mac_vmap_elems > 0 then
		lines[#lines + 1] = "		elements = { " .. table.concat(mac_vmap_elems, ", ") .. " }"
	end
	lines[#lines + 1] = "	}"

	lines[#lines + 1] = "	map ct_slot_jump {"
	lines[#lines + 1] = "		type mark : verdict"
	if #ct_vmap_elems > 0 then
		lines[#lines + 1] = "		elements = { " .. table.concat(ct_vmap_elems, ", ") .. " }"
	end
	lines[#lines + 1] = "	}"

	for _, ch in ipairs(slot_chains) do
		lines[#lines + 1] = ch
	end

	lines[#lines + 1] = string.format([[
	chain dispatch {
		# 1) 存量透明 TCP 连接直接归属原监听槽位（0 毫秒断流核心）
		meta l4proto tcp socket transparent 1 meta mark set 0x20000000 accept
		# 2) 存量 UDP/连接跟踪流按 ct mark 继续走原槽位，直到旧槽位优雅排空
		ct state established,related ct mark vmap @ct_slot_jump
		# 3) 新建连接 O(1) 哈希进入当前活跃槽位的节点 TPROXY 端口
		ether saddr vmap @active_mac_jump
	}

	chain prerouting {
		type filter hook prerouting priority mangle - 5; policy accept;
		iifname != "%s" return
		meta nfproto != ipv4 return
		ether saddr != @proxy_macs return
		# 绑定设备发往路由器本机 53 端口的 DNS 同样收进节点 sing-box（0 额外 dnsmasq，0 DNS 泄漏）
		ip daddr %s meta l4proto { tcp, udp } th dport 53 goto dispatch
		# 放行门户短域名合成 IP (198.18.0.205:80) 直达内核 pw2t_redir -> :2080，免经过代理
		ip daddr 198.18.0.205 tcp dport 80 return
		# 放行 LAN 互访、路由器管理页、组播、广播
		ip daddr %s return
		ip daddr %s return
		ip daddr 224.0.0.0/4 return
		ip daddr 255.255.255.255 return
		goto dispatch
	}
}]], lan_if, lan_ip, lan_cidr, lan_ip)

	return table.concat(lines, "\n") .. "\n"
end

function M.apply_tp(st, rt, force)
	M.ensure_policy_route()
	local script = M.build_tp_script(st, rt)
	local h = U.str_hash(script)
	if (not force) and M.tp_table_exists() and U.trim(U.read_file(M.HASH_TP_FILE) or "") == h then
		return true
	end

	-- 首次建表时若不存在，nft delete table 会报错；预先 create 一个空表确保 delete+create 原子事务必成
	local tmp = string.format("/tmp/pw2t-tp.%d.nft", U.getpid())
	U.write_file(tmp, script)
	local out, rc = U.exec("nft -f " .. U.shell_quote(tmp))
	os.remove(tmp)
	if rc ~= 0 then
		return false, "应用 TPROXY 分发表失败: " .. U.trim(out):sub(1, 200)
	end
	U.mkdir_p(SB.RUNTIME_DIR)
	U.write_file_atomic(M.HASH_TP_FILE, h)
	return true
end

-- 读取命名计数器（读不到返回 0, 0）
function M.read_counter(name)
	local out, rc = U.exec("nft list counter inet fw4 " .. U.shell_quote(name))
	if rc ~= 0 or not out then return 0, 0 end
	local pkts, bytes = out:match("packets%s+(%d+)%s+bytes%s+(%d+)")
	return tonumber(pkts) or 0, tonumber(bytes) or 0
end

function M.read_all_counters()
	local icmp_p, icmp_b = M.read_counter("pw2t_ctr_cn_icmp")
	local dns_p, dns_b = M.read_counter("pw2t_ctr_dnsguard")
	local guard_p, guard_b = M.read_counter("pw2t_ctr_guard")
	local supl_p, supl_b = M.read_counter("pw2t_ctr_supl")
	return {
		icmp_dropped = icmp_p,
		icmp_bytes = icmp_b,
		dnsguard_dropped = dns_p,
		dnsguard_bytes = dns_b,
		guard_dropped = guard_p,
		guard_bytes = guard_b,
		supl_dropped = supl_p,
		supl_bytes = supl_b,
	}
end

return M
