-- PW2 口令器 V3 —— 核心业务编排模块
-- 特性：
--   - 完全独立于 PassWall2，由内置单 sing-box（蓝绿双槽 0 断流）驱动
--   - 保留一节点多机 + 支持按节点设置最大绑定设备数（max_devices）
--   - 完整保留 SG1 离线一机一码授权体系（licensed / free 双版本无缝兼容）
--   - 日常绑定/解绑/换节点：0 重载 sing-box，10ms nftables 原子切换 + Clash API 单机断连

local U = require "pw2token.util"
local S = require "pw2token.state"
local N = require "pw2token.nodes"
local SB = require "pw2token.singbox"
local NFT = require "pw2token.nft"
local H = require "pw2token.health"

local license = nil
pcall(function() license = require "pw2license" end)

local M = {}

M.VERSION = "3.0.0"

local function read_edition()
	local s = U.trim(U.read_file("/usr/share/pw2token/EDITION") or "")
	if s == "free" then return "free" end
	return "licensed"
end
M.EDITION = read_edition()
M.FREE = (M.EDITION == "free")

-- 兼容导出常用工具与子模块
M.util = U
M.state = S
M.nodes = N
M.singbox = SB
M.nft = NFT
M.health = H
M.json_encode = U.json_encode
M.json_decode = U.json_decode
M.mac_normalize = U.mac_normalize
M.is_random_mac = U.is_random_mac
M.WEBRTC_PORTS_TEXT = NFT.WEBRTC_PORTS_TEXT
M.DNS_GUARD_PORTS_TEXT = NFT.DNS_GUARD_PORTS_TEXT

-- ---------------------------------------------------------------------------
-- SG1 离线授权门禁（沿用 V1/V2 设备码与公钥，老客户升级零感知）
-- ---------------------------------------------------------------------------

local LICENSE_MODULE_MISSING = {
	active = false, reason = "module_missing",
	reasonText = "授权模块缺失（安装包不完整），请重新安装插件",
	device = "", devicePretty = "", customer = "", seq = 0, tag = "",
	iat = 0, nbf = 0, exp = 0, days = 0, now = 0, remainingDays = 0,
	graceUntil = 0, graceUsed = false, graceActive = false,
	watermark = "未授权", version = M.VERSION,
}

function M.license_available()
	return license ~= nil
end

function M.license_state()
	if M.FREE then
		return {
			active = true, reason = "free", reasonText = "免授权版（无需授权码）",
			watermark = "免授权版", version = M.VERSION,
			device = "", devicePretty = "", customer = "", seq = 0, tag = "",
			iat = 0, nbf = 0, exp = 0, days = 0, now = U.now(), remainingDays = 0,
			graceUntil = 0, graceUsed = false, graceActive = false,
			licenseFile = "",
		}
	end
	if not license then return LICENSE_MODULE_MISSING end
	local ok, st = pcall(license.state)
	if not ok or type(st) ~= "table" then
		local out = {}
		for k, v in pairs(LICENSE_MODULE_MISSING) do out[k] = v end
		out.reason = "error"
		out.reasonText = "授权校验异常"
		return out
	end
	st.version = M.VERSION
	return st
end

function M.license_summary()
	local st = M.license_state()
	return {
		active = st.active == true,
		reason = st.reason,
		reasonText = st.reasonText,
		device = st.device or "",
		devicePretty = st.devicePretty or "",
		customer = st.customer or "",
		seq = tonumber(st.seq) or 0,
		tag = st.tag or "",
		nbf = tonumber(st.nbf) or 0,
		exp = tonumber(st.exp) or 0,
		days = tonumber(st.days) or 0,
		now = tonumber(st.now) or U.now(),
		remainingDays = tonumber(st.remainingDays) or 0,
		graceUntil = tonumber(st.graceUntil) or 0,
		graceUsed = st.graceUsed == true,
		graceActive = st.graceActive == true,
		watermark = st.watermark or "未授权",
		version = M.VERSION,
	}
end

function M.license_active()
	return M.license_state().active == true
end

function M.license_activate(code)
	if M.FREE then return nil, "免授权版无需导入授权码", "free_edition" end
	if not license then return nil, LICENSE_MODULE_MISSING.reasonText, "module_missing" end
	local st, err, ecode = license.activate(code)
	if not st then return nil, err, ecode end
	local ok, aerr = M.apply()
	st.applied = (ok ~= false)
	if ok == false then st.applyError = aerr end
	return st
end

function M.license_grace()
	if M.FREE then return nil, "免授权版无需授权码", "free_edition" end
	if not license then return nil, LICENSE_MODULE_MISSING.reasonText, "module_missing" end
	local st, err, ecode, until_ts = license.activate_grace()
	if not st then return nil, err, ecode, until_ts end
	local ok, aerr = M.apply()
	st.applied = (ok ~= false)
	if ok == false then st.applyError = aerr end
	return st, nil, nil, until_ts
end

-- ---------------------------------------------------------------------------
-- DHCP / ARP 设备信息解析
-- ---------------------------------------------------------------------------

local function dhcp_lease_hostname(mac, ip)
	local raw = U.read_file("/tmp/dhcp.leases")
	if not raw or raw == "" then return nil end
	for line in raw:gmatch("[^\r\n]+") do
		local lmac, lip, host = line:match("^%d+%s+(%S+)%s+(%S+)%s+(%S+)")
		if host and host ~= "*" and host ~= "" then
			if mac and U.mac_normalize(lmac) == mac then return host end
			if not mac and ip and lip == ip then return host end
		end
	end
	return nil
end

function M.resolve_mac(ip)
	ip = U.ip_normalize(ip)
	if not ip then return nil end
	local iface = S.load().settings.lan_if or "br-lan"
	local out = U.exec("ip neigh show to " .. U.shell_quote(ip) .. " dev " .. U.shell_quote(iface))
	local mac = out:match("lladdr%s+([%x:]+)")
	if not mac then
		local arp = U.read_file("/proc/net/arp") or ""
		for line in arp:gmatch("[^\n]+") do
			local aip, _, _, amac = line:match("^(%S+)%s+%S+%s+%S+%s+(%S+)")
			if aip == ip and amac then mac = amac end
		end
	end
	return mac and U.mac_normalize(mac) or nil
end

function M.client_hostname(ip)
	return dhcp_lease_hostname(nil, U.ip_normalize(ip))
end

function M.device_auto_name(t)
	if type(t) ~= "table" then return "" end
	local host = U.trim(t.hostname or "")
	if host ~= "" and host ~= "*" then return host end
	return dhcp_lease_hostname(t.mac and U.mac_normalize(t.mac) or nil, U.ip_normalize(t.ip)) or ""
end

function M.device_display_name(t)
	if type(t) ~= "table" then return "未知设备" end
	local custom = U.trim(t.device_name or "")
	if custom ~= "" then return custom end
	local auto = M.device_auto_name(t)
	return (auto ~= "") and auto or "未知设备"
end

-- ---------------------------------------------------------------------------
-- 节点查询辅助
-- ---------------------------------------------------------------------------

function M.node_detail(node_id, db)
	node_id = tostring(node_id or "")
	local detail = {
		id = node_id, name = "", type = "sing-box", protocol = "",
		address = "", port = "", exists = false, direct = false,
		max_devices = 0, detour_id = "", detour_name = "", udp_mode = "auto", health = {},
	}
	if node_id == "" then return detail end
	if node_id == "_direct" then
		detail.name = "直连"
		detail.protocol = "_direct"
		detail.direct = true
		detail.exists = true
		return detail
	end
	db = db or N.load_db()
	local n = N.find_node(db, node_id)
	if not n then return detail end
	detail.name = n.name or node_id
	detail.protocol = n.protocol or ""
	detail.address = n.server or ""
	detail.port = tostring(n.port or "")
	detail.exists = true
	detail.max_devices = n.max_devices or 0
	detail.detour_id = n.detour_id or ""
	if n.detour_id then
		local d = N.find_node(db, n.detour_id)
		detail.detour_name = d and d.name or n.detour_id
	end
	detail.udp_mode = n.udp_mode or "auto"
	detail.health = n.health or {}
	return detail
end

function M.token_node_name(t, db)
	if type(t) ~= "table" then return "" end
	local nid = tostring(t.node_id or "")
	if nid == "_direct" then return "直连" end
	local d = M.node_detail(nid, db)
	if d.exists and d.name ~= "" then return d.name end
	local saved = U.trim(t.node_name or "")
	return (saved ~= "") and saved or nid
end

-- 实时检查某绑定设备的节点代理是否已就绪（V3 下只需活跃槽位有该节点端口 + nft 表存在 -> 毫秒级即 true！）
function M.proxy_ready(node_id, mac)
	mac = mac and U.mac_normalize(mac) or nil
	if not mac or not node_id or node_id == "" then return false end
	if node_id == "_direct" then return NFT.fw4_chains_ready() end
	local rt = SB.load_runtime()
	local active = rt.active_slot or "A"
	local sl = rt.slots and rt.slots[active] or nil
	if not sl or (sl.pid or 0) <= 0 or not U.pid_alive(sl.pid) then return false end
	if not sl.node_ports or not sl.node_ports[node_id] then return false end
	return NFT.tp_table_exists()
end

-- ---------------------------------------------------------------------------
-- 统一应用编排（蓝绿零中断 sing-box + 原子 nftables）
-- ---------------------------------------------------------------------------

function M.apply_with_state(st, opts)
	opts = opts or {}
	if not st then st = S.load() end
	if type(st.gate) ~= "table" then st.gate = { locked = false, was_enabled = false } end

	local licensed = M.license_active()
	if not licensed then
		if st.settings.enabled then
			st.settings.enabled = false
			st.gate.was_enabled = true
		end
		st.gate.locked = true
	else
		if st.gate.was_enabled and not st.settings.enabled then
			st.settings.enabled = true
		end
		st.gate.was_enabled = false
		st.gate.locked = false
	end

	-- 清理已过期绑定
	local expired_ips = {}
	if licensed then
		local now_ts = U.now()
		for _, t in ipairs(st.tokens) do
			if t.state == "bound" and t.expires_at > 0 and now_ts >= t.expires_at then
				if t.ip then expired_ips[#expired_ips + 1] = t.ip end
				M.unbind_token_obj(t)
			end
		end
	end

	local eff = licensed and st or S.unlicensed_view(st)
	local db = N.load_db()

	-- 1) 蓝绿槽位决策：若配置未变且所有绑定节点已在槽位，0 重载；否则在空闲槽位拉起新 sing-box
	local rt, switched, old_slot_or_err
	if licensed then
		rt, switched, old_slot_or_err = SB.ensure_active_slot(eff, db, opts.force_reload)
		if not rt then
			-- sing-box 启动失败时依然更新 fw4（保证 Kill Switch 生效不漏直连！）
			NFT.apply_fw4(eff, opts.force_nft)
			S.save(st)
			return false, old_slot_or_err or "sing-box 启动失败"
		end
	else
		SB.stop_all()
		rt = SB.load_runtime()
	end

	-- 2) 原子更新 fw4 集合、内置短域名 hosts 与独立蓝绿 TPROXY 表（先保证新槽位就绪再切 nft，0ms 空窗！）
	NFT.sync_portal_hosts(st)
	local ok_fw4, err_fw4 = NFT.apply_fw4(eff, opts.force_nft)
	local ok_tp, err_tp = NFT.apply_tp(eff, rt, opts.force_nft or switched)

	-- 3) 精准断开已过期/已解绑单机的存量连接
	for _, ip in ipairs(expired_ips) do
		SB.close_device_connections(ip)
	end
	if opts.close_ips then
		for _, ip in ipairs(opts.close_ips) do
			SB.close_device_connections(ip)
		end
	end

	S.save(st)

	if not ok_fw4 then return false, err_fw4 end
	if not ok_tp then return false, err_tp end
	return true, nil, {
		expired = #expired_ips,
		switched = switched == true,
		active_slot = rt.active_slot,
		licensed = licensed,
	}
end

function M.apply(opts)
	return U.with_lock(function()
		return M.apply_with_state(S.load(), opts)
	end)
end

-- 守护进程周期调用（事件驱动哈希比对：无变更 0 写入、0 刷 nft，同时负责蓝绿旧槽位排空）
function M.sync()
	return U.with_lock(function()
		local st = S.load()
		local licensed = M.license_active()

		-- 授权状态切换处理
		if not licensed and (st.settings.enabled or not (st.gate and st.gate.locked)) then
			return M.apply_with_state(st)
		end
		if licensed and st.gate and (st.gate.locked or st.gate.was_enabled) then
			return M.apply_with_state(st)
		end

		-- 检查过期口令
		local expired_ips = {}
		if licensed then
			local now_ts = U.now()
			for _, t in ipairs(st.tokens) do
				if t.state == "bound" and t.expires_at > 0 and now_ts >= t.expires_at then
					if t.ip then expired_ips[#expired_ips + 1] = t.ip end
					M.unbind_token_obj(t)
				end
			end
		end
		if #expired_ips > 0 then
			return M.apply_with_state(st, { close_ips = expired_ips })
		end

		-- 蓝绿旧槽位优雅排空检查
		local drained = SB.tick_drain(st.settings.drain_timeout_sec)

		-- 若活跃 sing-box 意外崩溃，自动自愈拉起；若 fw4 重载丢失集合或排空完成，同步 nft
		local eff = licensed and st or S.unlicensed_view(st)
		local rt = SB.load_runtime()
		if licensed then
			local db = N.load_db()
			local loaded = SB.select_loaded_nodes(eff, db)
			local active = rt.active_slot or "A"
			local sl = rt.slots and rt.slots[active] or nil
			if #loaded > 0 and (not sl or sl.pid <= 0 or not U.pid_alive(sl.pid)) then
				U.log("检测到活跃 sing-box 槽位异常退出，自动恢复中...")
				return M.apply_with_state(st, { force_reload = true, force_nft = true })
			end
		end

		NFT.sync_portal_hosts(st)
		local ok1, err1 = NFT.apply_fw4(eff, false)
		local ok2, err2 = NFT.apply_tp(eff, rt, drained)
		if not ok1 then return false, err1 end
		if not ok2 then return false, err2 end
		return true
	end)
end

function M.repair()
	return U.with_lock(function()
		return M.apply_with_state(S.load(), { force_reload = true, force_nft = true })
	end)
end

function M.teardown()
	return U.with_lock(function()
		SB.stop_all()
		NFT.remove_tp_table()
		NFT.cleanup_policy_route()
		NFT.remove_portal_hosts()
		local st = S.load()
		NFT.apply_fw4(S.unlicensed_view(st), true)
		return true
	end)
end

-- ---------------------------------------------------------------------------
-- 口令管理（支持一节点多机 + 节点级最大并发设备数限额）
-- ---------------------------------------------------------------------------

local function gen_id(st)
	local used = {}
	for _, t in ipairs(st.tokens) do used[t.id] = true end
	for _ = 1, 100 do
		local id = string.format("t%x%s", U.now() % 0xffffffffff, U.random_hex(2))
		if not used[id] then return id end
	end
	return "t" .. tostring(U.now()) .. U.random_hex(3)
end

local function gen_code(st, len)
	len = math.max(4, math.min(12, tonumber(len) or 6))
	local used = {}
	for _, t in ipairs(st.tokens) do used[t.code] = true end
	for _ = 1, 500 do
		local code = U.random_digits(len)
		if not used[code] then return code end
	end
	return nil
end

function M.find_token(st, id)
	for _, t in ipairs(st.tokens) do
		if t.id == id then return t end
	end
	return nil
end

function M.find_token_by_code(st, code)
	code = tostring(code or ""):gsub("%s", "")
	for _, t in ipairs(st.tokens) do
		if t.code == code then return t end
	end
	return nil
end

function M.unbind_token_obj(t)
	t.state = "unused"
	t.mac = nil
	t.ip = nil
	t.hostname = nil
	t.device_name = nil
	t.bound_at = 0
	t.expires_at = 0
end

function M.create_tokens(node_ids, count, validity_min)
	return U.with_lock(function()
		if not M.license_active() then
			return nil, "口令器未授权：请先在管理页「授权」导入有效授权码"
		end
		local st = S.load()
		local db = N.load_db()
		local node_names = {}
		for _, n in ipairs(db.nodes) do node_names[n.id] = n.name end

		count = math.max(1, math.min(500, math.floor(tonumber(count) or 1)))
		validity_min = math.max(0, math.floor(tonumber(validity_min) or 0))
		local created = {}
		for _, nid in ipairs(node_ids or {}) do
			if nid == "_direct" or node_names[nid] then
				for _ = 1, count do
					local code = gen_code(st, st.settings.token_length)
					if not code then break end
					local t = {
						id = gen_id(st),
						code = code,
						node_id = nid,
						node_name = (nid == "_direct") and "直连" or node_names[nid],
						created_at = U.now(),
						validity_min = validity_min,
						state = "unused",
						bound_at = 0,
						expires_at = 0,
					}
					st.tokens[#st.tokens + 1] = t
					created[#created + 1] = t
				end
			end
		end
		S.save(st)
		-- 预热新口令引用的节点进蓝绿槽位，确保后续手机输入口令时 100% 0 重载秒绑！
		M.apply_with_state(st)
		return created
	end)
end

function M.delete_tokens(ids)
	return U.with_lock(function()
		local st = S.load()
		local del = {}
		for _, id in ipairs(ids or {}) do del[id] = true end
		local kept, removed, close_ips = {}, 0, {}
		for _, t in ipairs(st.tokens) do
			if del[t.id] then
				removed = removed + 1
				if t.state == "bound" and t.ip then close_ips[#close_ips + 1] = t.ip end
			else
				kept[#kept + 1] = t
			end
		end
		st.tokens = kept
		S.save(st)
		local ok, err = M.apply_with_state(st, { close_ips = close_ips })
		if not ok then return removed, err or "应用规则失败" end
		return removed
	end)
end

function M.unbind_tokens(ids)
	return U.with_lock(function()
		local st = S.load()
		local idset = {}
		for _, id in ipairs(ids or {}) do idset[id] = true end
		local n, close_ips = 0, {}
		for _, t in ipairs(st.tokens) do
			if idset[t.id] and t.state == "bound" then
				if t.ip then close_ips[#close_ips + 1] = t.ip end
				M.unbind_token_obj(t)
				n = n + 1
			end
		end
		S.save(st)
		local ok, err = M.apply_with_state(st, { close_ips = close_ips })
		if not ok then return n, err or "应用规则失败" end
		return n
	end)
end

function M.unbind_mac(mac)
	return U.with_lock(function()
		local st = S.load()
		mac = U.mac_normalize(mac)
		local n, close_ips = 0, {}
		if mac then
			for _, t in ipairs(st.tokens) do
				if t.state == "bound" and t.mac == mac then
					if t.ip then close_ips[#close_ips + 1] = t.ip end
					M.unbind_token_obj(t)
					n = n + 1
				end
			end
		end
		if n > 0 then
			S.save(st)
			M.apply_with_state(st, { close_ips = close_ips })
		end
		return n
	end)
end

-- 按节点一键清空该节点下所有已绑定设备（0 重载秒清）
function M.unbind_by_node(node_id)
	return U.with_lock(function()
		local st = S.load()
		node_id = U.trim(node_id or "")
		if node_id == "" then return nil, "缺少节点 ID" end
		local n, close_ips = 0, {}
		for _, t in ipairs(st.tokens) do
			if t.state == "bound" and t.node_id == node_id then
				if t.ip then close_ips[#close_ips + 1] = t.ip end
				M.unbind_token_obj(t)
				n = n + 1
			end
		end
		if n > 0 then
			S.save(st)
			local ok, err = M.apply_with_state(st, { close_ips = close_ips })
			if not ok then return n, err or "应用规则失败" end
		end
		return n
	end)
end

function M.rename_binding(id, name)
	return U.with_lock(function()
		local st = S.load()
		local key = U.trim(id or "")
		if key == "" then return nil, "缺少口令 ID 或设备 MAC" end
		local t = M.find_token(st, key)
		if not t then
			local mac = U.mac_normalize(key)
			if mac then
				for _, x in ipairs(st.tokens) do
					if x.state == "bound" and x.mac == mac then t = x; break end
				end
			end
		end
		if not t or t.state ~= "bound" or not t.mac then return nil, "该设备当前未绑定" end
		local clean, err = S.sanitize_device_name(name)
		if clean == nil then return nil, err end
		t.device_name = (clean ~= "") and clean or nil
		S.save(st)
		return {
			id = t.id, mac = t.mac, device_name = t.device_name or "",
			display_name = M.device_display_name(t), auto_name = M.device_auto_name(t),
		}
	end)
end

function M.extend_token(id, minutes)
	return U.with_lock(function()
		local st = S.load()
		local t = M.find_token(st, id)
		if not t then return nil, "口令不存在" end
		minutes = tonumber(minutes) or 0
		if minutes == 0 then return nil, "续期分钟数无效" end
		if t.state == "bound" then
			local base = (t.expires_at and t.expires_at > 0) and t.expires_at or U.now()
			t.expires_at = base + minutes * 60
		end
		S.save(st)
		return t
	end)
end

function M.set_token_validity(id, minutes)
	return U.with_lock(function()
		local st = S.load()
		local t = M.find_token(st, id)
		if not t then return nil, "口令不存在" end
		minutes = math.max(0, math.floor(tonumber(minutes) or 0))
		t.validity_min = minutes
		if t.state == "bound" then
			t.expires_at = (minutes > 0) and ((t.bound_at or U.now()) + minutes * 60) or 0
		end
		S.save(st)
		return t
	end)
end

-- ---------------------------------------------------------------------------
-- 绑定（带失败限流 + 口令防顶替 + 节点最大并发数校验 + 0 重载立即生效）
-- ---------------------------------------------------------------------------

local function fail_blocked(st, mac)
	local rec = st.fails[mac]
	if not rec then return false end
	local win = tonumber(st.settings.fail_window_sec) or 600
	if U.now() - (tonumber(rec.ts) or 0) > win then
		st.fails[mac] = nil
		return false
	end
	return (tonumber(rec.n) or 0) >= (tonumber(st.settings.max_fail) or 8)
end

local function record_fail(st, mac)
	local win = tonumber(st.settings.fail_window_sec) or 600
	local rec = st.fails[mac]
	if not rec or U.now() - (tonumber(rec.ts) or 0) > win then
		rec = { n = 0, ts = U.now() }
	end
	rec.n = (tonumber(rec.n) or 0) + 1
	rec.ts = U.now()
	st.fails[mac] = rec
end

function M.bind(code, mac, ip, hostname)
	return U.with_lock(function()
		if not M.license_active() then
			return nil, "系统未授权：请联系管理员在管理页导入有效授权码", "system_unlicensed"
		end
		local st = S.load()
		code = U.trim(code):gsub("%s", "")
		mac = U.mac_normalize(mac)
		if code == "" then return nil, "请输入口令", "empty_code" end
		if not mac then return nil, "无法识别设备 MAC，请重连 Wi-Fi 后重试", "bad_mac" end
		if fail_blocked(st, mac) then
			return nil, "尝试次数过多，请稍后再试", "too_many_fails"
		end

		local t = M.find_token_by_code(st, code)
		if not t then
			record_fail(st, mac)
			S.save(st)
			return nil, "口令不存在，请检查后重试", "invalid_code"
		end

		if t.state == "bound" and t.expires_at > 0 and U.now() >= t.expires_at then
			M.unbind_token_obj(t)
		end

		local db = N.load_db()
		-- 占用保护：同一口令不可被另一台设备顶替
		if t.state == "bound" and t.mac and t.mac ~= mac then
			local nname = M.token_node_name(t, db)
			local dname = M.device_display_name(t)
			return nil, string.format("该节点为：%s，该口令已被%s绑定", nname, dname), "token_taken", t
		end

		-- 一节点多机限额校验（max_devices = 0 表示不限制；> 0 时限制同时绑定到该节点的设备总数）
		if t.node_id and t.node_id ~= "_direct" then
			local node = N.find_node(db, t.node_id)
			if not node then
				return nil, "该口令对应的节点已被删除，请联系管理员更换口令", "node_missing"
			end
			local max_dev = tonumber(node.max_devices) or 0
			if max_dev > 0 then
				local cur_macs = {}
				for _, x in ipairs(st.tokens) do
					if x.state == "bound" and x.node_id == t.node_id and x.mac and x.mac ~= mac then
						cur_macs[x.mac] = true
					end
				end
				local cnt = 0
				for _ in pairs(cur_macs) do cnt = cnt + 1 end
				if cnt >= max_dev then
					return nil, string.format("节点「%s」已达并发上限（%d/%d 台），请使用其他节点口令", node.name, cnt, max_dev), "node_full"
				end
			end
		end

		-- 同一设备解绑旧口令并记录旧 IP 以便切新节点时清旧连接
		local close_ips = {}
		local norm_ip = U.ip_normalize(ip)
		for _, other in ipairs(st.tokens) do
			if other.id ~= t.id and other.state == "bound" and other.mac == mac then
				if other.ip then close_ips[#close_ips + 1] = other.ip end
				M.unbind_token_obj(other)
			end
		end
		if norm_ip and #close_ips > 0 then close_ips[#close_ips + 1] = norm_ip end

		t.state = "bound"
		t.mac = mac
		t.ip = norm_ip
		t.hostname = (hostname and U.trim(hostname) ~= "") and U.trim(hostname):sub(1, 64) or nil
		t.bound_at = U.now()
		t.expires_at = (t.validity_min > 0) and (t.bound_at + t.validity_min * 60) or 0
		st.fails[mac] = nil
		S.save(st)

		local ok, err = M.apply_with_state(st, { close_ips = close_ips })
		if not ok then
			return nil, "绑定已记录但下发规则失败：" .. tostring(err), "apply_failed"
		end
		return t
	end)
end

-- 手机门户端自助解绑（严格按服务端 REMOTE_ADDR 反查 MAC，仅允许解绑本机，受 self_unbind_mode 策略控制）
function M.self_unbind(remote_ip, verify_code)
	return U.with_lock(function()
		local st = S.load()
		if not U.ip_in_cidr(remote_ip, st.settings.lan_cidr) then
			return nil, "仅允许局域网内设备操作", "not_in_lan"
		end
		local mode = st.settings.self_unbind_mode or "allow"
		if mode == "disabled" then
			return nil, "管理员未开启手机端自助解绑，请联系管理员在后台解绑", "self_unbind_disabled"
		end
		local mac = M.resolve_mac(remote_ip)
		if not mac then
			return nil, "无法识别本机 MAC，请重连 Wi-Fi 后重试", "bad_mac"
		end
		if mode == "pin" and fail_blocked(st, mac) then
			return nil, "验证失败次数过多，请稍后再试", "too_many_fails"
		end

		local targets = {}
		for _, t in ipairs(st.tokens) do
			if t.state == "bound" and t.mac == mac then
				targets[#targets + 1] = t
			end
		end
		if #targets == 0 then
			return nil, "本机当前未绑定任何口令", "not_bound"
		end

		if mode == "pin" then
			local v = U.trim(tostring(verify_code or "")):gsub("%s", "")
			local pin = U.trim(tostring(st.settings.self_unbind_pin or ""))
			local matched = false
			if pin ~= "" then
				matched = (v == pin)
			else
				for _, t in ipairs(targets) do
					if v ~= "" and v == tostring(t.code or "") then matched = true; break end
				end
			end
			if not matched then
				record_fail(st, mac)
				S.save(st)
				return nil, (pin ~= "" and "解绑验证密码不正确" or "请输入当前绑定的口令进行确认"), "bad_pin"
			end
		end

		local close_ips = {}
		local norm_ip = U.ip_normalize(remote_ip)
		if norm_ip then close_ips[#close_ips + 1] = norm_ip end
		local db = N.load_db()
		local last_node = ""
		for _, t in ipairs(targets) do
			if t.ip and t.ip ~= norm_ip then close_ips[#close_ips + 1] = t.ip end
			if last_node == "" then last_node = M.token_node_name(t, db) end
			M.unbind_token_obj(t)
		end
		st.fails[mac] = nil
		S.save(st)
		local ok, err = M.apply_with_state(st, { close_ips = close_ips })
		if not ok then
			return nil, "已解除绑定但应用规则失败：" .. tostring(err), "apply_failed"
		end
		return {
			count = #targets,
			mac = mac,
			node_name = last_node,
		}
	end)
end

-- ---------------------------------------------------------------------------
-- 列表 / 门户状态 / 全局状态汇总
-- ---------------------------------------------------------------------------

function M.bound_list(st, db)
	st = st or S.load()
	db = db or N.load_db()
	local ipmap = H.exit_ip_map(st, db)
	local out = {}
	for _, t in ipairs(st.tokens) do
		if t.state == "bound" then
			local nd = M.node_detail(t.node_id, db)
			local eip = (nd.health and nd.health.exit_ip) or ""
			local share = (eip ~= "" and ipmap[eip]) and ipmap[eip].device_count or 0
			out[#out + 1] = {
				id = t.id,
				code = t.code,
				node_id = t.node_id,
				node_name = M.token_node_name(t, db),
				node_protocol = nd.protocol,
				node_exists = nd.exists,
				detour_name = nd.detour_name,
				exit_ip = eip,
				country = (nd.health and nd.health.country) or "",
				city = (nd.health and nd.health.city) or "",
				ip_drifted = (nd.health and nd.health.ip_drifted == true) or false,
				node_alive = (nd.health and nd.health.alive ~= false),
				same_exit_ip_devices = share,
				mac = t.mac,
				random_mac = U.is_random_mac(t.mac),
				ip = t.ip,
				hostname = t.hostname,
				device_name = t.device_name or "",
				display_name = M.device_display_name(t),
				auto_name = M.device_auto_name(t),
				bound_at = t.bound_at,
				expires_at = t.expires_at,
				validity_min = t.validity_min,
				proxy_ready = M.proxy_ready(t.node_id, t.mac),
			}
		end
	end
	table.sort(out, function(a, b) return (a.bound_at or 0) > (b.bound_at or 0) end)
	return out
end

function M.portal_status(remote_ip)
	local st = S.load()
	local lstate = M.license_state()
	local res = {
		version = M.VERSION,
		bound = true,
		in_lan = U.ip_in_cidr(remote_ip, st.settings.lan_cidr),
		title = st.settings.portal_title,
		desc = st.settings.portal_desc,
		footer = st.settings.portal_footer,
		portal_domain = st.settings.portal_domain or "c.cc",
		self_unbind_mode = st.settings.self_unbind_mode or "allow",
		self_unbind_need_pin = (st.settings.self_unbind_mode == "pin" and U.trim(st.settings.self_unbind_pin or "") ~= ""),
		node_name = nil,
		mac = nil,
		random_mac = false,
		proxy_ready = false,
		licensed = lstate.active == true,
		settings_enabled = st.settings.enabled == true,
		license = {
			active = lstate.active == true,
			reason = lstate.reason,
			reasonText = lstate.reasonText,
			customer = lstate.customer or "",
			exp = tonumber(lstate.exp) or 0,
			remainingDays = tonumber(lstate.remainingDays) or 0,
			graceActive = lstate.graceActive == true,
		},
	}
	if not res.licensed then
		res.bound = false
		res.settings_enabled = false
		return res
	end
	if not res.in_lan then return res end

	local mac = M.resolve_mac(remote_ip)
	res.mac = mac
	res.random_mac = U.is_random_mac(mac)
	if not mac then
		res.bound = false
		return res
	end

	for _, m in ipairs(st.settings.whitelist or {}) do
		if U.mac_normalize(m) == mac then
			res.bound = true
			res.whitelist = true
			res.proxy_ready = true
			return res
		end
	end

	local db = N.load_db()
	for _, t in ipairs(st.tokens) do
		if t.state == "bound" and t.mac == mac then
			local detail = M.node_detail(t.node_id, db)
			res.bound = true
			res.whitelist = false
			res.code = t.code
			res.node_id = t.node_id
			res.node_name = (detail.exists and detail.name ~= "") and detail.name or (t.node_name or t.node_id)
			res.node_type = detail.detour_name ~= "" and ("链式(" .. detail.detour_name .. " → " .. detail.protocol .. ")") or detail.protocol
			res.node_protocol = detail.protocol
			res.node_address = detail.address
			res.node_port = detail.port
			res.node_exists = detail.exists
			res.node_direct = detail.direct
			res.proxy_ready = M.proxy_ready(t.node_id, mac)
			res.bound_at = t.bound_at
			res.expires_at = t.expires_at
			res.validity_min = t.validity_min
			res.hostname = t.hostname
			res.device_name = M.device_display_name(t)
			res.device_custom_name = t.device_name or ""
			res.exit_ip = (detail.health and detail.health.exit_ip) or ""
			res.timezone = (detail.health and detail.health.timezone) or ""
			return res
		end
	end

	res.bound = false
	return res
end

function M.status()
	local st = S.load()
	local db = N.load_db()
	local lstate = M.license_state()
	local licensed = (lstate.active == true)
	local total, bound, unused = #st.tokens, 0, 0
	for _, t in ipairs(st.tokens) do
		if t.state == "bound" then bound = bound + 1 elseif t.state == "unused" then unused = unused + 1 end
	end

	local ctrs = NFT.read_all_counters()
	local cn_lines = 0
	local cn_raw = U.read_file("/etc/pw2token/cn.zone")
	if cn_raw then for _ in cn_raw:gmatch("[^\n]+") do cn_lines = cn_lines + 1 end end
	local cn_ts = tonumber(U.trim(U.read_file("/etc/pw2token/cn.zone.ts") or "0")) or 0
	local cn_age = (cn_ts > 0) and math.max(0, U.now() - cn_ts) or 0

	local eng = SB.engine_summary()
	local cap = H.system_capacity(st)

	return {
		version = M.VERSION,
		edition = M.EDITION,
		free_edition = M.FREE,
		architecture = "standalone-singbox-bluegreen",
		enabled = st.settings.enabled == true,
		cn_block = st.settings.cn_block == true,
		tiktok_guard = (licensed and st.settings.tiktok_guard) and true or false,
		captive_guard = (licensed and st.settings.captive_guard) and true or false,
		block_webrtc = (licensed and st.settings.block_webrtc) and true or false,
		block_webrtc_ports = NFT.WEBRTC_PORTS_TEXT,
		block_supl = (licensed and st.settings.block_supl) and true or false,
		dns_guard = (licensed and st.settings.dns_guard) and true or false,
		dns_guard_setting = st.settings.dns_guard == true,
		dns_guard_effective = (licensed and st.settings.dns_guard) and true or false,
		dns_guard_ports = NFT.DNS_GUARD_PORTS_TEXT,
		guard_ready = NFT.fw4_chains_ready() and NFT.tp_table_exists(),
		site_allow = st.settings.site_allow or {},
		site_block = st.settings.site_block or {},
		site_allow_count = #(st.settings.site_allow or {}),
		site_block_count = #(st.settings.site_block or {}),
		cn_block_state = {
			enabled = st.settings.cn_block == true,
			effective = (licensed and st.settings.cn_block and eng.running) and true or false,
			cn_nets_count = cn_lines,
			cn_list_age_sec = cn_age,
			icmp_dropped = ctrs.icmp_dropped,
			icmp_bytes = ctrs.icmp_bytes,
			dnsguard_dropped = ctrs.dnsguard_dropped,
			guard_dropped = ctrs.guard_dropped,
			supl_dropped = ctrs.supl_dropped,
		},
		engine = eng,
		capacity = cap,
		node_count = #(db.nodes or {}),
		sub_count = #(db.subscriptions or {}),
		passwall2_present = N.passwall2_present(),
		licensed = licensed,
		license = M.license_summary(),
		licenseReason = lstate.reason,
		licenseReasonText = lstate.reasonText,
		lan_if = st.settings.lan_if,
		lan_ip = st.settings.lan_ip,
		lan_cidr = st.settings.lan_cidr,
		portal_domain = st.settings.portal_domain or "c.cc",
		self_unbind_mode = st.settings.self_unbind_mode or "allow",
		self_unbind_pin = st.settings.self_unbind_pin or "",
		token_total = total,
		token_bound = bound,
		token_unused = unused,
		portal_url = "http://" .. tostring(st.settings.lan_ip) .. "/pw2token/",
	}
end

-- ---------------------------------------------------------------------------
-- 设置修改与 LAN 重探测
-- ---------------------------------------------------------------------------

function M.redetect_lan()
	return U.with_lock(function()
		local st = S.load()
		local lan = U.detect_lan()
		if not lan then return nil, "无法探测 LAN 网段" end
		st.settings.lan_if = lan.iface
		st.settings.lan_ip = lan.ip
		st.settings.lan_cidr = lan.cidr
		S.save(st)
		local ok, err = M.apply_with_state(st, { force_nft = true })
		return ok, err, lan
	end)
end

function M.set_settings(new)
	return U.with_lock(function()
		local st = S.load()
		if type(st.gate) ~= "table" then st.gate = { locked = false, was_enabled = false } end
		local licensed = M.license_active()
		local want_enable = type(new) == "table" and (new.enabled == true or new.enabled == "1" or new.enabled == 1 or new.enabled == "true")
		if want_enable and not licensed then
			return nil, "请先导入有效授权码后再开启强制门户"
		end

		local site_allow_new, site_block_new
		if type(new) == "table" and new.site_allow ~= nil then
			local err
			site_allow_new, err = S.normalize_site_list(new.site_allow)
			if not site_allow_new then return nil, err end
		end
		if type(new) == "table" and new.site_block ~= nil then
			local err
			site_block_new, err = S.normalize_site_list(new.site_block)
			if not site_block_new then return nil, err end
		end

		local function to_b(v) return (v == true or v == 1 or v == "1" or v == "true") end
		for k, v in pairs(new or {}) do
			if k == "enabled" or k == "cn_block" or k == "tiktok_guard" or k == "captive_guard"
				or k == "block_webrtc" or k == "dns_guard" or k == "block_supl" then
				st.settings[k] = to_b(v)
			elseif k == "site_allow" then
				st.settings.site_allow = site_allow_new or {}
			elseif k == "site_block" then
				st.settings.site_block = site_block_new or {}
			elseif k == "whitelist" then
				local wl = {}
				if type(v) == "string" then
					for line in v:gmatch("[^\r\n,]+") do
						local m = U.mac_normalize(line)
						if m then wl[#wl + 1] = m end
					end
				elseif type(v) == "table" then
					for _, line in ipairs(v) do
						local m = U.mac_normalize(line)
						if m then wl[#wl + 1] = m end
					end
				end
				st.settings.whitelist = wl
			elseif k == "token_length" then
				st.settings.token_length = math.max(4, math.min(12, tonumber(v) or 6))
			elseif k == "default_validity_min" then
				st.settings.default_validity_min = math.max(0, tonumber(v) or 0)
			elseif k == "drain_timeout_sec" then
				st.settings.drain_timeout_sec = math.max(10, math.min(600, tonumber(v) or 120))
			elseif k == "patrol_interval_min" then
				st.settings.patrol_interval_min = math.max(0, math.min(1440, tonumber(v) or 15))
			elseif k == "remote_dns" then
				local d = U.trim(v)
				if d ~= "" then st.settings.remote_dns = d end
			elseif k == "remote_dns_protocol" then
				if v == "tcp" or v == "udp" or v == "https" then st.settings.remote_dns_protocol = v end
			elseif k == "self_unbind_mode" then
				if v == "allow" or v == "pin" or v == "disabled" then st.settings.self_unbind_mode = v end
			elseif k == "self_unbind_pin" then
				st.settings.self_unbind_pin = U.trim(tostring(v or "")):sub(1, 16)
			elseif k == "portal_domain" then
				local pdom, perr = S.sanitize_portal_domain(v)
				if pdom == nil then return nil, perr end
				st.settings.portal_domain = pdom
			elseif k == "lan_if" or k == "lan_ip" or k == "lan_cidr"
				or k == "portal_title" or k == "portal_desc" or k == "portal_footer" then
				st.settings[k] = tostring(v)
			end
		end

		if not licensed then
			if not st.settings.enabled then st.gate.was_enabled = false end
			st.settings.enabled = false
		elseif st.settings.enabled then
			st.gate.was_enabled = false
		end

		S.save(st)
		local ok, err = M.apply_with_state(st)
		if not ok then return nil, err end
		return st.settings
	end)
end

-- 出口体检包装（带锁外执行避免长时间阻塞绑定操作）
function M.selfcheck(mac_or_id)
	return H.selfcheck_device(mac_or_id, S.load(), M.license_active())
end

function M.patrol()
	if not M.license_active() then return 0 end
	return H.patrol_step(S.load(), 3)
end

return M
