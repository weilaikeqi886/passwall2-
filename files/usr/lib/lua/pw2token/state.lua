-- PW2 口令器 V3 —— 状态与配置持久化模块
-- 存储：
--   /etc/pw2token/state.json   设置、口令/绑定、失败计数、授权门禁状态
--   /etc/pw2token/nodes.json   独立节点库、订阅列表、中转/链式配置、健康/IP漂移记录
-- 兼容平滑迁移：自动补全 v1/v2 state.json 缺失字段。

local U = require "pw2token.util"

local M = {}

M.DIR = "/etc/pw2token"
M.STATE_FILE = M.DIR .. "/state.json"
M.NODES_FILE = M.DIR .. "/nodes.json"
M.SITE_LIST_MAX = 200
M.DEVICE_NAME_MAX = 32

function M.default_settings()
	local lan = U.detect_lan() or { iface = "br-lan", ip = "192.168.1.1", prefix = 24, cidr = "192.168.1.0/24" }
	return {
		enabled = false,               -- 首次安装默认关闭门户，避免锁住管理端
		lan_if = lan.iface,
		lan_ip = lan.ip,
		lan_cidr = lan.cidr,
		portal_title = "网络口令绑定",
		portal_desc = "请输入管理员提供的口令，绑定成功后即可正常上网",
		portal_footer = "如需帮助，请联系网络管理员",
		portal_domain = "c.cc",        -- 内置局域网短域名（自动免配置劫持直达门户页，留空关闭）
		self_unbind_mode = "allow",    -- 手机自助解绑策略：allow(直接允许) | pin(需解绑码/当前口令) | disabled(禁止)
		self_unbind_pin = "",          -- self_unbind_mode=pin 时的自定义解绑码（留空则校验当前绑定的口令）
		token_length = 6,
		default_validity_min = 0,
		max_fail = 8,
		fail_window_sec = 600,
		-- TikTok 防泄漏/防封策略
		cn_block = true,               -- 国内域名/IP 黑洞 + 国内 ICMP 阻断
		tiktok_guard = true,           -- TikTok/Google/Apple/验证码核心放行保护（优先于 cn_block）
		captive_guard = true,          -- 防国产安卓误判无网自动切 4G/5G（本地 204/Success 护航）
		dns_guard = true,              -- 阻断 DoT(853) + DoH/DoH3(TCP/UDP 443) + 国内 DoH
		block_webrtc = false,          -- 可选：阻断常见 STUN/TURN UDP 端口
		block_supl = false,            -- 可选：阻断 A-GPS SUPL (TCP 7275) 辅助定位
		-- 远端 DNS（经各自节点发出）
		remote_dns = "1.1.1.1",
		remote_dns_protocol = "tcp",   -- tcp | udp | https
		-- 蓝绿零中断排空窗口（秒）：旧槽位等待存量直播/连接排空的最长时间
		drain_timeout_sec = 120,
		-- 后台巡检间隔（分钟，0=关闭自动巡检）
		patrol_interval_min = 15,
		-- 网站自定义白/黑名单（全局，已绑定设备生效）
		site_allow = {},
		site_block = {},
		-- 免绑定白名单 MAC
		whitelist = {},
	}
end

local function to_bool(v, default)
	if v == nil then return default end
	if type(v) == "boolean" then return v end
	if v == 1 or v == "1" or v == "true" then return true end
	if v == 0 or v == "0" or v == "false" then return false end
	return default
end

-- 网站白/黑名单归一化与校验（保留 V2 契约：支持 geosite:/domain:/full:/keyword:/regexp:，裸域名补 domain:）
function M.normalize_site_list(input)
	local raw_items = {}
	if type(input) == "string" then
		for line in input:gmatch("[^\r\n,]+") do raw_items[#raw_items + 1] = line end
	elseif type(input) == "table" then
		for _, v in ipairs(input) do raw_items[#raw_items + 1] = tostring(v or "") end
	elseif input == nil then
		return {}
	else
		return nil, "网站名单格式无效"
	end

	local out, seen = {}, {}
	for _, item in ipairs(raw_items) do
		local s = U.trim(item):lower()
		if s ~= "" then
			s = s:gsub("^https?://", "")
			-- 非前缀规则去掉路径/端口
			if not s:match("^[a-z]+:") then
				s = s:gsub("/.*$", ""):gsub(":%d+$", "")
			end
			s = U.trim(s)
			if s ~= "" then
				local prefix, val = s:match("^([a-z]+):(.+)$")
				if prefix then
					if prefix ~= "geosite" and prefix ~= "domain" and prefix ~= "full"
						and prefix ~= "keyword" and prefix ~= "regexp" then
						return nil, "不支持的规则前缀: " .. prefix .. "（仅支持 domain/full/keyword/regexp/geosite）"
					end
					if val:find("[%s\"'\\]") then
						return nil, "规则包含非法字符: " .. s
					end
				else
					if not s:match("^[a-z0-9][a-z0-9%.%-]*%.[a-z0-9%-]+$") then
						return nil, "域名格式无效: " .. s
					end
					s = "domain:" .. s
				end
				if not seen[s] then
					seen[s] = true
					out[#out + 1] = s
					if #out > M.SITE_LIST_MAX then
						return nil, string.format("单份名单最多 %d 条", M.SITE_LIST_MAX)
					end
				end
			end
		end
	end
	return out
end

function M.sanitize_device_name(name)
	if name == nil then return "" end
	local s = U.trim(tostring(name):gsub("%c", " "):gsub("%s+", " "))
	if s == "" then return "" end
	if U.utf8_char_len(s) > M.DEVICE_NAME_MAX then
		return nil, string.format("设备名最多 %d 个字符", M.DEVICE_NAME_MAX)
	end
	return s
end

function M.sanitize_portal_domain(dom)
	if dom == nil then return "" end
	local s = U.trim(tostring(dom)):lower()
	s = s:gsub("^https?://", ""):gsub("/.*$", ""):gsub(":%d+$", "")
	s = s:gsub("^www%.", "")
	s = U.trim(s)
	if s == "" then return "" end
	if #s > 64 or not s:match("^[a-z0-9][a-z0-9%.%-]*%.[a-z0-9%-]+$") then
		return nil, "门户短域名格式无效（示例：c.cc 或 pw.lan）"
	end
	return s
end

function M.default_state()
	return {
		version = 3,
		settings = M.default_settings(),
		gate = { locked = false, was_enabled = false },
		tokens = {},
		fails = {},
		created_at = U.now(),
	}
end

function M.normalize_state(st)
	st = type(st) == "table" and st or {}
	if type(st.settings) ~= "table" then st.settings = {} end
	local d = M.default_settings()
	for k, v in pairs(d) do
		if st.settings[k] == nil then st.settings[k] = v end
	end
	local bool_keys = {
		"enabled", "cn_block", "tiktok_guard", "captive_guard",
		"dns_guard", "block_webrtc", "block_supl",
	}
	for _, k in ipairs(bool_keys) do
		st.settings[k] = to_bool(st.settings[k], d[k])
	end
	if type(st.settings.whitelist) ~= "table" then st.settings.whitelist = {} end
	if type(st.settings.site_allow) ~= "table" then st.settings.site_allow = {} end
	if type(st.settings.site_block) ~= "table" then st.settings.site_block = {} end
	st.settings.drain_timeout_sec = math.max(10, math.min(600, tonumber(st.settings.drain_timeout_sec) or 120))
	st.settings.patrol_interval_min = math.max(0, math.min(1440, tonumber(st.settings.patrol_interval_min) or 15))
	if st.settings.remote_dns_protocol ~= "tcp" and st.settings.remote_dns_protocol ~= "udp"
		and st.settings.remote_dns_protocol ~= "https" then
		st.settings.remote_dns_protocol = "tcp"
	end
	st.settings.remote_dns = U.trim(st.settings.remote_dns or "1.1.1.1")
	if st.settings.remote_dns == "" then st.settings.remote_dns = "1.1.1.1" end
	if st.settings.self_unbind_mode ~= "allow" and st.settings.self_unbind_mode ~= "pin"
		and st.settings.self_unbind_mode ~= "disabled" then
		st.settings.self_unbind_mode = "allow"
	end
	st.settings.self_unbind_pin = U.trim(tostring(st.settings.self_unbind_pin or "")):sub(1, 16)
	local pdom = M.sanitize_portal_domain(st.settings.portal_domain)
	st.settings.portal_domain = (pdom ~= nil) and pdom or "c.cc"

	if type(st.gate) ~= "table" then st.gate = { locked = false, was_enabled = false } end
	if type(st.tokens) ~= "table" then st.tokens = {} end
	if type(st.fails) ~= "table" then st.fails = {} end
	st.version = 3

	for _, t in ipairs(st.tokens) do
		t.mac = t.mac and U.mac_normalize(t.mac) or nil
		t.ip = t.ip and U.ip_normalize(t.ip) or nil
		t.code = tostring(t.code or "")
		t.state = t.state or "unused"
		t.bound_at = tonumber(t.bound_at) or 0
		t.expires_at = tonumber(t.expires_at) or 0
		t.validity_min = tonumber(t.validity_min) or 0
		if t.device_name ~= nil then
			local dn = U.trim(tostring(t.device_name))
			t.device_name = (dn ~= "") and dn or nil
		end
		if t.hostname ~= nil then
			local hn = U.trim(tostring(t.hostname))
			t.hostname = (hn ~= "" and hn ~= "*") and hn or nil
		end
	end
	return st
end

function M.load()
	local raw = U.read_file(M.STATE_FILE)
	local st = U.json_decode(raw or "")
	if not st then
		st = M.default_state()
		local lan = U.detect_lan()
		if lan then
			st.settings.lan_if = lan.iface
			st.settings.lan_ip = lan.ip
			st.settings.lan_cidr = lan.cidr
		end
		M.save(st)
	end
	return M.normalize_state(st)
end

function M.save(st)
	st = M.normalize_state(st)
	U.mkdir_p(M.DIR)
	return U.write_file_atomic(M.STATE_FILE, U.json_encode(st))
end

-- 未授权时的安全空视图（保留数据不删，但不下发任何门户/代理/丢包策略）
function M.unlicensed_view(st)
	return {
		settings = {
			enabled = false,
			lan_if = st.settings.lan_if,
			lan_ip = st.settings.lan_ip,
			lan_cidr = st.settings.lan_cidr,
			portal_domain = st.settings.portal_domain,
			whitelist = {},
			cn_block = false,
			tiktok_guard = false,
			captive_guard = false,
			dns_guard = false,
			block_webrtc = false,
			block_supl = false,
			site_allow = {},
			site_block = {},
			remote_dns = st.settings.remote_dns,
			remote_dns_protocol = st.settings.remote_dns_protocol,
			drain_timeout_sec = st.settings.drain_timeout_sec,
		},
		tokens = {},
	}
end

return M
