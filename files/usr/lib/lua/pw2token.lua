-- PassWall2 口令器 核心模块
-- 纯 Lua 5.1 / LuCI 兼容，路由器端运行（root）
--
-- 数据模型:
--   /etc/pw2token/state.json  设置 + 口令 + 绑定记录 + 失败计数
--   nftables table inet fw4    由 /etc/nftables.d/99-pw2token.nft 定义
--                              set pw2t_bound_macs / pw2t_allow_macs /
--                              pw2t_enforce_nets / pw2t_router_ips / pw2t_lan_nets /
--                              pw2t_webrtc_ports（可选 WebRTC/STUN 阻断端口，按开关灌入/清空）
--   /etc/config/passwall2      acl_rule 段（pw2t_<tokenid>）
--
-- 约定:
--   - 未绑定设备: 只允许 DHCP/DNS/访问路由器门户/LAN 内互访，其余出网流量丢弃；
--     出网 TCP 80 放行后由 nat 链重定向到本机 80 端口，从而触发强制门户页。
--   - 绑定成功 = 记录 MAC -> 在 PassWall2 ACL 中增加 mac:XX -> node 规则，
--     之后该设备所有流量按节点代理（mode=1），并自动从 nft 黑名单中移除。
--   - 绑定关系按 MAC 保存，不依赖 DHCP 固定 IP，重连无需改 DHCP。

local jsonc = require "luci.jsonc"
local fs = require "nixio.fs"
-- 离线授权模块（需授权版）：SG1 + Ed25519 公钥验签 + 设备码。
-- 模块文件缺失时按「未授权」处理（插件不会崩溃，管理页仍可打开）。
local license = nil
pcall(function() license = require "pw2license" end)

local M = {}

M.VERSION = "0.6.5"

-- 版本类型（由安装包写入 /usr/share/pw2token/EDITION）：
--   licensed -> 需授权版（默认；缺文件也按此处理）
--   free     -> 免授权版：跳过授权门禁，其余功能与授权版一致
local function read_edition()
	local f = io.open("/usr/share/pw2token/EDITION", "r")
	if not f then return "licensed" end
	local s = f:read("*l") or ""
	f:close()
	s = s:gsub("%s", "")
	if s == "free" then return "free" end
	return "licensed"
end
M.EDITION = read_edition()
M.FREE = (M.EDITION == "free")

M.DIR = "/etc/pw2token"
M.STATE_FILE = M.DIR .. "/state.json"
M.LOCK_DIR = "/tmp/.pw2token.lock"
M.NFT_TMP = "/tmp/pw2token.nft"
M.NFT_INCLUDE = "/etc/nftables.d/99-pw2token.nft"
M.PW2 = "/etc/config/passwall2"
M.SEC_PREFIX = "pw2t_"
-- PassWall2 运行时（nftables + ACL 实例）位置，用于判断「节点代理是否已生效」
M.PW2_ACL_DIR = "/tmp/etc/passwall2/acl"
M.PW2_NFT_FAMILY = "inet"
M.PW2_NFT_TABLE = "passwall2"
M.PW2_NAT_CHAIN = "PSW2_NAT" -- REDIRECT 模式下代理设备的 MAC 重定向规则（mode=0 直连设备没有）
M.PW2_MANGLE_CHAIN = "PSW2_MANGLE" -- TPROXY 模式下代理设备的 MAC 规则
M.PW2_DNS_CHAIN = "PSW2_DNS" -- mode=0（直连）设备在该链上有 MAC return 规则（PSW2_NAT 里没有）
M.NFT_SET = {
	bound = "pw2t_bound_macs",
	allow = "pw2t_allow_macs",
	enforce = "pw2t_enforce_nets",
	router = "pw2t_router_ips",
	lan = "pw2t_lan_nets",
	ifaces = "pw2t_lan_ifs",
	bound_ips = "pw2t_bound_ips",
	webrtc = "pw2t_webrtc_ports",
}

-- 可选「阻断 WebRTC/STUN 泄漏」：常见 STUN/TURN UDP 端口（inet_service interval 集合）。
-- 默认关闭（settings.block_webrtc = false）；开启后 pw2t_pre 链会丢弃局域网设备
-- 发往这些 UDP 端口的流量（白名单设备豁免），用于降低浏览器 WebRTC 暴露公网 IP 的风险。
M.WEBRTC_PORTS = { "3478-3480", "5349", "19302-19303" }
M.WEBRTC_PORTS_TEXT = "3478/3479/3480、5349、19302/19303"

---------------------------------------------------------------------------
-- 基础工具
---------------------------------------------------------------------------

local function trim(s)
	if s == nil then return "" end
	return (tostring(s):gsub("^%s+", ""):gsub("%s+$", ""))
end

local function read_file(path)
	local f = io.open(path, "r")
	if not f then return nil end
	local data = f:read("*a")
	f:close()
	return data
end

local function write_file(path, data)
	local f = io.open(path, "w")
	if not f then return false end
	f:write(data)
	f:close()
	return true
end

local function write_file_atomic(path, data)
	local tmp = path .. ".tmp"
	if not write_file(tmp, data) then return false end
	-- rename(2) 覆盖目标文件是原子操作：不要先 remove 目标文件，
	-- 否则并发读取（CGI / 管理接口 / 测试脚本）可能读到不存在的瞬时状态。
	local ok = os.rename(tmp, path)
	if not ok then os.remove(tmp) end
	return ok
end

-- 执行命令，返回输出文本与退出码
function M.exec(cmd)
	local p = io.popen(cmd .. " 2>&1")
	if not p then return "", 1 end
	local out = p:read("*a") or ""
	local ok = p:close()
	return out, (ok and 0 or 1)
end

local function exec_quiet(cmd)
	local p = io.popen(cmd .. " >/dev/null 2>&1")
	if not p then return false end
	local ok = p:close()
	return ok and true or false
end

local function shell_quote(s)
	s = tostring(s == nil and "" or s)
	return "'" .. s:gsub("'", "'\\''") .. "'"
end

local function file_exists(path)
	return fs.access(path) ~= nil
end

local function now()
	return os.time()
end

-- ---------------------------------------------------------------------------
-- 随机源
-- 旧实现直接用 math.random 且从未 randomseed：Lua 5.1 / C 库默认种子固定，
-- 每个新进程（每次 CGI/CLI 调用）第一批随机数完全相同，导致重装后首个口令
-- 总是 037771。这里改为优先读 /dev/urandom，并用拒绝采样避免取模偏差。
-- /dev/urandom 不可用时才退回 math.random + 时间/pid/clock 种子。
-- ---------------------------------------------------------------------------

local function urandom_bytes(n)
	local f = io.open("/dev/urandom", "rb")
	if not f then return nil end
	local ok, data = pcall(f.read, f, n)
	f:close()
	if ok and type(data) == "string" and #data == n then
		return data
	end
	return nil
end

local function seed_random_fallback()
	local t = now()
	local clk = math.floor((os.clock() or 0) * 1000000)
	local pid = 0
	local f = io.open("/proc/self/stat", "r")
	if f then
		local line = f:read("*l") or ""
		f:close()
		pid = tonumber(line:match("^(%d+)")) or 0
	end
	math.randomseed((t * 1000003 + clk + pid) % 2147483647)
end

-- n 位十进制随机数（每位 0-9，均匀分布；用于口令码）
local function random_digits(n)
	n = tonumber(n) or 6
	local out = {}
	local need = n
	while need > 0 do
		local data = urandom_bytes(math.max(need * 2, 16))
		if not data then break end
		for i = 1, #data do
			local b = data:byte(i)
			-- 250 = 25 * 10，丢弃 250..255 避免 %10 偏差
			if b < 250 then
				out[#out + 1] = tostring(b % 10)
				need = need - 1
				if need == 0 then break end
			end
		end
	end
	if need > 0 then
		seed_random_fallback()
		for _ = 1, need do out[#out + 1] = tostring(math.random(0, 9)) end
	end
	return table.concat(out)
end

local function random_hex(nbytes)
	local data = urandom_bytes(nbytes)
	if data then
		return (data:gsub(".", function(c) return string.format("%02x", c:byte()) end))
	end
	seed_random_fallback()
	local out = {}
	for i = 1, nbytes do out[i] = string.format("%02x", math.random(0, 255)) end
	return table.concat(out)
end

local function mac_normalize(mac)
	if not mac then return nil end
	mac = tostring(mac):lower():gsub("%s", "")
	local hex = mac:gsub("[^0-9a-f]", "")
	if #hex ~= 12 then return nil end
	return hex:sub(1, 2) .. ":" .. hex:sub(3, 4) .. ":" .. hex:sub(5, 6) .. ":"
		.. hex:sub(7, 8) .. ":" .. hex:sub(9, 10) .. ":" .. hex:sub(11, 12)
end
M.mac_normalize = mac_normalize

local function ip_normalize(ip)
	if not ip then return nil end
	ip = trim(ip)
	if ip:match("^%d+%.%d+%.%d+%.%d+$") then return ip end
	return nil
end

local function json_encode(obj)
	if jsonc and jsonc.stringify then return jsonc.stringify(obj) end
	return "{}"
end

local function json_decode(str)
	if not str or str == "" then return nil end
	local ok, obj = pcall(jsonc.parse, str)
	if ok then return obj end
	return nil
end
M.json_encode = json_encode
M.json_decode = json_decode

----------------------------------------------------------------------------
-- 设备名称（自定义名 → DHCP 主机名 → 未知设备）
----------------------------------------------------------------------------

M.DEVICE_NAME_MAX = 32

-- 统计 UTF-8 字符数（路由器的 Lua 5.1 没有 utf8 库，按 UTF-8 字节结构手工计数）
local function utf8_char_len(s)
	s = tostring(s or "")
	local n = 0
	for i = 1, #s do
		local b = s:byte(i) or 0
		if b < 0x80 or b >= 0xC0 then n = n + 1 end
	end
	return n
end
M.utf8_char_len = utf8_char_len

-- 规范化「自定义设备名」：控制字符转空格、折叠空白、去首尾空白。
-- 返回 "" 表示清除自定义名称（恢复自动名称）；超长返回 nil, err。
local function sanitize_device_name(name)
	if name == nil then return "" end
	local s = tostring(name):gsub("%c", " "):gsub("%s+", " ")
	s = trim(s)
	if s == "" then return "" end
	if utf8_char_len(s) > M.DEVICE_NAME_MAX then
		return nil, string.format("设备名最多 %d 个字符", M.DEVICE_NAME_MAX)
	end
	return s
end
M.sanitize_device_name = sanitize_device_name

-- 从 dnsmasq 租约文件读取主机名；排除 dnsmasq 的 "*" 占位
local function dhcp_lease_hostname(mac, ip)
	local raw = read_file("/tmp/dhcp.leases")
	if not raw or raw == "" then return nil end
	for line in raw:gmatch("[^\r\n]+") do
		local line_mac, line_ip, host = line:match("^%d+%s+(%S+)%s+(%S+)%s+(%S+)")
		if host and host ~= "*" and host ~= "" then
			if mac and mac_normalize(line_mac) == mac then return host end
			if not mac and ip and line_ip == ip then return host end
		end
	end
	return nil
end

-- 设备自动名称：绑定时的 DHCP 主机名 → 实时 DHCP 租约（绑定后设备可能续租/改名）
function M.device_auto_name(t)
	if type(t) ~= "table" then return "" end
	local host = trim(t.hostname or "")
	if host ~= "" and host ~= "*" then return host end
	local mac = t.mac and mac_normalize(t.mac) or nil
	local ip = ip_normalize(t.ip)
	return dhcp_lease_hostname(mac, ip) or ""
end

-- 设备显示名：自定义名 → DHCP 主机名 → 「未知设备」
function M.device_display_name(t)
	if type(t) ~= "table" then return "未知设备" end
	local custom = trim(t.device_name or "")
	if custom ~= "" then return custom end
	local auto = M.device_auto_name(t)
	if auto ~= "" then return auto end
	return "未知设备"
end

---------------------------------------------------------------------------
-- 进程锁
---------------------------------------------------------------------------

function M.lock(timeout)
	timeout = timeout or 10
	os.execute("mkdir -p /tmp")
	local i = 0
	while i < timeout do
		local ok = exec_quiet("mkdir " .. shell_quote(M.LOCK_DIR))
		if ok then
			write_file(M.LOCK_DIR .. "/pid", tostring(os.time()))
			return true
		end
		-- 清理超时锁（超过 60 秒）
		local ts = tonumber(trim(read_file(M.LOCK_DIR .. "/pid") or "0")) or 0
		if ts > 0 and now() - ts > 60 then
			exec_quiet("rm -rf " .. shell_quote(M.LOCK_DIR))
		end
		os.execute("sleep 0.2")
		i = i + 1
	end
	return false
end

function M.unlock()
	exec_quiet("rm -rf " .. shell_quote(M.LOCK_DIR))
end

local function with_lock(fn)
	if not M.lock() then
		return nil, "系统忙，请稍后重试"
	end
	local ok, a, b, c, d = pcall(fn)
	M.unlock()
	if not ok then
		return nil, tostring(a)
	end
	return a, b, c, d
end

---------------------------------------------------------------------------
-- 网络信息
---------------------------------------------------------------------------

local function ip_to_int(ip)
	local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return nil end
	return ((tonumber(a) * 256 + tonumber(b)) * 256 + tonumber(c)) * 256 + tonumber(d)
end

local function int_to_ip(v)
	local d = v % 256; v = (v - d) / 256
	local c = v % 256; v = (v - c) / 256
	local b = v % 256; v = (v - b) / 256
	local a = v % 256
	return string.format("%d.%d.%d.%d", a, b, c, d)
end

local function net_addr(ip, prefix)
	local v = ip_to_int(ip)
	prefix = tonumber(prefix) or 24
	if not v or prefix < 0 or prefix > 32 then return nil end
	local size = 2 ^ (32 - prefix)
	local nv = math.floor(v / size) * size
	return int_to_ip(nv) .. "/" .. prefix
end

-- 返回 { iface, ip, prefix, cidr }
function M.detect_lan()
	local iface = trim(M.exec("uci -q get network.lan.device"))
	if iface == "" then
		iface = trim(M.exec("uci -q get network.lan.ifname"))
	end
	if iface == "" or iface:find(" ") then iface = "br-lan" end
	iface = iface:gsub("^%s+", ""):gsub("%s+$", "")

	local out = M.exec("ip -4 addr show " .. shell_quote(iface) .. " 2>/dev/null")
	local cidr = out:match("inet%s+([%d%.]+/%d+)")
	local ip, prefix
	if cidr then
		ip, prefix = cidr:match("^([%d%.]+)/(%d+)$")
	end
	if not ip then
		ip = trim(M.exec("uci -q get network.lan.ipaddr")):gsub("/.*$", "")
		prefix = trim(M.exec("uci -q get network.lan.netmask"))
		if prefix:match("^%d+%.%d+%.%d+%.%d+$") then
			local n = ip_to_int(prefix)
			prefix = 0
			local v = 2 ^ 31
			while v >= 1 and n and n >= v do
				prefix = prefix + 1
				n = n - v
				v = v / 2
			end
		else
			prefix = "24"
		end
	end
	if not ip or not ip:match("^%d+%.%d+%.%d+%.%d+$") then return nil end
	prefix = tonumber(prefix) or 24
	return {
		iface = iface,
		ip = ip,
		prefix = prefix,
		cidr = net_addr(ip, prefix),
	}
end

---------------------------------------------------------------------------
-- 离线授权（需授权版）
---------------------------------------------------------------------------
-- 授权码/设备码算法与 SoftGate 完全兼容，客户继续用作者本机生成器签发；
-- 插件内只有公钥，私钥/口令/生成器绝不进项目与安装包。

-- 授权模块缺失时的兜底状态（不崩溃，按未授权锁定）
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

-- 完整授权状态（含设备码/客户/序号/到期等；只读，内部会推进防回拨高水位）
function M.license_state()
	if M.FREE then
		return {
			active = true, reason = "free", reasonText = "免授权版（无需授权码）",
			watermark = "免授权版", version = M.VERSION,
			device = "", devicePretty = "", customer = "", seq = 0, tag = "",
			iat = 0, nbf = 0, exp = 0, days = 0, now = now(), remainingDays = 0,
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
	return st
end

-- 管理页/状态接口用的授权摘要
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
		now = tonumber(st.now) or now(),
		remainingDays = tonumber(st.remainingDays) or 0,
		graceUntil = tonumber(st.graceUntil) or 0,
		graceUsed = st.graceUsed == true,
		graceActive = st.graceActive == true,
		watermark = st.watermark or "未授权",
		version = st.version or M.VERSION,
	}
end

function M.license_active()
	return M.license_state().active == true
end

-- 导入授权码：验签 + 设备码匹配 + 防回滚/过期检查，成功后立即 apply 恢复门户/ACL。
-- 返回 state 或 nil, 中文错误, 错误码
function M.license_activate(code)
	if M.FREE then
		return nil, "免授权版无需导入授权码", "free_edition"
	end
	if not license then
		return nil, LICENSE_MODULE_MISSING.reasonText, "module_missing"
	end
	local st, err, ecode = license.activate(code)
	if not st then return nil, err, ecode end
	local ok, aerr = M.apply()
	st.applied = (ok ~= false)
	if ok == false then st.applyError = aerr end
	return st
end

-- 过期后申请 24 小时宽限（每个授权期一次），成功后 apply 恢复
function M.license_grace()
	if M.FREE then
		return nil, "免授权版无需授权码", "free_edition"
	end
	if not license then
		return nil, LICENSE_MODULE_MISSING.reasonText, "module_missing"
	end
	local st, err, ecode, until_ts = license.activate_grace()
	if not st then return nil, err, ecode, until_ts end
	local ok, aerr = M.apply()
	st.applied = (ok ~= false)
	if ok == false then st.applyError = aerr end
	return st, nil, nil, until_ts
end

-- 未授权时用于 nft/ACL 的「空视图」：不修改 state 内的绑定数据（重新授权后可恢复），
-- 但清空门户强制执行集合与 PassWall2 ACL；WebRTC/STUN 阻断属于可选网络策略，
-- 未授权时同样强制关闭（不执行任何由本插件写入的丢包策略）。
local function unlicensed_view(st)
	return {
		settings = {
			enabled = false,
			lan_if = st.settings.lan_if,
			lan_ip = st.settings.lan_ip,
			lan_cidr = st.settings.lan_cidr,
			whitelist = {},
			cn_block = false,
			block_webrtc = false,
		},
		tokens = {},
		acl = st.acl,
	}
end

-- 守护进程周期调用（约 60 秒一次）：授权过期/回滚 → 自动锁定；
-- 导入有效授权后 → 恢复 ACL/门户。状态未变化时不做任何操作（不重启 PassWall2）。
function M.license_guard()
	return with_lock(function()
		local st = M.load()
		if type(st.gate) ~= "table" then st.gate = { locked = false, was_enabled = false } end
		local licensed = M.license_active()
		local need = false
		if licensed then
			if st.gate.locked or st.gate.was_enabled then need = true end
		else
			if st.settings.enabled or not st.gate.locked then need = true end
		end
		if not need then return true end
		return M.apply_with_state(st)
	end)
end

---------------------------------------------------------------------------
-- 状态读写
---------------------------------------------------------------------------

local function default_settings()
	local lan = M.detect_lan() or { iface = "br-lan", ip = "192.168.1.1", prefix = 24, cidr = "192.168.1.0/24" }
	return {
		enabled = true,
		lan_if = lan.iface,
		lan_ip = lan.ip,
		lan_cidr = lan.cidr,
		portal_title = "网络口令绑定",
		portal_desc = "请输入管理员提供的口令，绑定成功后即可正常上网",
		portal_footer = "如需帮助，请联系网络管理员",
		token_length = 6,
		default_validity_min = 0,
		max_fail = 8,
		fail_window_sec = 600,
		cn_block = false,
		-- 可选：阻断 WebRTC/STUN 泄漏（默认关闭；旧 state 升级时自动补 false）
		block_webrtc = false,
		whitelist = {},
	}
end

M.default_settings = default_settings

local function default_state()
	return {
		version = 1,
		settings = default_settings(),
		acl = {
			managed = false,
			orig_acl_enable = nil,
			sig = "",
		},
		tokens = {},
		fails = {},
		created_at = now(),
	}
end

local function normalize_state(st)
	st = st or {}
	if type(st.settings) ~= "table" then st.settings = {} end
	local d = default_settings()
	for k, v in pairs(d) do
		if st.settings[k] == nil then st.settings[k] = v end
	end
	if type(st.settings.whitelist) ~= "table" then st.settings.whitelist = {} end
	-- 可选「阻断 WebRTC/STUN 泄漏」开关：旧 state 缺省 false（default_settings 已补齐），
	-- 这里再把手工改成 "1"/1/"true" 之类的兼容值归一为布尔，保证 nft 侧判断稳定。
	if type(st.settings.block_webrtc) ~= "boolean" then
		local v = st.settings.block_webrtc
		st.settings.block_webrtc = (v == true or v == 1 or v == "1" or v == "true")
	end
	if type(st.acl) ~= "table" then st.acl = { managed = false, sig = "" } end
	if type(st.tokens) ~= "table" then st.tokens = {} end
	if type(st.fails) ~= "table" then st.fails = {} end
	st.version = st.version or 1
	-- token 字段修正
	for _, t in ipairs(st.tokens) do
		t.mac = t.mac and mac_normalize(t.mac) or nil
		t.code = tostring(t.code or "")
		t.state = t.state or "unused"
		t.bound_at = tonumber(t.bound_at) or 0
		t.expires_at = tonumber(t.expires_at) or 0
		t.validity_min = tonumber(t.validity_min) or 0
		-- 设备自定义名称（旧版 state 没有该字段：自动兜底为空 = 使用自动名称）
		if t.device_name ~= nil then
			local dn = trim(tostring(t.device_name))
			t.device_name = (dn ~= "") and dn or nil
		end
		if t.hostname ~= nil then
			local hn = trim(tostring(t.hostname))
			t.hostname = (hn ~= "" and hn ~= "*") and hn or nil
		end
	end
	return st
end

function M.load()
	local raw = read_file(M.STATE_FILE)
	local st = json_decode(raw or "")
	if not st then
		st = default_state()
		-- 首次运行时探测 LAN
		local lan = M.detect_lan()
		if lan then
			st.settings.lan_if = lan.iface
			st.settings.lan_ip = lan.ip
			st.settings.lan_cidr = lan.cidr
		end
		M.save(st)
	end
	return normalize_state(st)
end

function M.save(st)
	st = normalize_state(st)
	if not file_exists(M.DIR) then
		os.execute("mkdir -p " .. shell_quote(M.DIR))
	end
	return write_file_atomic(M.STATE_FILE, json_encode(st))
end

---------------------------------------------------------------------------
-- PassWall2 节点 / ACL
---------------------------------------------------------------------------

function M.passwall2_available()
	return file_exists(M.PW2)
end

function M.passwall2_info()
	local info = {
		installed = file_exists(M.PW2),
		acl_enable = trim(M.exec("uci -q get passwall2.@global[0].acl_enable")),
		enabled = trim(M.exec("uci -q get passwall2.@global[0].enabled")),
		global_node = trim(M.exec("uci -q get passwall2.@global[0].node")),
		running = false,
	}
	if info.installed then
		local out = M.exec("pgrep -f '/usr/share/passwall2/app.sh' 2>/dev/null | head -n1")
		info.running = (trim(out) ~= "")
		if not info.running then
			local out2 = M.exec("pgrep -f '/usr/share/passwall2/nftables.sh' 2>/dev/null | head -n1")
			info.running = (trim(out2) ~= "")
		end
	end
	return info
end

-- 读取 PassWall2 节点，返回 { id, name, type, protocol, address, port, special }
function M.list_nodes()
	local nodes = {}
	if not file_exists(M.PW2) then return nodes end
	local ok = pcall(function()
		local uci = require "luci.model.uci"
		local c = uci.cursor()
		c:foreach("passwall2", "nodes", function(s)
			local id = s[".name"]
			local protocol = s.protocol or ""
			-- 跳过分流节点（如口令器自建的 pw2cn_<id> wrapper），它们不作为口令可选节点
			if id and protocol ~= "_shunt" and id:sub(1, 6) ~= "pw2cn_" then
				nodes[#nodes + 1] = {
					id = id,
					name = s.remarks and tostring(s.remarks) or id,
					type = s.type and tostring(s.type) or "",
					protocol = tostring(protocol),
					address = s.address and tostring(s.address) or "",
					port = s.port and tostring(s.port) or "",
					special = protocol:match("^_") ~= nil,
				}
			end
		end)
	end)
	if not ok then nodes = {} end
	table.sort(nodes, function(a, b) return a.name < b.name end)
	-- 直连伪节点
	table.insert(nodes, 1, {
		id = "_direct",
		name = "直连（不经过代理节点）",
		type = "",
		protocol = "_direct",
		address = "",
		port = "",
		special = true,
		direct = true,
	})
	return nodes
end

function M.node_name(node_id)
	if node_id == "_direct" then return "直连" end
	for _, n in ipairs(M.list_nodes()) do
		if n.id == node_id then return n.name end
	end
	return node_id or ""
end

-- 口令对应节点名（用于提示文案）：
-- 优先 PassWall2 当前节点 remarks（节点可能被改名），节点已删除时退回 token 里保存的名称。
function M.token_node_name(t)
	if type(t) ~= "table" then return "" end
	local node_id = tostring(t.node_id or "")
	local live = M.node_name(node_id)
	if live ~= "" and live ~= node_id then return live end
	local saved = trim(t.node_name or "")
	if saved ~= "" then return saved end
	if node_id == "_direct" then return "直连" end
	return live
end

-- 读取单个节点的详细信息（供门户页展示）。
-- 节点可能已被管理员删除：此时返回 exists=false，由调用方用 token 里保存的 node_name 降级展示。
-- 返回: { id, name, type, protocol, address, port, exists, direct }
function M.node_detail(node_id)
	node_id = tostring(node_id or "")
	local detail = {
		id = node_id,
		name = "",
		type = "",
		protocol = "",
		address = "",
		port = "",
		exists = false,
		direct = false,
	}
	if node_id == "" then return detail end
	if node_id == "_direct" then
		detail.name = "直连"
		detail.protocol = "_direct"
		detail.direct = true
		detail.exists = true
		return detail
	end
	for _, n in ipairs(M.list_nodes()) do
		if n.id == node_id then
			detail.name = n.name or ""
			detail.type = n.type or ""
			detail.protocol = n.protocol or ""
			detail.address = n.address or ""
			detail.port = n.port or ""
			detail.exists = true
			return detail
		end
	end
	return detail
end

-- 读取 PassWall2 的若干个 nft 链（一次调用），判断其中是否已出现该 MAC 的 ACL 规则
-- （nft 输出里 MAC 是小写、形如 "ether saddr aa:bb:cc:dd:ee:ff"）。
local function nft_chains_have_mac(chains, mac)
	if not chains or not mac then return false end
	local cmds = {}
	for _, chain in ipairs(chains) do
		cmds[#cmds + 1] = "nft list chain " .. M.PW2_NFT_FAMILY .. " " .. M.PW2_NFT_TABLE
			.. " " .. chain
	end
	local out = M.exec("(" .. table.concat(cmds, "; ") .. ")")
	if not out or out == "" then return false end
	return out:lower():find(mac, 1, true) ~= nil
end

-- 判断「节点代理是否已生效」（门户页必须等这个为 true 才检测落地 IP）。
--
-- 绑定/换绑后 PassWall2 会异步重启并重建 ACL 实例；本机有 74 个节点时大约需要
-- 10~80 秒。在这之前绑定设备的流量仍走直连，如果此时请求 ipcheck，就会把手机
-- 的直连出口（路由器 WAN 的国内 IP）误当成「落地 IP」显示。因此这里严格检查：
--   1) 该 token 的 ACL 实例配置已生成且核心进程在跑：
--      /tmp/etc/passwall2/acl/pw2t_<tokenid>.json + pgrep -f 'acl/pw2t_<tokenid>.json'
--   2) PassWall2 nftables 里已有该 MAC 的 ACL 规则：
--      代理设备 → PSW2_NAT（REDIRECT 模式）或 PSW2_MANGLE（TPROXY 模式），
--                 具体取决于节点类型/代理方式，所以两个链都查；
--      mode=0 直连设备 → PSW2_DNS 链（没有代理核心进程，只要求规则已加载）。
--
-- 过早判断会导致「直连 IP 被显示成落地 IP」的 bug，所以未就绪时一律返回 false。
function M.proxy_ready(tokenid, mac, direct)
	tokenid = tostring(tokenid or "")
	mac = mac and mac_normalize(mac) or nil
	if tokenid == "" or not mac then return false end
	local chains = direct and { M.PW2_DNS_CHAIN } or { M.PW2_NAT_CHAIN, M.PW2_MANGLE_CHAIN }
	if not nft_chains_have_mac(chains, mac) then return false end
	if direct then return true end

	local acl_json = M.PW2_ACL_DIR .. "/" .. M.SEC_PREFIX .. tokenid .. ".json"
	if not file_exists(acl_json) then return false end
	-- pattern 首字母写成 [a]：pgrep -f 会把外层 shell 的命令行也当作候选进程，
	-- 用字符组让命令行文本（含 "[a]cl/"）不匹配真正的 "acl/" 路径。
	local pattern = "[a]cl/" .. M.SEC_PREFIX .. tokenid .. ".json"
	local out = M.exec("pgrep -f " .. shell_quote(pattern) .. " 2>/dev/null | head -n1")
	return trim(out) ~= ""
end

function M.list_acl_sections()
	local secs = {}
	if not file_exists(M.PW2) then return secs end
	pcall(function()
		local uci = require "luci.model.uci"
		local c = uci.cursor()
		c:foreach("passwall2", "acl_rule", function(s)
			local id = s[".name"]
			if id and id:sub(1, #M.SEC_PREFIX) == M.SEC_PREFIX then
				secs[#secs + 1] = id
			end
		end)
	end)
	return secs
end

local function acl_signature(st)
	local parts = {}
	for _, t in ipairs(st.tokens) do
		if t.state == "bound" and t.mac then
			parts[#parts + 1] = table.concat({ t.id, t.mac, t.node_id or "", t.code or "" }, "|")
		end
	end
	table.sort(parts)
	return table.concat(parts, ";")
end

-- 生成写 ACL 的 shell 脚本并执行；返回 changed, need_restart
function M.acl_apply(st)
	if not file_exists(M.PW2) then
		return false, false, "PassWall2 未安装"
	end

	local desired = {}
	for _, t in ipairs(st.tokens) do
		if t.state == "bound" and t.mac then
			desired[M.SEC_PREFIX .. t.id] = t
		end
	end

	local current = {}
	for _, sec in ipairs(M.list_acl_sections()) do current[sec] = true end

	local sig = acl_signature(st)
	local cn_block = st.settings.cn_block and true or false
	local need_wrappers = {}
	local changed = false
	local lines = { "#!/bin/sh" }

	-- 删除多余段
	for sec in pairs(current) do
		if not desired[sec] then
			lines[#lines + 1] = "uci -q delete passwall2." .. sec
			changed = true
		end
	end

	local node_map = {}
	local real_nodes = {}
	for _, n in ipairs(M.list_nodes()) do
		node_map[n.id] = n.name
		real_nodes[n.id] = n
	end

	-- 从 PassWall2 全局配置继承 DNS 相关参数，确保 ACL 规则有完整的 DNS 设置
	local gdns = {}
	for _, k in ipairs({
		"remote_dns_protocol", "remote_dns", "remote_dns_query_strategy",
		"remote_dns_detour", "direct_dns_query_strategy", "remote_dns_doh",
	}) do
		local v = trim(M.exec("uci -q get passwall2.@global[0]." .. k))
		if v ~= "" then gdns[k] = v end
	end

	-- 重建需要的段（简单可靠：先删再建）
	for sec, t in pairs(desired) do
		local node_id = t.node_id or "_direct"
		local node_name = t.node_name or node_map[node_id] or node_id
		local remarks = string.format("口令器 %s · %s", t.code or "", node_name)
		remarks = remarks:gsub("[\r\n\t]", " "):sub(1, 80)
		-- 国内阻断开启时，代理节点映射到分流节点 wrapper：pw2cn_<真实节点 id>
		-- （wrapper = _shunt，默认走真实节点，命中 cn_block 组规则时黑洞）
		local acl_node = node_id
		if cn_block and node_id ~= "_direct" and real_nodes[node_id] then
			acl_node = "pw2cn_" .. node_id
			need_wrappers[node_id] = true
		end
		lines[#lines + 1] = "uci -q delete passwall2." .. sec
		lines[#lines + 1] = "uci set passwall2." .. sec .. "=acl_rule"
		lines[#lines + 1] = "uci set passwall2." .. sec .. ".enabled='1'"
		lines[#lines + 1] = "uci set passwall2." .. sec .. ".remarks=" .. shell_quote(remarks)
		lines[#lines + 1] = "uci set passwall2." .. sec .. ".interface=''"
		lines[#lines + 1] = "uci add_list passwall2." .. sec .. ".sources=" .. shell_quote(t.mac)
		if acl_node == "_direct" then
			lines[#lines + 1] = "uci set passwall2." .. sec .. ".mode='0'"
		else
			lines[#lines + 1] = "uci set passwall2." .. sec .. ".mode='1'"
			lines[#lines + 1] = "uci set passwall2." .. sec .. ".node=" .. shell_quote(acl_node)
			lines[#lines + 1] = "uci set passwall2." .. sec .. ".tcp_redir_ports='1:65535'"
			lines[#lines + 1] = "uci set passwall2." .. sec .. ".udp_redir_ports='1:65535'"
			lines[#lines + 1] = "uci set passwall2." .. sec .. ".tcp_no_redir_ports=''"
			lines[#lines + 1] = "uci set passwall2." .. sec .. ".udp_no_redir_ports=''"
			for k, v in pairs(gdns) do
				lines[#lines + 1] = "uci set passwall2." .. sec .. "." .. k .. "=" .. shell_quote(v)
			end
		end
		lines[#lines + 1] = "uci set passwall2." .. sec .. ".log='0'"
		changed = true
	end

	-- 幂等确保国内阻断所需的分流规则组 + 每个真实节点的 wrapper 节点存在
	-- （schema 与 PassWall2 26.11.23 的 shunt_rules / _shunt 节点一致，见 docs/CN_BLOCK.md）
	local wrapper_ids = {}
	for node_id in pairs(need_wrappers) do wrapper_ids[#wrapper_ids + 1] = node_id end
	table.sort(wrapper_ids)
	if #wrapper_ids > 0 then
		lines[#lines + 1] = "ensure_cnblock() {"
		lines[#lines + 1] = "  id=\"$1\""
		lines[#lines + 1] = "  uci -q get passwall2.cn_block >/dev/null 2>&1 || {"
		lines[#lines + 1] = "    uci set passwall2.cn_block=shunt_rules"
		lines[#lines + 1] = "    uci set passwall2.cn_block.remarks='阻断中国国内域名与IP'"
		lines[#lines + 1] = "    uci set passwall2.cn_block.group='cn_block'"
		lines[#lines + 1] = "    uci set passwall2.cn_block.domain_list='geosite:cn'"
		lines[#lines + 1] = "    uci set passwall2.cn_block.ip_list='geoip:cn'"
		lines[#lines + 1] = "    uci set passwall2.cn_block.network='tcp,udp'"
		lines[#lines + 1] = "  }"
		-- Google 登录/Google 服务例外：必须排在国内黑洞规则之前。
		-- 部分 Google 认证域名会被解析到国内缓存 IP（geoip:cn）或误命中 CN 域名规则，
		-- 导致 TikTok/YouTube 的 Google 账号登录一直卡在“正在验证…”。
		-- 这里对 geosite:google 先走 wrapper 的默认真实节点，再进入 cn_block 黑洞判断。
		lines[#lines + 1] = "  uci -q get passwall2.pw2_google >/dev/null 2>&1 || {"
		lines[#lines + 1] = "    uci set passwall2.pw2_google=shunt_rules"
		lines[#lines + 1] = "    uci set passwall2.pw2_google.remarks='Google 登录/服务例外（优先于国内黑洞）'"
		lines[#lines + 1] = "    uci set passwall2.pw2_google.group='cn_block'"
		lines[#lines + 1] = "    uci set passwall2.pw2_google.domain_list='geosite:google'"
		lines[#lines + 1] = "    uci set passwall2.pw2_google.network='tcp,udp'"
		lines[#lines + 1] = "  }"
		lines[#lines + 1] = "  uci reorder passwall2.pw2_google=0 2>/dev/null || true"
		lines[#lines + 1] = "  w=\"pw2cn_$1\""
		lines[#lines + 1] = "  uci -q get \"passwall2.$w\" >/dev/null 2>&1 || {"
		lines[#lines + 1] = "    t=$(uci -q get \"passwall2.$1.type\")"
		lines[#lines + 1] = "    r=$(uci -q get \"passwall2.$1.remarks\")"
		lines[#lines + 1] = "    g=$(uci -q get \"passwall2.$1.group\")"
		lines[#lines + 1] = "    uci set \"passwall2.$w=nodes\""
		lines[#lines + 1] = "    uci set \"passwall2.$w.type=$t\""
		lines[#lines + 1] = "    uci set \"passwall2.$w.protocol=_shunt\""
		lines[#lines + 1] = "    uci set \"passwall2.$w.remarks=$r（国内阻断）\""
		lines[#lines + 1] = "    uci set \"passwall2.$w.default_node=$1\""
		lines[#lines + 1] = "    uci set \"passwall2.$w.shunt_group=cn_block\""
		lines[#lines + 1] = "    uci set \"passwall2.$w.cn_block=_blackhole\""
		lines[#lines + 1] = "    uci set \"passwall2.$w.pw2_google=_default\""
		lines[#lines + 1] = "    [ -n \"$g\" ] && uci set \"passwall2.$w.group=$g\""
		lines[#lines + 1] = "  }"
		lines[#lines + 1] = "  uci set \"passwall2.$w.pw2_google=_default\""
		lines[#lines + 1] = "}"
		for _, node_id in ipairs(wrapper_ids) do
			lines[#lines + 1] = "ensure_cnblock " .. shell_quote(node_id)
		end
	end

	-- ACL 总开关：有绑定设备时必须打开
	local acl_now = trim(M.exec("uci -q get passwall2.@global[0].acl_enable"))
	local want_acl = (next(desired) ~= nil)
	local acl_changed = false
	if want_acl and acl_now ~= "1" then
		if not st.acl.managed then
			st.acl.orig_acl_enable = (acl_now == "" and "0" or acl_now)
			st.acl.managed = true
		end
		lines[#lines + 1] = "uci set passwall2.@global[0].acl_enable='1'"
		acl_changed = true
		changed = true
	elseif (not want_acl) and st.acl.managed and acl_now == "1" then
		-- 没有任何绑定口令时，若没有其他 ACL 规则，恢复原有开关
		local other = 0
		pcall(function()
			local uci = require "luci.model.uci"
			local c = uci.cursor()
			c:foreach("passwall2", "acl_rule", function(s)
				local id = s[".name"] or ""
				if id:sub(1, #M.SEC_PREFIX) ~= M.SEC_PREFIX then other = other + 1 end
			end)
		end)
		if other == 0 then
			lines[#lines + 1] = "uci set passwall2.@global[0].acl_enable="
				.. shell_quote(st.acl.orig_acl_enable or "0")
			st.acl.managed = false
			acl_changed = true
			changed = true
		end
	end

	local sig_changed = (sig ~= (st.acl and st.acl.sig or ""))
	if sig_changed then changed = true end

	if not changed then
		st.acl.sig = sig
		return false, false
	end

	lines[#lines + 1] = "uci commit passwall2"
	local script = table.concat(lines, "\n") .. "\n"
	local tmp = "/tmp/pw2token-acl.sh"
	write_file(tmp, script)
	local out, rc = M.exec("sh " .. tmp)
	os.remove(tmp)
	if rc ~= 0 and out ~= "" then
		return false, false, "写入 PassWall2 ACL 失败: " .. trim(out):sub(1, 200)
	end

	st.acl.sig = sig
	local need_restart = changed
	return true, need_restart
end

function M.restart_passwall2()
	if not file_exists("/etc/init.d/passwall2") then return false end
	exec_quiet("(sleep 1; /etc/init.d/passwall2 restart >/tmp/pw2token-passwall2.log 2>&1) &")
	return true
end

---------------------------------------------------------------------------
-- nftables 应用
---------------------------------------------------------------------------

local function nft_add_elements(name, elems)
	if not elems or #elems == 0 then return "" end
	return string.format("add element inet fw4 %s { %s }\n", name, table.concat(elems, ", "))
end

local function build_nft_batch(st)
	local bound, bound_ips, allow = {}, {}, {}
	for _, t in ipairs(st.tokens) do
		if t.state == "bound" and t.mac then bound[#bound + 1] = t.mac end
		if t.state == "bound" and ip_normalize(t.ip) then bound_ips[#bound_ips + 1] = ip_normalize(t.ip) end
	end
	for _, m in ipairs(st.settings.whitelist or {}) do
		local nm = mac_normalize(m)
		if nm then allow[#allow + 1] = nm end
	end

	local enforce = {}
	if st.settings.enabled then
		enforce[1] = st.settings.lan_cidr
	end

	-- 可选 WebRTC/STUN 泄漏阻断：开启时把常见 STUN/TURN UDP 端口灌入集合，
	-- 关闭时清空集合（空集合不匹配任何流量 -> 规则存在但不生效）。
	-- 集合在 /etc/nftables.d/99-pw2token.nft 中声明，fw4 重启后本函数会重新灌入。
	local webrtc = {}
	if st.settings.block_webrtc then
		webrtc = M.WEBRTC_PORTS
	end

	local lines = {
		"flush set inet fw4 " .. M.NFT_SET.bound,
		nft_add_elements(M.NFT_SET.bound, bound),
		"flush set inet fw4 " .. M.NFT_SET.bound_ips,
		nft_add_elements(M.NFT_SET.bound_ips, bound_ips),
		"flush set inet fw4 " .. M.NFT_SET.allow,
		nft_add_elements(M.NFT_SET.allow, allow),
		"flush set inet fw4 " .. M.NFT_SET.enforce,
		nft_add_elements(M.NFT_SET.enforce, enforce),
		"flush set inet fw4 " .. M.NFT_SET.router,
		nft_add_elements(M.NFT_SET.router, { st.settings.lan_ip }),
		"flush set inet fw4 " .. M.NFT_SET.lan,
		nft_add_elements(M.NFT_SET.lan, { st.settings.lan_cidr }),
		"flush set inet fw4 " .. M.NFT_SET.ifaces,
		nft_add_elements(M.NFT_SET.ifaces, { st.settings.lan_if }),
		"flush set inet fw4 " .. M.NFT_SET.webrtc,
		nft_add_elements(M.NFT_SET.webrtc, webrtc),
	}
	return table.concat(lines, "\n") .. "\n"
end

local function nft_chain_ready()
	local out = M.exec("nft list chain inet fw4 pw2t_pre 2>/dev/null")
	return out:find("pw2t_pre", 1, true) ~= nil
end

function M.nft_apply(st)
	local batch = build_nft_batch(st)
	local function try()
		write_file(M.NFT_TMP, batch)
		local out, rc = M.exec("nft -f " .. M.NFT_TMP)
		os.remove(M.NFT_TMP)
		return rc == 0, out
	end
	local ok, out = try()
	if not ok then
		-- fw4 尚未加载 include 或刚重启过，重载一次后重试
		if not nft_chain_ready() then
			M.exec("fw4 restart")
			ok, out = try()
		end
	end
	if not ok then
		return false, trim(out or ""):sub(1, 200)
	end
	return true
end

---------------------------------------------------------------------------
-- 口令管理
---------------------------------------------------------------------------

local function gen_id(st)
	local used = {}
	for _, t in ipairs(st.tokens) do used[t.id] = true end
	local i = 0
	while i < 100 do
		local id = string.format("t%x%s", now() % 0xffffffffff, random_hex(2))
		if not used[id] then return id end
		i = i + 1
	end
	return "t" .. tostring(now()) .. random_hex(2)
end

local function gen_code(st, len)
	len = tonumber(len) or 6
	if len < 4 then len = 4 end
	if len > 12 then len = 12 end
	local used = {}
	for _, t in ipairs(st.tokens) do used[t.code] = true end
	for _ = 1, 500 do
		local code = random_digits(len)
		if not used[code] then return code end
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

function M.find_token(st, id)
	for _, t in ipairs(st.tokens) do
		if t.id == id then return t end
	end
	return nil
end

-- 批量创建口令
function M.create_tokens(node_ids, count, validity_min)
	return with_lock(function()
		if not M.license_active() then
			return nil, "口令器未授权：请先在管理页「授权」页导入有效授权码"
		end
		local st = M.load()
		count = tonumber(count) or 1
		if count < 1 then count = 1 end
		if count > 500 then count = 500 end
		validity_min = tonumber(validity_min) or 0
		if validity_min < 0 then validity_min = 0 end
		local created = {}
		local node_names = {}
		for _, n in ipairs(M.list_nodes()) do node_names[n.id] = n.name end
		for _, node_id in ipairs(node_ids) do
			if node_id == "_direct" or node_names[node_id] then
				for _ = 1, count do
					local code = gen_code(st, st.settings.token_length)
					if not code then break end
					local t = {
						id = gen_id(st),
						code = code,
						node_id = node_id,
						node_name = (node_id == "_direct") and "直连" or node_names[node_id],
						created_at = now(),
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
		M.save(st)
		return created
	end)
end

function M.delete_tokens(ids)
	return with_lock(function()
		local st = M.load()
		local del = {}
		for _, id in ipairs(ids) do del[id] = true end
		local kept, removed = {}, 0
		for _, t in ipairs(st.tokens) do
			if del[t.id] then
				removed = removed + 1
			else
				kept[#kept + 1] = t
			end
		end
		st.tokens = kept
		M.save(st)
		local ok2, err2 = M.apply_with_state(st)
		if ok2 then return removed, nil end
		return removed, err2 or "应用规则失败"
	end)
end

function M.unbind_token(st, t)
	t.state = "unused"
	t.mac = nil
	t.ip = nil
	t.hostname = nil
	-- 自定义设备名随绑定一起失效：下次绑定新设备重新使用自动名称
	t.device_name = nil
	t.bound_at = 0
	t.expires_at = 0
end

function M.unbind_tokens(ids)
	return with_lock(function()
		local st = M.load()
		local n = 0
		local idset = {}
		for _, id in ipairs(ids) do idset[id] = true end
		for _, t in ipairs(st.tokens) do
			if idset[t.id] and t.state == "bound" then
				M.unbind_token(st, t)
				n = n + 1
			end
		end
		M.save(st)
		local ok2, err2 = M.apply_with_state(st)
		if ok2 then return n, nil end
		return n, err2 or "应用规则失败"
	end)
end

-- 重命名已绑定设备的显示名（只改 state，不影响 PassWall2 ACL，无需重启）
-- id 或 mac 二选一；name 为空字符串 = 清除自定义名称、恢复自动名称。
function M.rename_binding(id, name)
	return with_lock(function()
		local st = M.load()
		local key = trim(id or "")
		if key == "" then return nil, "缺少口令 ID 或设备 MAC" end
		local t = M.find_token(st, key)
		if not t then
			local mac = mac_normalize(key)
			if mac then
				for _, x in ipairs(st.tokens) do
					if x.state == "bound" and x.mac == mac then t = x break end
				end
			end
		end
		if not t then return nil, "绑定不存在或口令已解绑" end
		if t.state ~= "bound" or not t.mac then return nil, "该口令当前未绑定设备" end
		local clean, err = sanitize_device_name(name)
		if clean == nil then return nil, err end
		t.device_name = (clean ~= "") and clean or nil
		M.save(st)
		return {
			id = t.id,
			mac = t.mac,
			device_name = t.device_name or "",
			display_name = M.device_display_name(t),
			auto_name = M.device_auto_name(t),
		}
	end)
end

function M.unbind_mac(mac)
	return with_lock(function()
		local st = M.load()
		mac = mac_normalize(mac)
		local n = 0
		if mac then
			for _, t in ipairs(st.tokens) do
				if t.state == "bound" and t.mac == mac then
					M.unbind_token(st, t)
					n = n + 1
				end
			end
		end
		if n > 0 then
			M.save(st)
			M.apply_with_state(st)
		end
		return n
	end)
end

function M.extend_token(id, minutes)
	return with_lock(function()
		local st = M.load()
		local t = M.find_token(st, id)
		if not t then return nil, "口令不存在" end
		minutes = tonumber(minutes) or 0
		if minutes == 0 then
			return nil, "续期分钟数无效"
		end
		if t.state == "bound" then
			if t.expires_at and t.expires_at > 0 then
				t.expires_at = t.expires_at + minutes * 60
			else
				t.expires_at = now() + minutes * 60
			end
		end
		M.save(st)
		return t
	end)
end

function M.set_token_validity(id, minutes)
	return with_lock(function()
		local st = M.load()
		local t = M.find_token(st, id)
		if not t then return nil, "口令不存在" end
		minutes = tonumber(minutes) or 0
		if minutes < 0 then minutes = 0 end
		t.validity_min = minutes
		if t.state == "bound" and minutes > 0 then
			t.expires_at = (t.bound_at or now()) + minutes * 60
		elseif minutes == 0 and t.state == "bound" then
			t.expires_at = 0
		end
		M.save(st)
		return t
	end)
end

---------------------------------------------------------------------------
-- 绑定 / 解绑
---------------------------------------------------------------------------

function M.resolve_mac(ip)
	ip = ip_normalize(ip)
	if not ip then return nil end
	local iface = M.load().settings.lan_if or "br-lan"
	local out = M.exec("ip neigh show to " .. shell_quote(ip) .. " dev " .. shell_quote(iface) .. " 2>/dev/null")
	local mac = out:match("lladdr%s+([%x:]+)")
	if not mac then
		local arp = read_file("/proc/net/arp") or ""
		for line in arp:gmatch("[^\n]+") do
			local aip, _, _, amac = line:match("^(%S+)%s+%S+%s+%S+%s+(%S+)%s+%S+%s+(%S+)%s+(%S+)$")
			if aip == ip and amac then mac = amac end
		end
	end
	return mac and mac_normalize(mac) or nil
end

function M.client_hostname(ip)
	ip = ip_normalize(ip)
	if not ip then return nil end
	local lease = read_file("/tmp/dhcp.leases") or ""
	for line in lease:gmatch("[^\n]+") do
		local _, _, lip, host = line:match("^(%d+)%s+(%S+)%s+(%S+)%s+(%S+)")
		if lip == ip and host and host ~= "*" then return host end
	end
	return nil
end

function M.fail_blocked(st, mac)
	local rec = st.fails[mac]
	if not rec then return false end
	local window = tonumber(st.settings.fail_window_sec) or 600
	if now() - (tonumber(rec.ts) or 0) > window then
		st.fails[mac] = nil
		return false
	end
	return (tonumber(rec.n) or 0) >= (tonumber(st.settings.max_fail) or 8)
end

function M.record_fail(st, mac)
	local window = tonumber(st.settings.fail_window_sec) or 600
	local rec = st.fails[mac]
	if not rec or now() - (tonumber(rec.ts) or 0) > window then
		rec = { n = 0, ts = now() }
	end
	rec.n = (tonumber(rec.n) or 0) + 1
	rec.ts = now()
	st.fails[mac] = rec
end

local function looks_lan(ip)
	local st = M.load()
	if not ip_normalize(ip) then return false end
	local p = st.settings.lan_cidr or ""
	local net, prefix = p:match("^([%d%.]+)/(%d+)$")
	if not net then return false end
	local a = ip_to_int(ip)
	local b = ip_to_int(net)
	if not a or not b then return false end
	local size = 2 ^ (32 - (tonumber(prefix) or 24))
	return a >= b and a < b + size
end

-- 绑定口令到设备；返回 ok, err, kind, token
-- kind: "token_taken" = 口令仍被其它设备占用（拒绝绑定），调用方可据此给前端更明确的提示。
-- 注意: 调用方负责随后调用 apply
function M.bind(code, mac, ip, hostname)
	return with_lock(function()
		if not M.license_active() then
			return nil, "系统未授权：请管理员在管理页「授权」页导入有效授权码后再绑定", "system_unlicensed"
		end
		local st = M.load()
		code = trim(code):gsub("%s", "")
		mac = mac_normalize(mac)
		if code == "" then return nil, "请输入口令", "empty_code" end
		if not mac then return nil, "无法识别设备 MAC，请重新连接 Wi-Fi 后再试", "bad_mac" end
		if M.fail_blocked(st, mac) then
			return nil, "尝试次数过多，请稍后再试", "too_many_fails"
		end
		local t = M.find_token_by_code(st, code)
		if not t then
			M.record_fail(st, mac)
			M.save(st)
			return nil, "口令不存在，请检查后重试", "invalid_code"
		end
		-- 过期口令先自动解绑：过期/已解绑的口令允许新设备正常绑定
		if t.state == "bound" and t.expires_at and t.expires_at > 0 and now() >= t.expires_at then
			M.unbind_token(st, t)
		end
		-- 口令仍被「另一台设备」占用 → 拒绝，避免未解绑口令被顶替（同 MAC 重输仍放行）
		if t.state == "bound" and t.mac and t.mac ~= mac then
			local node_name = M.token_node_name(t)
			local device_name = M.device_display_name(t)
			return nil, string.format("该节点为：%s，该口令已被%s绑定", node_name, device_name),
				"token_taken", t
		end
		-- 同一设备只保留一个绑定
		for _, other in ipairs(st.tokens) do
			if other.id ~= t.id and other.state == "bound" and other.mac == mac then
				M.unbind_token(st, other)
			end
		end
		-- 同一设备重新输入同一口令：允许，刷新绑定时间/有效期（自定义设备名保留）
		t.state = "bound"
		t.mac = mac
		t.ip = ip_normalize(ip)
		t.hostname = hostname and tostring(hostname):sub(1, 64) or nil
		t.bound_at = now()
		local v = tonumber(t.validity_min) or 0
		t.expires_at = (v > 0) and (t.bound_at + v * 60) or 0
		st.fails[mac] = nil
		M.save(st)
		return t
	end)
end

---------------------------------------------------------------------------
-- 状态汇总 / 门户状态
---------------------------------------------------------------------------

function M.bound_list(st)
	st = st or M.load()
	local out = {}
	for _, t in ipairs(st.tokens) do
		if t.state == "bound" then
			out[#out + 1] = {
				id = t.id,
				code = t.code,
				node_id = t.node_id,
				node_name = M.token_node_name(t),
				mac = t.mac,
				ip = t.ip,
				hostname = t.hostname,
				-- 设备名：device_name = 自定义名称（空 = 未自定义），
				-- display_name = 最终显示名（自定义 → DHCP 主机名 → 未知设备）
				device_name = t.device_name or "",
				display_name = M.device_display_name(t),
				auto_name = M.device_auto_name(t),
				bound_at = t.bound_at,
				expires_at = t.expires_at,
				validity_min = t.validity_min,
			}
		end
	end
	table.sort(out, function(a, b) return (a.bound_at or 0) > (b.bound_at or 0) end)
	return out
end

function M.portal_status(remote_ip)
	local st = M.load()
	local res = {
		bound = true,
		in_lan = looks_lan(remote_ip),
		title = st.settings.portal_title,
		desc = st.settings.portal_desc,
		footer = st.settings.portal_footer,
		node_name = nil,
		mac = nil,
		-- 已绑定设备：节点代理（PassWall2 ACL 实例）是否已生效。
		-- 门户页只有等它为 true 才去请求 ipcheck，避免 ACL 未生效时把直连 IP 当成落地 IP。
		proxy_ready = false,
		-- 门户页展示的授权状态（未授权时不允许绑定，页面显示系统未授权提示）
		licensed = false,
		settings_enabled = st.settings.enabled and true or false,
	}
	local lstate = M.license_state()
	res.licensed = lstate.active == true
	res.license = {
		active = res.licensed,
		reason = lstate.reason,
		reasonText = lstate.reasonText,
		customer = lstate.customer or "",
		exp = tonumber(lstate.exp) or 0,
		remainingDays = tonumber(lstate.remainingDays) or 0,
		graceActive = lstate.graceActive == true,
	}
	-- 未授权：门户功能锁定，不展示绑定表单（管理页仍可正常打开用于导入授权码）
	if not res.licensed then
		res.bound = false
		res.settings_enabled = false
		return res
	end
	if not res.in_lan then return res end
	local mac = M.resolve_mac(remote_ip)
	res.mac = mac
	if not mac then
		res.bound = false
		return res
	end
	for _, m in ipairs(st.settings.whitelist or {}) do
		if mac_normalize(m) == mac then
			res.bound = true
			res.whitelist = true
			res.node_name = nil
			res.bound_at = 0
			res.expires_at = 0
			return res
		end
	end
	for _, t in ipairs(st.tokens) do
		if t.state == "bound" and t.mac == mac then
			local detail = M.node_detail(t.node_id or "")
			res.bound = true
			res.whitelist = false
			res.code = t.code
			res.node_id = detail.id ~= "" and detail.id or (t.node_id or "")
			-- 节点已被删除时优雅降级：沿用 token 中保存的节点名称
			if detail.exists and detail.name ~= "" then
				res.node_name = detail.name
			else
				res.node_name = t.node_name or M.node_name(t.node_id or "")
			end
			res.node_type = detail.type
			res.node_protocol = detail.protocol
			res.node_address = detail.address
			res.node_port = detail.port
			res.node_exists = detail.exists and true or false
			res.node_direct = detail.direct and true or false
			-- 严格检查节点代理是否已生效；false/字段缺失时前端只等待、绝不发 ipcheck 请求
			res.proxy_ready = M.proxy_ready(t.id, mac, res.node_direct)
			res.bound_at = tonumber(t.bound_at) or 0
			res.expires_at = tonumber(t.expires_at) or 0
			res.validity_min = tonumber(t.validity_min) or 0
			res.hostname = t.hostname
			-- 设备名（门户展示「绑定设备」）：自定义名 → DHCP 主机名 → 未知设备
			res.device_name = M.device_display_name(t)
			res.device_custom_name = t.device_name or ""
			return res
		end
	end
	res.bound = false
	return res
end

function M.status()
	local st = M.load()
	local p2 = M.passwall2_info()
	local lstate = M.license_state()
	local total, bound, unused = #st.tokens, 0, 0
	for _, t in ipairs(st.tokens) do
		if t.state == "bound" then bound = bound + 1 elseif t.state == "unused" then unused = unused + 1 end
	end
	return {
		version = M.VERSION,
		edition = M.EDITION,
		free_edition = M.FREE,
		enabled = st.settings.enabled and true or false,
		cn_block = st.settings.cn_block and true or false,
		-- 有效状态：未授权时本插件不执行任何丢包策略，故按 unlicensed_view 显示为关闭
		-- （state 中保存的开关值不会被清除，重新授权后自动恢复生效）。
		block_webrtc = (lstate.active == true and st.settings.block_webrtc) and true or false,
		block_webrtc_ports = M.WEBRTC_PORTS_TEXT,
		licensed = lstate.active == true,
		license = M.license_summary(),
		licenseReason = lstate.reason,
		licenseReasonText = lstate.reasonText,
		lan_if = st.settings.lan_if,
		lan_ip = st.settings.lan_ip,
		lan_cidr = st.settings.lan_cidr,
		token_total = total,
		token_bound = bound,
		token_unused = unused,
		passwall2 = p2,
		portal_url = "http://" .. tostring(st.settings.lan_ip) .. "/pw2token/",
		acl_rules = #M.list_acl_sections(),
	}
end

---------------------------------------------------------------------------
-- 应用 / 同步
---------------------------------------------------------------------------

-- 内部: 已加载 state 时执行应用
function M.apply_with_state(st)
	if not st then st = M.load() end
	if type(st.gate) ~= "table" then st.gate = { locked = false, was_enabled = false } end

	-- ---------- 授权门禁 ----------
	-- 未授权（未导入/过期/设备不符/重放/密钥或 openssl 缺失）：强制关闭强制门户，
	-- 清空 pw2t_* ACL 与 nft 集合（门户不生效，网络恢复直连）；管理页仍可访问以便导入授权。
	-- 管理员原本手动开启着门户时，用 gate.was_enabled 记住，导入有效授权后自动恢复。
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

	-- 过期清理（未授权时保留绑定数据，重新授权后 apply 可继续使用）
	local expired = 0
	if licensed then
		for _, t in ipairs(st.tokens) do
			if t.state == "bound" and t.expires_at and t.expires_at > 0 and now() >= t.expires_at then
				M.unbind_token(st, t)
				expired = expired + 1
			end
		end
	end

	local eff = licensed and st or unlicensed_view(st)

	-- nft
	local nft_ok, nft_err = M.nft_apply(eff)

	-- ACL
	local acl_changed, need_restart, acl_err = M.acl_apply(eff)

	M.save(st)

	if need_restart then
		M.restart_passwall2()
	end

	if not nft_ok then
		return false, nft_err or "nftables 应用失败",
			{ expired = expired, acl_changed = acl_changed, licensed = licensed }
	end
	return true, nil,
		{ expired = expired, acl_changed = acl_changed, acl_err = acl_err, licensed = licensed }
end

function M.apply()
	local st = M.load()
	return M.apply_with_state(st)
end

-- 守护进程循环调用：同步 nft + 过期。未授权时用空视图，避免把已清理的集合又灌回去。
function M.sync()
	return with_lock(function()
		local st = M.load()
		if type(st.gate) ~= "table" then st.gate = { locked = false, was_enabled = false } end
		local licensed = M.license_active()
		if not licensed and st.settings.enabled then
			st.settings.enabled = false
			st.gate.was_enabled = true
			st.gate.locked = true
			M.save(st)
			return M.apply_with_state(st)
		end
		local expired = 0
		if licensed then
			for _, t in ipairs(st.tokens) do
				if t.state == "bound" and t.expires_at and t.expires_at > 0 and now() >= t.expires_at then
					M.unbind_token(st, t)
					expired = expired + 1
				end
			end
		end
		if expired > 0 then
			M.save(st)
			local ok, err = M.apply_with_state(st)
			return ok, err
		end
		local eff = licensed and st or unlicensed_view(st)
		local ok, err = M.nft_apply(eff)
		return ok, err
	end)
end

-- 维护/修复: 重建 ACL 与 nft
function M.repair()
	return with_lock(function()
		local st = M.load()
		st.acl.sig = "" -- 强制重建
		M.save(st)
		return M.apply_with_state(st)
	end)
end

---------------------------------------------------------------------------
-- 门户探针文件 / 首页（LAN IP 变化时自动重写）
---------------------------------------------------------------------------

M.PROBE_MARK = "__PW2TOKEN__"
M.PROBE_PATHS = {
	"hotspot-detect.html",
	"library/test/success.html",
	"generate_204",
	"gen_204",
	"connecttest.txt",
	"redirect",
	"canonical.html",
	"success.txt",
	"ncsi.txt",
}

local function probe_content(ip)
	return string.format(
		'<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
		.. '<meta name="viewport" content="width=device-width,initial-scale=1">'
		.. '<meta http-equiv="refresh" content="0;url=http://%s/pw2token/">'
		.. '<title>网络口令绑定</title></head>'
		.. '<body style="font-family:-apple-system,\'PingFang SC\',\'Microsoft YaHei\',sans-serif;'
		.. 'background:#0b1220;color:#e8eefc;margin:0;padding:40px 20px;text-align:center">'
		.. '<p style="font-size:16px">正在打开网络口令绑定页面…</p>'
		.. '<p><a style="color:#6aa4ff" href="http://%s/pw2token/">如果没有自动跳转，请点这里</a></p>'
		.. '<!-- %s --><script>location.replace(\'http://%s/pw2token/\');</script></body></html>',
		ip, ip, M.PROBE_MARK, ip)
end

local function index_content(ip)
	return string.format(
		'<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
		.. '<meta name="viewport" content="width=device-width,initial-scale=1"><title>管理入口</title></head>'
		.. '<body style="font-family:-apple-system,\'PingFang SC\',\'Microsoft YaHei\',sans-serif;'
		.. 'background:#f2f5fb;color:#1d2740;padding:40px 20px;text-align:center"><p>正在进入…</p>'
		.. '<!-- %s --><script>'
		.. 'fetch(\'/cgi-bin/pw2token?action=status&_=\'+Date.now(),{cache:\'no-store\'})'
		.. '.then(function(r){return r.json();})'
		.. '.then(function(s){location.replace(s.bound?\'/cgi-bin/luci/\':\'/pw2token/\');})'
		.. '.catch(function(){location.replace(\'/cgi-bin/luci/\');});'
		.. '</script></body></html>', M.PROBE_MARK)
end

function M.write_probe_pages(st)
	st = st or M.load()
	local ip = st.settings.lan_ip
	if not ip then return false end
	os.execute("mkdir -p /www/library/test")
	local content = probe_content(ip)
	for _, rel in ipairs(M.PROBE_PATHS) do
		local path = "/www/" .. rel
		os.execute("mkdir -p " .. shell_quote(path:gsub("/[^/]*$", "")))
		write_file(path, content)
	end
	write_file("/www/index.html", index_content(ip))
	st.settings.probes_ip = ip
	return true
end

---------------------------------------------------------------------------
-- 设置
---------------------------------------------------------------------------

-- 重新探测 LAN 网段（修改路由器 LAN 配置后使用）
function M.redetect_lan()
	return with_lock(function()
		local st = M.load()
		local lan = M.detect_lan()
		if not lan then return nil, "无法探测 LAN 网段" end
		st.settings.lan_if = lan.iface
		st.settings.lan_ip = lan.ip
		st.settings.lan_cidr = lan.cidr
		st.settings.probes_ip = nil
		M.save(st)
		local ok, err = M.apply_with_state(st)
		return ok, err, lan
	end)
end

function M.set_settings(new)
	return with_lock(function()
		local st = M.load()
		if type(st.gate) ~= "table" then st.gate = { locked = false, was_enabled = false } end
		local licensed = M.license_active()
		-- 未授权时拒绝开启强制门户（其余设置允许保存，但门户不会生效）
		local want_enable = type(new) == "table" and (new.enabled == true or new.enabled == "1" or new.enabled == 1)
		if want_enable and not licensed then
			return nil, "请先导入有效授权码后再开启强制门户"
		end
		for k, v in pairs(new or {}) do
			if k == "enabled" then
				st.settings.enabled = (v == true or v == "1" or v == 1)
			elseif k == "cn_block" then
				st.settings.cn_block = (v == true or v == "1" or v == 1)
			elseif k == "block_webrtc" then
				-- 可选 WebRTC/STUN 泄漏阻断开关（默认关闭）；未授权时仍可保存偏好，
				-- 但 apply 使用 unlicensed_view -> 不会真的灌入丢包端口。
				st.settings.block_webrtc = (v == true or v == "1" or v == 1)
			elseif k == "whitelist" then
				local wl = {}
				if type(v) == "string" then
					for line in v:gmatch("[^\n,]+") do
						local m = mac_normalize(line)
						if m then wl[#wl + 1] = m end
					end
				elseif type(v) == "table" then
					for _, line in ipairs(v) do
						local m = mac_normalize(line)
						if m then wl[#wl + 1] = m end
					end
				end
				st.settings.whitelist = wl
			elseif k == "token_length" then
				local n = tonumber(v) or 6
				if n < 4 then n = 4 end
				if n > 12 then n = 12 end
				st.settings.token_length = n
			elseif k == "default_validity_min" then
				local n = tonumber(v) or 0
				if n < 0 then n = 0 end
				st.settings.default_validity_min = n
			elseif k == "lan_if" or k == "lan_ip" or k == "lan_cidr"
				or k == "portal_title" or k == "portal_desc" or k == "portal_footer" then
				st.settings[k] = tostring(v)
			end
		end
		if not licensed then
			-- 未授权：强制关闭门户；显式关闭则清除「授权恢复后自动开启」标记
			if not st.settings.enabled then st.gate.was_enabled = false end
			st.settings.enabled = false
		elseif st.settings.enabled then
			st.gate.was_enabled = false
		end
		M.save(st)
		M.apply_with_state(st)
		return st.settings
	end)
end

return M
