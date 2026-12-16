-- PW2 口令器 V3 —— 基础工具模块 (Lua 5.1 / OpenWrt)
-- 统一封装：文件原子读写、PID 安全文件锁（使用 nixio.nanosleep，告别 BusyBox sleep 0.2 报错）、
-- /dev/urandom 随机源、MAC/IP/随机MAC 识别、UTF-8 计数、JSON 编解码（支持显式 null）。

local jsonc = require "luci.jsonc"
local nixio = require "nixio"
local fs = require "nixio.fs"

local M = {}

M.LOCK_DIR = "/tmp/.pw2token.lock"
M.JSON_NULL = "__PW2TOKEN_JSON_NULL__"

function M.trim(s)
	if s == nil then return "" end
	return (tostring(s):gsub("^%s+", ""):gsub("%s+$", ""))
end

function M.now()
	return os.time()
end

function M.now_ms()
	local sec, usec = nixio.gettimeofday()
	if sec then
		return sec * 1000 + math.floor((usec or 0) / 1000)
	end
	return os.time() * 1000
end

function M.sleep_ms(ms)
	ms = tonumber(ms) or 0
	if ms <= 0 then return end
	local sec = math.floor(ms / 1000)
	local nsec = math.floor((ms % 1000) * 1000000)
	pcall(nixio.nanosleep, sec, nsec)
end

function M.getpid()
	local ok, pid = pcall(nixio.getpid)
	if ok and pid then return pid end
	local f = io.open("/proc/self/stat", "r")
	if f then
		local line = f:read("*l") or ""
		f:close()
		return tonumber(line:match("^(%d+)")) or 0
	end
	return 0
end

function M.pid_alive(pid)
	pid = tonumber(pid)
	if not pid or pid <= 0 then return false end
	return fs.access("/proc/" .. tostring(pid)) ~= nil
end

function M.read_file(path)
	local f = io.open(path, "r")
	if not f then return nil end
	local data = f:read("*a")
	f:close()
	return data
end

function M.write_file(path, data)
	local f = io.open(path, "w")
	if not f then return false end
	f:write(data or "")
	f:close()
	return true
end

function M.write_file_atomic(path, data)
	local tmp = string.format("%s.%d.tmp", path, M.getpid())
	if not M.write_file(tmp, data) then return false end
	local ok = os.rename(tmp, path)
	if not ok then os.remove(tmp) end
	return ok
end

function M.file_exists(path)
	return fs.access(path) ~= nil
end

function M.mkdir_p(path)
	if not path or path == "" then return false end
	if fs.access(path) then return true end
	return os.execute("mkdir -p " .. M.shell_quote(path)) == 0
end

function M.shell_quote(s)
	s = tostring(s == nil and "" or s)
	return "'" .. s:gsub("'", "'\\''") .. "'"
end

-- 执行命令并返回 stdout+stderr 与精确退出码
function M.exec(cmd)
	local p = io.popen("(" .. cmd .. ") 2>&1; printf '\\n__PW2RC:%d' $?")
	if not p then return "", 1 end
	local out = p:read("*a") or ""
	p:close()
	local rc = 1
	local rcstr = out:match("__PW2RC:(%-?%d+)%s*$")
	if rcstr then
		rc = tonumber(rcstr) or 1
		out = out:gsub("\n?__PW2RC:%-?%d+%s*$", "")
	end
	return out, rc
end

function M.exec_quiet(cmd)
	local _, rc = M.exec(cmd .. " >/dev/null 2>&1")
	return rc == 0
end

function M.log(msg)
	M.exec_quiet("logger -t pw2token " .. M.shell_quote(tostring(msg or "")))
end

-- ---------------------------------------------------------------------------
-- 进程锁（mkdir 原子锁 + 死进程自动清理 + nixio.nanosleep 防 BusyBox 报错）
-- ---------------------------------------------------------------------------

function M.lock(timeout_sec)
	timeout_sec = tonumber(timeout_sec) or 15
	local deadline = M.now_ms() + timeout_sec * 1000
	local pid = M.getpid()
	while true do
		if fs.mkdir(M.LOCK_DIR) then
			M.write_file(M.LOCK_DIR .. "/owner", string.format("%d %d\n", pid, M.now()))
			return true
		end
		-- 检查锁持有者是否已死或超时（超过 90 秒）
		local info = M.read_file(M.LOCK_DIR .. "/owner") or ""
		local owner_pid, owner_ts = info:match("^(%d+)%s+(%d+)")
		owner_pid = tonumber(owner_pid)
		owner_ts = tonumber(owner_ts) or 0
		if owner_pid and not M.pid_alive(owner_pid) then
			M.exec_quiet("rm -rf " .. M.shell_quote(M.LOCK_DIR))
		elseif owner_ts > 0 and (M.now() - owner_ts) > 90 then
			M.exec_quiet("rm -rf " .. M.shell_quote(M.LOCK_DIR))
		end
		if M.now_ms() >= deadline then
			return false
		end
		M.sleep_ms(50)
	end
end

function M.unlock()
	local info = M.read_file(M.LOCK_DIR .. "/owner") or ""
	local owner_pid = tonumber(info:match("^(%d+)"))
	if not owner_pid or owner_pid == M.getpid() then
		M.exec_quiet("rm -rf " .. M.shell_quote(M.LOCK_DIR))
	end
end

function M.with_lock(fn, timeout_sec)
	if not M.lock(timeout_sec) then
		return nil, "系统忙，请稍后重试"
	end
	local ok, a, b, c, d = pcall(fn)
	M.unlock()
	if not ok then
		return nil, tostring(a)
	end
	return a, b, c, d
end

-- ---------------------------------------------------------------------------
-- 随机源 (/dev/urandom + 拒绝采样)
-- ---------------------------------------------------------------------------

local function urandom_bytes(n)
	local f = io.open("/dev/urandom", "rb")
	if not f then return nil end
	local ok, data = pcall(f.read, f, n)
	f:close()
	if ok and type(data) == "string" and #data == n then return data end
	return nil
end

local function seed_fallback()
	math.randomseed((M.now() * 1000003 + M.getpid() * 97 + math.floor((os.clock() or 0) * 1e6)) % 2147483647)
end

function M.random_digits(n)
	n = tonumber(n) or 6
	local out, need = {}, n
	while need > 0 do
		local data = urandom_bytes(math.max(need * 2, 16))
		if not data then break end
		for i = 1, #data do
			local b = data:byte(i)
			if b < 250 then
				out[#out + 1] = tostring(b % 10)
				need = need - 1
				if need == 0 then break end
			end
		end
	end
	if need > 0 then
		seed_fallback()
		for _ = 1, need do out[#out + 1] = tostring(math.random(0, 9)) end
	end
	return table.concat(out)
end

function M.random_hex(nbytes)
	local data = urandom_bytes(nbytes)
	if data then
		return (data:gsub(".", function(c) return string.format("%02x", c:byte()) end))
	end
	seed_fallback()
	local out = {}
	for i = 1, nbytes do out[i] = string.format("%02x", math.random(0, 255)) end
	return table.concat(out)
end

-- ---------------------------------------------------------------------------
-- 网络与地址工具
-- ---------------------------------------------------------------------------

function M.mac_normalize(mac)
	if not mac then return nil end
	local hex = tostring(mac):lower():gsub("[^0-9a-f]", "")
	if #hex ~= 12 then return nil end
	return hex:sub(1, 2) .. ":" .. hex:sub(3, 4) .. ":" .. hex:sub(5, 6) .. ":"
		.. hex:sub(7, 8) .. ":" .. hex:sub(9, 10) .. ":" .. hex:sub(11, 12)
end

-- 判断是否为手机「随机 MAC / 私有 Wi-Fi 地址」（首字节次低位 bit1 = 1，即第二位为 2/6/a/e）
function M.is_random_mac(mac)
	mac = M.mac_normalize(mac)
	if not mac then return false end
	local b1 = tonumber(mac:sub(1, 2), 16) or 0
	return (math.floor(b1 / 2) % 2) == 1
end

function M.ip_normalize(ip)
	if not ip then return nil end
	ip = M.trim(ip)
	local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return nil end
	a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
	if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
	return string.format("%d.%d.%d.%d", a, b, c, d)
end

function M.ip_to_int(ip)
	local a, b, c, d = tostring(ip or ""):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return nil end
	return ((tonumber(a) * 256 + tonumber(b)) * 256 + tonumber(c)) * 256 + tonumber(d)
end

function M.int_to_ip(v)
	local d = v % 256; v = (v - d) / 256
	local c = v % 256; v = (v - c) / 256
	local b = v % 256; v = (v - b) / 256
	local a = v % 256
	return string.format("%d.%d.%d.%d", a, b, c, d)
end

function M.net_addr(ip, prefix)
	local v = M.ip_to_int(ip)
	prefix = tonumber(prefix) or 24
	if not v or prefix < 0 or prefix > 32 then return nil end
	local size = 2 ^ (32 - prefix)
	local nv = math.floor(v / size) * size
	return M.int_to_ip(nv) .. "/" .. prefix
end

function M.ip_in_cidr(ip, cidr)
	if not M.ip_normalize(ip) then return false end
	local net, prefix = tostring(cidr or ""):match("^([%d%.]+)/(%d+)$")
	if not net then return false end
	local a = M.ip_to_int(ip)
	local b = M.ip_to_int(net)
	if not a or not b then return false end
	local size = 2 ^ (32 - (tonumber(prefix) or 24))
	return a >= b and a < b + size
end

function M.cidr_host_capacity(cidr)
	local prefix = tonumber(tostring(cidr or ""):match("/(%d+)$")) or 24
	if prefix >= 31 then return 0 end
	return math.floor(2 ^ (32 - prefix)) - 2
end

-- 探测路由器 LAN 接口/IP/掩码
function M.detect_lan()
	local iface = M.trim(M.exec("uci -q get network.lan.device"))
	if iface == "" then iface = M.trim(M.exec("uci -q get network.lan.ifname")) end
	if iface == "" or iface:find(" ") then iface = "br-lan" end

	local out = M.exec("ip -4 addr show " .. M.shell_quote(iface))
	local cidr = out:match("inet%s+([%d%.]+/%d+)")
	local ip, prefix
	if cidr then
		ip, prefix = cidr:match("^([%d%.]+)/(%d+)$")
	end
	if not ip then
		ip = M.trim(M.exec("uci -q get network.lan.ipaddr")):gsub("/.*$", "")
		local mask = M.trim(M.exec("uci -q get network.lan.netmask"))
		if mask:match("^%d+%.%d+%.%d+%.%d+$") then
			local n = M.ip_to_int(mask)
			prefix = 0
			local v = 2 ^ 31
			while v >= 1 and n and n >= v do
				prefix = prefix + 1
				n = n - v
				v = v / 2
			end
		else
			prefix = 24
		end
	end
	if not M.ip_normalize(ip) then return nil end
	prefix = tonumber(prefix) or 24
	return {
		iface = iface,
		ip = ip,
		prefix = prefix,
		cidr = M.net_addr(ip, prefix),
	}
end

-- 获取路由器上游默认 DNS（供 sing-box 解析节点域名用）
function M.detect_upstream_dns()
	local raw = M.read_file("/tmp/resolv.conf.d/resolv.conf.auto") or M.read_file("/etc/resolv.conf") or ""
	for line in raw:gmatch("[^\r\n]+") do
		local ns = line:match("^%s*nameserver%s+([%d%.]+)")
		if ns and M.ip_normalize(ns) and ns ~= "127.0.0.1" then
			return ns
		end
	end
	local gw = M.exec("ip -4 route show default | awk '{print $3; exit}'")
	gw = M.ip_normalize(gw)
	return gw or "223.5.5.5"
end

-- ---------------------------------------------------------------------------
-- JSON / UTF-8 / 字符串哈希 / Base64
-- ---------------------------------------------------------------------------

-- 深度拷贝 Lua 表（仅拦截祖先链上的真正循环引用，允许兄弟分支安全复用同一常量表）
-- 避免 OpenWrt luci.jsonc.stringify 把“复用同一 Lua 表”误判为循环引用而静默丢弃字段！
local function clone_for_json(v, stack)
	if type(v) ~= "table" then return v end
	if stack[v] then return nil end
	stack[v] = true
	local out = {}
	for k, val in pairs(v) do
		out[k] = clone_for_json(val, stack)
	end
	stack[v] = nil
	return out
end

function M.deep_copy(v)
	return clone_for_json(v, {})
end

function M.copy_list(arr)
	if type(arr) ~= "table" then return {} end
	local out = {}
	for i = 1, #arr do out[i] = arr[i] end
	return out
end

function M.json_encode(obj)
	if not jsonc or not jsonc.stringify then return "{}" end
	local safe_obj = (type(obj) == "table") and clone_for_json(obj, {}) or obj
	local raw = jsonc.stringify(safe_obj)
	if raw and raw:find(M.JSON_NULL, 1, true) then
		raw = raw:gsub('"' .. M.JSON_NULL .. '"', "null")
	end
	return raw or "{}"
end

function M.json_decode(str)
	if not str or str == "" then return nil end
	local ok, obj = pcall(jsonc.parse, str)
	if ok then return obj end
	return nil
end

function M.utf8_char_len(s)
	s = tostring(s or "")
	local n = 0
	for i = 1, #s do
		local b = s:byte(i) or 0
		if b < 0x80 or b >= 0xC0 then n = n + 1 end
	end
	return n
end

-- 轻量确定性字符串哈希（限定在 31-bit 有符号整型内，兼容 Lua 5.1 string.format %x）
function M.str_hash(s)
	s = tostring(s or "")
	local h1, h2 = 5381, 16777619
	for i = 1, #s do
		local b = s:byte(i)
		h1 = (h1 * 33 + b) % 2147483647
		h2 = (h2 * 131 + b) % 2147483647
	end
	return string.format("%08x%08x", h1, h2)
end

-- 纯 Lua Base64 解码（兼容 URL-safe base64 且自动补 '='，用于解析订阅与分享链接）
local B64_MAP = {}
do
	local chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i = 1, #chars do B64_MAP[chars:byte(i)] = i - 1 end
end

function M.b64_decode(str)
	if not str then return nil end
	str = tostring(str):gsub("%s+", ""):gsub("%-", "+"):gsub("_", "/")
	local rem = #str % 4
	if rem == 2 then str = str .. "==" elseif rem == 3 then str = str .. "=" elseif rem == 1 then return nil end
	local out = {}
	for i = 1, #str, 4 do
		local a = B64_MAP[str:byte(i)]
		local b = B64_MAP[str:byte(i + 1)]
		local c_ch = str:sub(i + 2, i + 2)
		local d_ch = str:sub(i + 3, i + 3)
		if not a or not b then return nil end
		local c = (c_ch == "=") and 0 or B64_MAP[c_ch:byte()]
		local d = (d_ch == "=") and 0 or B64_MAP[d_ch:byte()]
		if not c or not d then return nil end
		local n = a * 262144 + b * 4096 + c * 64 + d
		local b1 = math.floor(n / 65536) % 256
		local b2 = math.floor(n / 256) % 256
		local b3 = n % 256
		out[#out + 1] = string.char(b1)
		if c_ch ~= "=" then out[#out + 1] = string.char(b2) end
		if d_ch ~= "=" then out[#out + 1] = string.char(b3) end
	end
	return table.concat(out)
end

function M.url_decode(s)
	s = tostring(s or ""):gsub("%+", " ")
	return (s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end))
end

function M.parse_query(qs)
	local t = {}
	for pair in tostring(qs or ""):gmatch("[^&]+") do
		local k, v = pair:match("^([^=]*)=(.*)$")
		if not k then k, v = pair, "" end
		t[M.url_decode(k)] = M.url_decode(v)
	end
	return t
end

-- TCP 端口探测（非阻塞 nixio.poll，绝不调用不存在的 settimeout）
function M.tcp_probe(host, port, timeout_ms)
	timeout_ms = tonumber(timeout_ms) or 1000
	local s = nixio.socket("inet", "stream")
	if not s then return false end
	pcall(s.setblocking, s, false)
	local ok, err = s:connect(host, tonumber(port))
	if ok then
		pcall(s.close, s)
		return true
	end
	local pset = { { fd = s, events = nixio.poll_flags("out") } }
	local ready = nixio.poll(pset, timeout_ms)
	local connected = false
	if ready and ready > 0 and pset[1].revents and pset[1].revents ~= 0 then
		local soerr = s:getopt("socket", "error")
		connected = (soerr == 0 or soerr == nil)
	end
	pcall(s.close, s)
	return connected
end

return M
