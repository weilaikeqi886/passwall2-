-- PassWall2 口令器 —— 离线授权模块（需授权版）
-- 纯 Lua 5.1（LuCI 运行时），路由器端 root 运行，不联网、不上传任何硬件信息。
--
-- 本模块与 SoftGate 离线授权方案**完全兼容**（同一公钥 / 同一设备码算法 / 同一
-- 授权码格式），客户可以继续使用作者本机的 SoftGate 授权码生成器通过
-- `--device <本机设备码>` 签发，无需另一套生成器。
--
-- 授权码格式：
--   SG1.<base64url(payload_json)>.<base64url(ed25519_signature)>
-- payload 为紧凑 JSON（排序键、无空格、UTF-8）：
--   {v:1, dev:24hex, customer, seq, iat, nbf, exp, days, tag}
-- 验签（OpenSSL 3.x，必须带 OPENSSL_CONF=/dev/null，避开 OpenWrt 固件里
-- devcrypto 引擎的配置问题）：
--   OPENSSL_CONF=/dev/null openssl pkeyutl -verify -pubin -inkey <pub> \
--     -rawin -in payload.bin -sigfile sig.bin
--
-- 安全边界：
--   * 插件/安装包里只有公钥 /usr/share/pw2token/license.pub；
--   * Ed25519 私钥、口令、生成器**只存在作者本机**，绝不进项目/仓库/安装包/日志；
--   * 校验全部离线完成，插件不读取、不上传除设备码输入之外的任何硬件信息。
--
-- 状态文件（全部在 /etc/pw2token/，升级保留、卸载默认保留）：
--   license.lic    当前授权码（单行 SG1.xxx.yyy）
--   license.seq    已见最大签发序号（高水位，防旧码回滚）
--   license.ts     已见最大系统时间（高水位，防把时钟往回调延长授权）
--   license.grace  24 小时宽限记录 "<seq>|<until_ts>"（每个授权期仅一次）
--   machine-id     本机随机 UUID（只生成一次；重刷固件才会变 → 设备码变）
--
-- 设备码算法（与 SoftGate license.uc 一致，务必不要改，否则旧授权码全部失效）：
--   sha256("SoftGate|" + CPU serial + "|" + 硬件标识 + "|" + machine-id) 取前 12 字节
--   → 24 位大写十六进制，界面按 6 位一组显示：A1B2C3-D4E5F6-708192-A3B4C5
--   硬件标识优先永久 MAC（addr_assign_type=0，eth0 优先，任意以太网口兜底），
--   其次 eMMC CID / serial，最后退回 eth0 MAC（同一次启动内稳定）。

local M = {}

M.VERSION = "0.6.5"

-- ---------------- 路径 / 常量（测试时可覆盖这些字段） ----------------

M.DIR = "/etc/pw2token"
M.LIC_FILE = M.DIR .. "/license.lic"
M.SEQ_FILE = M.DIR .. "/license.seq"
M.TS_FILE = M.DIR .. "/license.ts"
M.GRACE_FILE = M.DIR .. "/license.grace"
M.DEV_FILE = M.DIR .. "/machine-id"

M.PUB_FILE = "/usr/share/pw2token/license.pub"
M.PAY_TMP = "/tmp/pw2license.payload"
M.SIG_TMP = "/tmp/pw2license.sig"
M.DEV_RAW = "/tmp/pw2license.devid.raw"

M.PROC_CPUINFO = "/proc/cpuinfo"
M.SYS_NET_DIR = "/sys/class/net"
M.BLOCK_DIR = "/sys/block"

M.OPENSSL_BIN = "openssl"
M.NBF_TOLERANCE = 86400 -- 生效时间容差：签发端与设备端时钟不可能完全一致
M.GRACE_SEC = 86400    -- 过期后可选 24 小时宽限（每个授权期一次）
M.DEVICE_PREFIX = "SoftGate|"

-- 进程内缓存（{device=..., openssl=...}）：同一个 API/CLI 进程里重复调用不再重复算
M._cache = {}

local _tmp_seq = 0
local function unique_tmp(base)
	_tmp_seq = _tmp_seq + 1
	local pid = 0
	local ok, nx = pcall(require, "nixio")
	if ok and nx and nx.getpid then
		local ok2, p = pcall(nx.getpid)
		if ok2 and p then pid = p end
	end
	if pid == 0 then
		local f = io.open("/proc/self/stat", "r")
		if f then
			local l = f:read("*l") or ""
			f:close()
			pid = tonumber(l:match("^(%d+)")) or 0
		end
	end
	return string.format("%s.%d.%d", tostring(base), pid, _tmp_seq)
end

-- ---------------- 基础工具 ----------------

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

-- 二进制写：验签用的 payload/签名是原始字节，必须用 "wb"（Windows 文本模式会把
-- 字节 0x0A 转成 0x0D 0x0A，导致签名校验随机失败；路由器上是同一实现但更稳妥）。
local function write_file_bin(path, data)
	local f = io.open(path, "wb")
	if not f then return false end
	f:write(data)
	f:close()
	return true
end

-- 先写临时文件再 rename：避免并发读取（CGI / API / 守护进程）读到半个文件。
-- Windows 上目标已存在时 os.rename 可能失败，退回先删后 rename（仅测试环境会走到）。
local function write_file_atomic(path, data)
	local tmp = path .. ".tmp"
	if not write_file(tmp, data) then return false end
	local ok = os.rename(tmp, path)
	if not ok then
		os.remove(path)
		ok = os.rename(tmp, path)
	end
	if not ok then os.remove(tmp) end
	return ok
end

local function file_exists(path)
	local f = io.open(path, "r")
	if not f then return false end
	f:close()
	return true
end

local function shell_quote(s)
	s = tostring(s == nil and "" or s)
	return "'" .. s:gsub("'", "'\\''") .. "'"
end

local function exec(cmd)
	local p = io.popen(cmd .. " 2>&1")
	if not p then return "" end
	local out = p:read("*a") or ""
	p:close()
	return out
end

function M.trim(s) return trim(s) end
function M.exec(cmd) return exec(cmd) end
function M.file_exists(path) return file_exists(path) end

-- 可选依赖：路由器上有 nixio，可直接 stat 判断目录；测试/精简环境退回 mkdir -p。
local nixio_fs = nil
pcall(function() nixio_fs = require "nixio.fs" end)

-- 确保状态目录存在（幂等；测试可覆盖本函数）。返回 true 表示可以继续写文件。
function M.ensure_dir()
	if nixio_fs then
		local ok, st = pcall(nixio_fs.stat, M.DIR)
		if ok and st then return true end
	end
	os.execute("mkdir -p " .. shell_quote(M.DIR) .. " 2>/dev/null")
	return true
end

-- 供测试/诊断：把 unix 秒格式化为本地时间；0 视为空
function M.fmt_time(ts)
	ts = tonumber(ts) or 0
	if ts <= 0 then return "—" end
	return os.date("%Y-%m-%d %H:%M", ts)
end

-- ---------------- base64url ----------------

local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
local B64MAP = {}
for i = 1, #B64 do B64MAP[B64:sub(i, i)] = i - 1 end

-- base64url 解码（无填充容忍）；非法字符/长度返回 nil
function M.b64url_decode(s)
	if type(s) ~= "string" then return nil end
	s = trim(s):gsub("=", "")
	if s == "" then return "" end
	if #s % 4 == 1 then return nil end
	local out = {}
	local i = 1
	while i + 3 <= #s do
		local a = B64MAP[s:sub(i, i)]
		local b = B64MAP[s:sub(i + 1, i + 1)]
		local c = B64MAP[s:sub(i + 2, i + 2)]
		local d = B64MAP[s:sub(i + 3, i + 3)]
		if a == nil or b == nil or c == nil or d == nil then return nil end
		local n = a * 262144 + b * 4096 + c * 64 + d
		out[#out + 1] = string.char(math.floor(n / 65536) % 256,
			math.floor(n / 256) % 256, n % 256)
		i = i + 4
	end
	local rem = #s - i + 1
	if rem == 2 then
		local a = B64MAP[s:sub(i, i)]
		local b = B64MAP[s:sub(i + 1, i + 1)]
		if a == nil or b == nil then return nil end
		local n = a * 64 + b
		out[#out + 1] = string.char(math.floor(n / 16) % 256)
	elseif rem == 3 then
		local a = B64MAP[s:sub(i, i)]
		local b = B64MAP[s:sub(i + 1, i + 1)]
		local c = B64MAP[s:sub(i + 2, i + 2)]
		if a == nil or b == nil or c == nil then return nil end
		local n = a * 4096 + b * 64 + c
		out[#out + 1] = string.char(math.floor(n / 1024) % 256,
			math.floor(n / 4) % 256)
	end
	return table.concat(out)
end

-- ---------------- 受限 JSON 解析（仅授权 payload：扁平对象，值为字符串/整数） ----------------

local function utf8_from_cp(cp)
	if cp < 0x80 then
		return string.char(cp)
	elseif cp < 0x800 then
		return string.char(0xC0 + math.floor(cp / 0x40), 0x80 + cp % 0x40)
	elseif cp < 0x10000 then
		return string.char(0xE0 + math.floor(cp / 0x1000),
			0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
	end
	return string.char(0xF0 + math.floor(cp / 0x40000),
		0x80 + math.floor(cp / 0x1000) % 0x40,
		0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
end

-- 解析授权 payload；返回 table 或 nil, 错误文案。
-- 只接受扁平 JSON 对象，值为字符串或整数，拒绝嵌套/浮点/布尔/null/尾随数据。
function M.decode_payload(txt)
	if type(txt) ~= "string" or txt == "" then return nil, "empty" end
	local i = 1
	local n = #txt

	local function skip_ws()
		while i <= n do
			local c = txt:sub(i, i)
			if c == " " or c == "\t" or c == "\r" or c == "\n" then
				i = i + 1
			else
				break
			end
		end
	end

	local parse_string
	parse_string = function()
		if txt:sub(i, i) ~= '"' then return nil, "expected string" end
		i = i + 1
		local buf = {}
		while i <= n do
			local c = txt:sub(i, i)
			if c == '"' then
				i = i + 1
				return table.concat(buf)
			elseif c == "\\" then
				local e = txt:sub(i + 1, i + 1)
				if e == '"' or e == "\\" or e == "/" then
					buf[#buf + 1] = e
					i = i + 2
				elseif e == "b" then
					buf[#buf + 1] = "\b"; i = i + 2
				elseif e == "f" then
					buf[#buf + 1] = "\f"; i = i + 2
				elseif e == "n" then
					buf[#buf + 1] = "\n"; i = i + 2
				elseif e == "r" then
					buf[#buf + 1] = "\r"; i = i + 2
				elseif e == "t" then
					buf[#buf + 1] = "\t"; i = i + 2
				elseif e == "u" then
					local cp = tonumber(txt:sub(i + 2, i + 5), 16)
					if cp == nil then return nil, "bad unicode escape" end
					i = i + 6
					-- UTF-16 代理对（payload 正常不会出现，但保证不会解析错）
					if cp >= 0xD800 and cp <= 0xDBFF
						and txt:sub(i, i + 1) == "\\u" then
						local lo = tonumber(txt:sub(i + 2, i + 5), 16)
						if lo and lo >= 0xDC00 and lo <= 0xDFFF then
							cp = 0x10000 + (cp - 0xD800) * 0x400 + (lo - 0xDC00)
							i = i + 6
						end
					end
					buf[#buf + 1] = utf8_from_cp(cp)
				else
					return nil, "bad escape"
				end
			else
				if c:byte() < 0x20 then return nil, "control char" end
				buf[#buf + 1] = c
				i = i + 1
			end
		end
		return nil, "unterminated string"
	end

	skip_ws()
	if txt:sub(i, i) ~= "{" then return nil, "not an object" end
	i = i + 1
	local obj = {}
	skip_ws()
	if txt:sub(i, i) == "}" then
		i = i + 1
	else
		while true do
			skip_ws()
			local key, kerr = parse_string()
			if key == nil then return nil, kerr or "bad key" end
			skip_ws()
			if txt:sub(i, i) ~= ":" then return nil, "expected ':'" end
			i = i + 1
			skip_ws()
			local c = txt:sub(i, i)
			local val
			if c == '"' then
				local e
				val, e = parse_string()
				if val == nil then return nil, e or "bad string" end
			else
				local num = txt:match("^-?%d+", i)
				if not num then return nil, "unsupported value for " .. key end
				i = i + #num
				val = tonumber(num)
				if val == nil then return nil, "bad number" end
			end
			obj[key] = val
			skip_ws()
			local sep = txt:sub(i, i)
			if sep == "," then
				i = i + 1
			elseif sep == "}" then
				i = i + 1
				break
			else
				return nil, "expected ',' or '}'"
			end
		end
	end
	skip_ws()
	if i <= n then return nil, "trailing data" end
	return obj
end

-- ---------------- 设备码 ----------------

function M.read_trim(path)
	local d = read_file(path)
	if not d then return "" end
	return trim(d)
end

function M.cpu_serial()
	local raw = read_file(M.PROC_CPUINFO) or ""
	local hardware = nil
	for line in raw:gmatch("[^\r\n]+") do
		local key, val = line:match("^%s*(.-)%s*:%s*(.-)%s*$")
		if key then
			local lk = key:lower()
			if lk == "serial" and val and val ~= "" then
				return val
			elseif lk == "hardware" and hardware == nil then
				hardware = line
			end
		end
	end
	return hardware and trim(hardware) or ""
end

-- 接口列表：与 SoftGate 参考实现一致，用 shell glob（/sys/class/net/* 字母序）
-- 保证多网口设备选出的「硬件标识」与原算法完全相同（测试可覆盖本函数）。
function M.list_net_ifaces()
	local out = exec("ls " .. shell_quote(M.SYS_NET_DIR) .. " 2>/dev/null")
	local list = {}
	for line in out:gmatch("[^\r\n]+") do
		local name = trim(line)
		if name ~= "" and name:find(" ") == nil then list[#list + 1] = name end
	end
	return list
end

function M.iface_mac(ifname)
	return M.read_trim(M.SYS_NET_DIR .. "/" .. ifname .. "/address")
end

-- 永久 MAC：老内核没有 addr_assign_type 时按老逻辑直接用 MAC；
-- 有该文件且不为 0（内核随机生成/克隆地址）则视为不稳定标识，返回空。
function M.permanent_mac_of(ifname)
	local t = M.read_trim(M.SYS_NET_DIR .. "/" .. ifname .. "/addr_assign_type")
	if t == "" then return M.iface_mac(ifname) end
	if t ~= "0" then return "" end
	return M.iface_mac(ifname)
end

function M.hardware_id()
	local mac = M.permanent_mac_of("eth0")
	if mac ~= "" then return mac end
	-- eth0 不是永久 MAC：再找任意一个永久地址的以太网口（字母序，同参考实现）
	for _, name in ipairs(M.list_net_ifaces()) do
		if name ~= "lo" then
			local assign = M.read_trim(M.SYS_NET_DIR .. "/" .. name .. "/addr_assign_type")
			local nettype = M.read_trim(M.SYS_NET_DIR .. "/" .. name .. "/type")
			if assign == "0" and nettype == "1" then
				local m = M.iface_mac(name)
				if m ~= "" then return m end
			end
		end
	end
	-- 没有永久 MAC：用 eMMC CID / 序列号（玩客云等 ARM 盒子的稳定硬件标识）
	for _, blk in ipairs({ "mmcblk0", "mmcblk1", "mmcblk2" }) do
		local cid = M.read_trim(M.BLOCK_DIR .. "/" .. blk .. "/device/cid")
		if cid ~= "" then return "emmc:" .. cid end
	end
	for _, blk in ipairs({ "mmcblk0", "mmcblk1", "mmcblk2" }) do
		local serial = M.read_trim(M.BLOCK_DIR .. "/" .. blk .. "/device/serial")
		if serial ~= "" then return "emmc:" .. serial end
	end
	-- 最后的退路：至少同一次启动内稳定
	return M.iface_mac("eth0")
end

function M.new_machine_id()
	local u = trim(exec("cat /proc/sys/kernel/random/uuid 2>/dev/null"))
	if u == "" then
		u = string.format("%d-%d", os.time(), math.random(100000, 999999))
	end
	return u
end

function M.machine_id()
	local mid = M.read_trim(M.DEV_FILE)
	if mid ~= "" then return mid end
	mid = M.new_machine_id()
	M.ensure_dir()
	write_file(M.DEV_FILE, mid)
	return mid
end

-- sha256 十六进制摘要：路由器 busybox 用 sha256sum，缺失时退回 openssl dgst（按 PID 隔离临时文件防并发竞态）
function M.sha256_hex(text)
	local raw_file = unique_tmp(M.DEV_RAW)
	if not write_file(raw_file, tostring(text or "")) then
		return nil, "tmp_write_failed"
	end
	local out = exec("sha256sum " .. shell_quote(raw_file) .. " 2>/dev/null")
	local hx = out:match("(%x%x%x%x%x%x%x%x+)")
	if not hx then
		out = exec("openssl dgst -sha256 " .. shell_quote(raw_file) .. " 2>/dev/null")
		hx = out:match("=%s*(%x%x%x%x%x%x%x%x+)")
	end
	os.remove(raw_file)
	if not hx or #hx < 24 then return nil, "sha256_failed" end
	return hx:lower()
end

-- 设备码（24 位大写 hex）。失败返回 nil, 中文/错误码。
function M.device_id()
	if M._cache.device then return M._cache.device end
	local serial = M.cpu_serial()
	local hw = M.hardware_id() or ""
	local mid = M.machine_id() or ""
	local hx, err = M.sha256_hex(M.DEVICE_PREFIX .. serial .. "|" .. hw .. "|" .. mid)
	if not hx then return nil, err end
	M._cache.device = hx:sub(1, 24):upper()
	return M._cache.device
end

-- 设备码分组显示：A1B2C3-D4E5F6-708192-A3B4C5
function M.device_pretty()
	local d = M._cache.device or M.device_id()
	if not d or #d < 24 then return "" end
	return d:sub(1, 6) .. "-" .. d:sub(7, 12) .. "-" .. d:sub(13, 18) .. "-" .. d:sub(19, 24)
end

-- ---------------- 时间 / 序号高水位 ----------------

-- 时间高水位：防止把系统时间往回调来延长授权。NTP 放行后时间会自己追上。
-- 状态页轮询较频繁，别每次都写 flash：最多每分钟推进一次高水位。
function M.trusted_now()
	local sys = os.time()
	local seen = tonumber(trim(read_file(M.TS_FILE) or "0")) or 0
	local nowt = (sys > seen) and sys or seen
	if sys > seen + 60 then
		M.ensure_dir()
		write_file(M.TS_FILE, tostring(sys))
	end
	return nowt
end

-- 序号高水位：防止拿旧授权码回滚。返回 true 表示推进了高水位。
function M.note_seq(seq)
	seq = tonumber(seq) or 0
	local last = tonumber(trim(read_file(M.SEQ_FILE) or "0")) or 0
	if seq > last then
		M.ensure_dir()
		write_file(M.SEQ_FILE, tostring(seq))
		return true
	end
	return false
end

function M.seq_watermark()
	return tonumber(trim(read_file(M.SEQ_FILE) or "0")) or 0
end

-- ---------------- openssl 验签 ----------------

function M.openssl_available()
	if M._cache.openssl ~= nil then return M._cache.openssl end
	local out = trim(exec("command -v " .. M.OPENSSL_BIN .. " 2>/dev/null"))
	local ok = (out ~= "")
	M._cache.openssl = ok
	return ok
end

-- 验签命令（测试在 Windows 上会覆盖本函数；生产环境固定带 OPENSSL_CONF=/dev/null）
function M.verify_cmd(pay_file, sig_file)
	return "OPENSSL_CONF=/dev/null " .. M.OPENSSL_BIN
		.. " pkeyutl -verify -pubin -inkey " .. shell_quote(M.PUB_FILE)
		.. " -rawin -in " .. shell_quote(pay_file)
		.. " -sigfile " .. shell_quote(sig_file) .. " 2>&1"
end

-- 返回 true 或 false, 错误码（按 PID 隔离临时文件，避免高并发手机绑定与 daemon 巡检互相删临时文件导致误报未授权）
function M.openssl_verify(payload, sig)
	if not M.openssl_available() then return false, "openssl_missing" end
	if not file_exists(M.PUB_FILE) then return false, "no_public_key" end
	local pay_file = unique_tmp(M.PAY_TMP)
	local sig_file = unique_tmp(M.SIG_TMP)
	if not write_file_bin(pay_file, payload) then return false, "tmp_write_failed" end
	if not write_file_bin(sig_file, sig) then
		os.remove(pay_file)
		return false, "tmp_write_failed"
	end
	local out = exec(M.verify_cmd(pay_file, sig_file))
	os.remove(pay_file)
	os.remove(sig_file)
	if out:find("Signature Verified", 1, true) or out:find("Verified OK", 1, true) then
		return true
	end
	-- 误报「签名无效」之前先区分「openssl 根本不存在」（PATH 变化/固件精简）
	if out:find("not found", 1, true) or out:find("No such file", 1, true)
		or out:find("不是内部或外部命令", 1, true) then
		return false, "openssl_missing"
	end
	return false, "bad_signature"
end

-- ---------------- 授权码校验 ----------------

local function is_hex24(s)
	if type(s) ~= "string" or #s ~= 24 then return false end
	for i = 1, 24 do
		local c = s:sub(i, i)
		if not (c:match("%d") or (c >= "A" and c <= "F")) then return false end
	end
	return true
end

-- 校验 payload 字段完整性；返回规范化副本或 nil, 错误码
local function validate_payload(p)
	if type(p) ~= "table" then return nil, "bad_payload" end
	local v = tonumber(p.v)
	if v ~= 1 then return nil, "bad_payload" end
	local dev = tostring(p.dev or ""):upper()
	if not is_hex24(dev) then return nil, "bad_payload" end
	if type(p.customer) ~= "string" then return nil, "bad_payload" end
	if type(p.tag) ~= "string" then return nil, "bad_payload" end
	local seq = tonumber(p.seq)
	local iat = tonumber(p.iat)
	local nbf = tonumber(p.nbf)
	local exp = tonumber(p.exp)
	local days = tonumber(p.days)
	if not seq or seq <= 0 then return nil, "bad_payload" end
	if not nbf or nbf <= 0 then return nil, "bad_payload" end
	if not exp or exp <= 0 then return nil, "bad_payload" end
	if not iat or iat < 0 then return nil, "bad_payload" end
	if not days or days < 0 then return nil, "bad_payload" end
	return {
		v = 1,
		dev = dev,
		customer = p.customer,
		seq = seq,
		iat = iat,
		nbf = nbf,
		exp = exp,
		days = days,
		tag = p.tag,
	}
end

-- 验签 + 解析授权码；返回 payload 或 nil, 错误码（bad_format/bad_signature/
-- bad_payload/openssl_missing/no_public_key/tmp_write_failed）
function M.verify(code)
	if type(code) ~= "string" then return nil, "bad_format" end
	code = trim(code):gsub("\r", ""):gsub("\n", "")
	if code == "" then return nil, "bad_format" end
	local p1, p2, p3 = code:match("^(SG1)%.([^.]+)%.([^.]+)$")
	if not p1 then return nil, "bad_format" end
	local payload = M.b64url_decode(p2)
	local sig = M.b64url_decode(p3)
	if not payload or not sig then return nil, "bad_format" end
	if #payload == 0 then return nil, "bad_format" end
	if #sig ~= 64 then return nil, "bad_signature" end
	local ok, verr = M.openssl_verify(payload, sig)
	if not ok then return nil, verr or "bad_signature" end
	local obj, perr = M.decode_payload(payload)
	if not obj then return nil, "bad_payload" end
	local payload2, verr2 = validate_payload(obj)
	if not payload2 then return nil, verr2 or "bad_payload" end
	return payload2
end

-- 水印信息：写进管理页/日志/备份头，便于追溯外泄来源
function M.watermark(p)
	if type(p) ~= "table" then return "未授权" end
	return "客户 " .. tostring(p.customer or "-") .. " 序号 " .. tostring(tonumber(p.seq) or 0)
		.. " 标记 " .. tostring(p.tag or "-")
end

-- 宽限记录 "<seq>|<until_ts>"
function M.grace_read()
	local txt = trim(read_file(M.GRACE_FILE) or "")
	if txt == "" then return { seq = 0, untilTs = 0 } end
	local s, u = txt:match("^(%-?%d+)|(%-?%d+)$")
	return { seq = tonumber(s) or 0, untilTs = tonumber(u) or 0 }
end

-- 中文状态文案（与 SoftGate 一致，便于客户/文档沿用）
function M.reason_text(r)
	if r == "ok" then return "已授权" end
	if r == "grace" then return "宽限中（24 小时）" end
	if r == "no_license" then return "未导入授权码" end
	if r == "bad_format" then return "授权码格式不正确（应为 SG1.xxx.yyy 三段）" end
	if r == "bad_signature" then return "授权码无效或已被篡改（签名校验失败）" end
	if r == "no_public_key" then return "缺少授权公钥 /usr/share/pw2token/license.pub（安装包不完整）" end
	if r == "openssl_missing" then return "系统缺少 openssl 命令，无法校验授权（请安装 openssl-util）" end
	if r == "device_mismatch" then return "授权码绑定的设备码与本机不符（一机一码）" end
	if r == "no_device" then return "无法读取本机设备码（缺少 sha256sum 或系统信息）" end
	if r == "bad_payload" then return "授权码内容不完整或格式错误" end
	if r == "replay" then return "使用了已作废的旧授权码（签发序号回退）" end
	if r == "not_started" then return "授权尚未生效（请检查路由器时间）" end
	if r == "expired" then return "授权已过期" end
	if r == "write_failed" then return "写入授权文件失败" end
	if r == "error" then return "授权校验异常" end
	return "未知状态"
end

local function new_state()
	return {
		active = false,
		reason = "no_license",
		reasonText = "",
		device = "",
		devicePretty = "",
		customer = "",
		seq = 0,
		tag = "",
		iat = 0,
		nbf = 0,
		exp = 0,
		days = 0,
		now = 0,
		remainingDays = 0,
		graceUntil = 0,
		graceUsed = false,
		graceActive = false,
		seqWatermark = 0,
		watermark = "未授权",
		licenseFile = M.LIC_FILE,
		version = M.VERSION,
	}
end

local function compute_state()
	local out = new_state()
	local dev = M.device_id()
	if dev then
		out.device = dev
		out.devicePretty = M.device_pretty()
	else
		out.reason = "no_device"
		return out
	end
	out.now = M.trusted_now()
	out.seqWatermark = M.seq_watermark()
	local code = trim(read_file(M.LIC_FILE) or "")
	if code == "" then
		out.reason = "no_license"
		return out
	end
	local p, verr = M.verify(code)
	if not p then
		out.reason = verr or "bad_signature"
		return out
	end
	out.customer = p.customer
	out.seq = p.seq
	out.tag = p.tag
	out.iat = p.iat
	out.nbf = p.nbf
	out.exp = p.exp
	out.days = p.days
	out.watermark = M.watermark(p)
	if p.dev ~= out.device then
		out.reason = "device_mismatch"
		return out
	end
	if not p.nbf or not p.exp or not p.seq then
		out.reason = "bad_payload"
		return out
	end
	if p.seq < out.seqWatermark then
		out.reason = "replay"
		return out
	end
	M.note_seq(p.seq)
	out.seqWatermark = M.seq_watermark()
	local g = M.grace_read()
	out.graceUntil = g.untilTs
	out.graceUsed = (g.seq == p.seq and g.untilTs > 0)
	if out.now + M.NBF_TOLERANCE < p.nbf then
		out.reason = "not_started"
		return out
	end
	if out.now <= p.exp then
		out.active = true
		out.reason = "ok"
		out.remainingDays = math.ceil((p.exp - out.now) / 86400)
		if out.remainingDays < 0 then out.remainingDays = 0 end
		return out
	end
	if g.seq == p.seq and g.untilTs > 0 and out.now <= g.untilTs then
		out.active = true
		out.reason = "grace"
		out.graceActive = true
		return out
	end
	out.reason = "expired"
	return out
end

-- 当前授权状态（只读；会推进时间/序号高水位，防回滚）。
-- 任何内部异常都不会抛出：返回 active=false, reason="error"。
function M.state()
	local ok, out = pcall(compute_state)
	if not ok or type(out) ~= "table" then
		out = new_state()
		out.reason = "error"
	end
	out.reasonText = M.reason_text(out.reason)
	return out
end

function M.is_active()
	return M.state().active == true
end

-- ---------------- 导入授权码 / 宽限 ----------------

-- 导入授权码：验签 + 设备码匹配 + 拒绝过期/未生效/序号回退，然后写入 license.lic。
-- 成功返回 state；失败返回 nil, 中文错误提示, 错误码。
function M.activate(code)
	local p, err = M.verify(code)
	if not p then
		return nil, M.reason_text(err or "bad_signature"), err or "bad_signature"
	end
	local dev = M.device_id()
	if not dev then
		return nil, M.reason_text("no_device"), "no_device"
	end
	if p.dev ~= dev then
		return nil, "授权码绑定的设备码与本机不符（一机一码）。本机设备码：" .. M.device_pretty(),
			"device_mismatch"
	end
	local last = M.seq_watermark()
	if p.seq < last then
		return nil, "使用了已作废的旧授权码（签发序号回退），请使用最新签发的授权码", "replay"
	end
	local nowt = M.trusted_now()
	if p.exp < nowt then
		return nil, "授权码已过期（到期时间 " .. M.fmt_time(p.exp) .. "），请获取续费授权码",
			"expired"
	end
	if nowt + M.NBF_TOLERANCE < p.nbf then
		return nil, "授权码尚未生效（生效时间 " .. M.fmt_time(p.nbf)
			.. "），请检查路由器时间后重试", "not_started"
	end
	if not M.ensure_dir() then
		return nil, "创建 " .. M.DIR .. " 目录失败", "write_failed"
	end
	if not write_file_atomic(M.LIC_FILE, trim(code) .. "\n") then
		return nil, "写入授权文件失败（磁盘只读？）", "write_failed"
	end
	M.note_seq(p.seq)
	os.remove(M.GRACE_FILE)
	local st = M.state()
	if st.active then
		st.activated = true
	end
	return st
end

-- 过期后申请 24 小时宽限（每个授权期只能一次，靠本地记录 + 时间高水位防重复）。
-- 成功返回 state, nil, nil, until_ts；失败返回 nil, 中文错误提示, 错误码。
function M.activate_grace()
	local st = M.state()
	if st.graceActive then
		return nil, "本期授权已经用过 24 小时宽限了", "grace_used"
	end
	if st.active then
		return nil, "授权仍然有效，不需要宽限", "active"
	end
	if st.reason ~= "expired" then
		return nil, "只有授权过期后才能申请宽限", st.reason or "not_expired"
	end
	local g = M.grace_read()
	if g.seq == st.seq and g.untilTs > 0 then
		return nil, "本期授权已经用过 24 小时宽限了", "grace_used"
	end
	local until_ts = M.trusted_now() + M.GRACE_SEC
	if not M.ensure_dir() or not write_file(M.GRACE_FILE, string.format("%d|%d", st.seq, until_ts)) then
		return nil, "写入宽限记录失败", "write_failed"
	end
	local st2 = M.state()
	return st2, nil, nil, until_ts
end

-- 管理页/状态接口用的摘要（不含任何私密信息；设备码本来就展示给客户）
function M.summary(st)
	st = st or M.state()
	return {
		active = st.active == true,
		reason = st.reason,
		reasonText = st.reasonText,
		device = st.device,
		devicePretty = st.devicePretty,
		customer = st.customer,
		seq = st.seq,
		tag = st.tag,
		nbf = st.nbf,
		exp = st.exp,
		days = st.days,
		now = st.now,
		remainingDays = st.remainingDays,
		graceUntil = st.graceUntil,
		graceUsed = st.graceUsed,
		graceActive = st.graceActive,
		watermark = st.watermark,
		version = st.version,
	}
end

return M
