-- PassWall2 口令器 —— 离线授权模块测试（Lua 5.1+，无外部测试框架）
--
-- 运行方式：
--   路由器 / Linux 开发机： sh tests/license_test.sh
--   Windows 开发机：        python tests/license_test.py   （需要 pip install lupa）
--   手工：                  设置 PW2TEST_PROJ / PW2TEST_WORK 后 lua tests/license_test.lua
--
-- 覆盖：base64url、payload JSON、Ed25519 验签、设备码算法（含永久 MAC/eMMC 兜底）、
--       未授权、有效激活、过期、未生效、设备码不匹配、旧 seq 重放、时间回拨、
--       24h 宽限（一次性）、续费、篡改、公钥缺失、openssl 缺失。
-- 测试用授权码 fixture 由作者本机 SoftGate 生成器为**测试设备码**签发，
-- 不包含任何私钥/口令；真实设备码与私钥不会出现在仓库里。

local WIN = package.config ~= nil and package.config:sub(1, 1) == "\\"
if os.getenv("OS") == "Windows_NT" then WIN = true end

-- ---------------- 定位工程目录 / 工作目录 ----------------

local PROJ = os.getenv("PW2TEST_PROJ")
if not PROJ or PROJ == "" then
	local self = (arg and arg[0]) or "tests/license_test.lua"
	self = self:gsub("\\", "/")
	local dir = self:match("^(.*)/[^/]*$") or "."
	if dir:match("/tests$") then
		PROJ = dir:gsub("/tests$", "")
	else
		PROJ = dir .. "/.."
	end
end
PROJ = PROJ:gsub("[/\\]+$", "")

local WORK = os.getenv("PW2TEST_WORK")
if not WORK or WORK == "" then
	WORK = os.getenv("TEMP") or os.getenv("TMPDIR") or "/tmp"
	WORK = WORK .. "/pw2license-test"
end
WORK = WORK:gsub("[/\\]+$", "")

local FIX = PROJ .. "/tests/fixtures"
local MODULE = PROJ .. "/files/usr/lib/lua/pw2license.lua"

-- ---------------- 基础工具 ----------------

local function q(s)
	if WIN then return '"' .. s .. '"' end
	return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
end

local function mkdirp(path)
	path = tostring(path):gsub("[/\\]+$", "")
	local sep = WIN and "\\" or "/"
	local cur = ""
	if WIN then
		local drive, rest = path:match("^(%a):[/\\]*(.*)$")
		if drive then
			cur = drive .. ":\\"
			path = rest
		end
	elseif path:sub(1, 1) == "/" then
		cur = "/"
		path = path:sub(2)
	end
	for part in path:gmatch("[^/\\]+") do
		if cur == "" then
			cur = part
		elseif cur == "/" or cur:sub(-1) == "\\" then
			cur = cur .. part
		else
			cur = cur .. sep .. part
		end
		os.execute("mkdir " .. q(cur) .. (WIN and " 2>NUL" or " 2>/dev/null"))
	end
end

local function read_file(path)
	local f = io.open(path, "r")
	if not f then return nil end
	local s = f:read("*a")
	f:close()
	return s
end

local function write_file(path, data)
	local f = io.open(path, "w")
	if not f then error("cannot write " .. tostring(path)) end
	f:write(data)
	f:close()
end

local function remove_file(path) os.remove(path) end

local function file_exists(path)
	local f = io.open(path, "r")
	if not f then return false end
	f:close()
	return true
end

local function fixture_text(name)
	local s = read_file(FIX .. "/" .. name .. ".lic")
	if not s then error("missing fixture: " .. FIX .. "/" .. name .. ".lic") end
	return (s:gsub("%s+$", ""))
end

-- ---------------- 断言统计 ----------------

local pass, fail = 0, 0
local failures = {}

local function check(cond, label)
	if cond then
		pass = pass + 1
	else
		fail = fail + 1
		failures[#failures + 1] = label
	end
	return cond and true or false
end

local function eq(got, want, label)
	return check(got == want, string.format("%s (got=%s want=%s)", label,
		tostring(got), tostring(want)))
end

local function contains(s, sub, label)
	s = tostring(s or "")
	return check(s:find(sub, 1, true) ~= nil, label .. " [got=" .. s .. "]")
end

-- ---------------- 加载被测模块 ----------------

local lic = assert(dofile(MODULE), "cannot load " .. MODULE)
lic.PUB_FILE = PROJ .. "/files/usr/share/pw2token/license.pub"
mkdirp(WORK)
mkdirp(WORK .. "/tmp")

local BASE = {
	device_id = lic.device_id,
	trusted_now = lic.trusted_now,
	openssl_available = lic.openssl_available,
	verify_cmd = lic.verify_cmd,
	list_net_ifaces = lic.list_net_ifaces,
	sha256_hex = lic.sha256_hex,
	new_machine_id = lic.new_machine_id,
	ensure_dir = lic.ensure_dir,
}
local WIN_OPENSSL = os.getenv("PW2TEST_OPENSSL") or "openssl"
local WIN_SHA256 = os.getenv("PW2TEST_SHA256") or "sha256sum"

local function raw_exec(cmd)
	local p = io.popen(cmd)
	if not p then return "" end
	local out = p:read("*a") or ""
	p:close()
	return out
end

-- Windows 上 OPENSSL_CONF=/dev/null 前缀、shell 单引号、/dev/null 重定向都不适用：
-- 用测试覆盖实现调用 Git for Windows 自带的 openssl/sha256sum（仅测试环境；
-- 路由器生产环境固定走模块默认实现，由 tests/license_test.sh 覆盖验证）。
-- 注意：Lua 的 io.popen 在 Windows 下对「以引号开头的程序路径」处理有问题，
-- 无空格路径（runner 传入 8.3 短路径）必须不加引号；含空格路径要整体再套一层引号。
local function win_prog(p)
	if tostring(p):find(" ", 1, true) then return '""' .. p .. '""' end
	return p
end

if WIN then
	BASE.win_openssl_available = function() return true end
	BASE.win_verify_cmd = function(pay_file, sig_file)
		return win_prog(WIN_OPENSSL) .. ' pkeyutl -verify -pubin -inkey "'
			.. lic.PUB_FILE .. '" -rawin -in "' .. pay_file
			.. '" -sigfile "' .. sig_file .. '" 2>&1'
	end
	BASE.win_sha256_hex = function(text)
		local f = io.open(lic.DEV_RAW, "w")
		if not f then return nil, "tmp_write_failed" end
		f:write(tostring(text or ""))
		f:close()
		local out = raw_exec(win_prog(WIN_SHA256) .. ' "' .. lic.DEV_RAW .. '"')
		os.remove(lic.DEV_RAW)
		local hx = out:match("(%x%x%x%x%x%x%x%x+)")
		if not hx or #hx < 24 then return nil, "sha256_failed" end
		return hx:lower()
	end
	BASE.win_new_machine_id = function() return "fake-generated-uuid-0001" end
	BASE.win_ensure_dir = function() return true end
end

local function reset_funcs()
	lic.device_id = BASE.device_id
	lic.trusted_now = BASE.trusted_now
	lic.list_net_ifaces = BASE.list_net_ifaces
	lic.openssl_available = BASE.win_openssl_available or BASE.openssl_available
	lic.verify_cmd = BASE.win_verify_cmd or BASE.verify_cmd
	lic.sha256_hex = BASE.win_sha256_hex or BASE.sha256_hex
	lic.new_machine_id = BASE.win_new_machine_id or BASE.new_machine_id
	lic.ensure_dir = BASE.win_ensure_dir or BASE.ensure_dir
end

local function set_paths(dir)
	local etc = dir .. "/etc/pw2token"
	lic.DIR = etc
	lic.LIC_FILE = etc .. "/license.lic"
	lic.SEQ_FILE = etc .. "/license.seq"
	lic.TS_FILE = etc .. "/license.ts"
	lic.GRACE_FILE = etc .. "/license.grace"
	lic.DEV_FILE = etc .. "/machine-id"
	lic.PAY_TMP = dir .. "/tmp/license.payload"
	lic.SIG_TMP = dir .. "/tmp/license.sig"
	lic.DEV_RAW = dir .. "/tmp/license.devid.raw"
	lic._cache = {}
end

-- Windows 下从第一组设备码测试开始就要使用 Windows 兼容的 shell 实现
if WIN then reset_funcs() end

local case_no = 0
local function new_case(name)
	case_no = case_no + 1
	local dir = WORK .. "/case_" .. case_no .. "_" .. tostring(name):gsub("[^%w_]", "_")
	mkdirp(dir .. "/etc/pw2token")
	mkdirp(dir .. "/tmp")
	reset_funcs()
	set_paths(dir)
	return dir
end

local TEST_DEV = "A1B2C3D4E5F6708192A3B4C5"
local WRONG_DEV = "00112233445566778899AABB"

local function use_device(dev)
	lic._cache = lic._cache or {}
	lic._cache.device = dev
	lic.device_id = function() return dev end
end

local function install_license(dir, name)
	local etc = dir .. "/etc/pw2token"
	mkdirp(etc)
	write_file(etc .. "/license.lic", fixture_text(name) .. "\n")
end

local function tamper(code)
	local _, payload, sig = code:match("^(SG1)%.([^.]+)%.([^.]+)$")
	local pos = math.floor(#payload / 2)
	local ch = payload:sub(pos, pos)
	local rep = (ch == "A") and "B" or "A"
	return "SG1." .. payload:sub(1, pos - 1) .. rep .. payload:sub(pos + 1) .. "." .. sig
end

-- =====================================================================
-- 1. base64url 解码
-- =====================================================================
print("== base64url ==")
eq(lic.b64url_decode("YWJj"), "abc", "b64 'YWJj' -> abc")
eq(lic.b64url_decode("YWJjZA"), "abcd", "b64 无填充 'YWJjZA' -> abcd")
eq(lic.b64url_decode("YWJjZA=="), "abcd", "b64 带填充可解码")
eq(lic.b64url_decode("AAEC"), string.char(0, 1, 2), "b64 二进制 00 01 02")
eq(lic.b64url_decode("-_8"), string.char(251, 255), "b64 URL-safe 字符 -_ ")
eq(lic.b64url_decode(""), "", "b64 空串")
check(lic.b64url_decode("AAAAA") == nil, "b64 长度 %4==1 被拒绝")
check(lic.b64url_decode("!!!!") == nil, "b64 非法字符被拒绝")
check(lic.b64url_decode("-") == nil, "b64 单字符被拒绝")

-- =====================================================================
-- 2. 授权 payload JSON 解析（受限：扁平对象 + 字符串/整数）
-- =====================================================================
print("== payload json ==")
local obj, jerr = lic.decode_payload('{"v":1,"dev":"A1B2C3D4E5F6708192A3B4C5","seq":7,"customer":"张三" "tag":"AB"}')
-- 故意少逗号 -> 必须失败
check(obj == nil and jerr ~= nil, "json 缺逗号被拒绝")
obj = lic.decode_payload('{"v":1,"dev":"A1B2C3D4E5F6708192A3B4C5","customer":"张\\u4e09\\"x","seq":7,"tag":"AB"}')
check(obj ~= nil, "json 正常扁平对象可解析")
if obj then
	eq(obj.seq, 7, "json 整数字段")
	eq(obj.customer, '张三"x', "json \\uXXXX 与转义引号")
	eq(obj.dev, "A1B2C3D4E5F6708192A3B4C5", "json 字符串字段")
end
check(lic.decode_payload('{"a":{"b":1}}') == nil, "json 嵌套对象被拒绝")
check(lic.decode_payload('{"a":1}tail') == nil, "json 尾随数据被拒绝")
check(lic.decode_payload('{"a":1') == nil, "json 未闭合被拒绝")
check(lic.decode_payload('{"a":true}') == nil, "json 布尔值被拒绝")

-- =====================================================================
-- 3. 设备码算法（fake /proc + /sys 文件）
-- =====================================================================
print("== device id ==")
local EXPECT_DEV = os.getenv("PW2TEST_EXPECT_DEV")
local EXPECT_FALLBACK = os.getenv("PW2TEST_EXPECT_DEV_FALLBACK")
local EXPECT_EMMC = os.getenv("PW2TEST_EXPECT_DEV_EMMC")

local function setup_fake_hw(serial, ifaces, machine_id, emulate_list)
	local root = WORK .. "/hw"
	mkdirp(root .. "/proc")
	mkdirp(root .. "/tmp")
	mkdirp(root .. "/sys/class/net")
	lic.PROC_CPUINFO = root .. "/proc/cpuinfo"
	lic.SYS_NET_DIR = root .. "/sys/class/net"
	lic.BLOCK_DIR = root .. "/sys/block"
	lic.DEV_FILE = root .. "/machine-id"
	lic.DEV_RAW = root .. "/tmp/devid.raw"
	lic._cache = {}
	write_file(lic.PROC_CPUINFO, "processor\t: 0\nmodel name\t: Fake CPU\nSerial\t\t: "
		.. serial .. "\nHardware\t: FakeBoard\n")
	for name, cfg in pairs(ifaces) do
		mkdirp(lic.SYS_NET_DIR .. "/" .. name)
		write_file(lic.SYS_NET_DIR .. "/" .. name .. "/address", cfg.mac)
		write_file(lic.SYS_NET_DIR .. "/" .. name .. "/addr_assign_type", cfg.assign)
		write_file(lic.SYS_NET_DIR .. "/" .. name .. "/type", cfg.type)
	end
	write_file(lic.DEV_FILE, machine_id)
	if emulate_list then
		local list = {}
		for name in emulate_list:gmatch("[^,]+") do list[#list + 1] = name end
		lic.list_net_ifaces = function() return list end
	else
		lic.list_net_ifaces = BASE.list_net_ifaces
	end
end

setup_fake_hw("00000000DEADBEEF", {
	eth0 = { mac = "02:11:22:33:44:55", assign = "0", type = "1" },
	["br-lan"] = { mac = "02:00:00:00:00:01", assign = "1", type = "1" },
}, "fake-machine-uuid-1234", nil)
local dev1 = lic.device_id()
local dev1b = lic.device_id()
check(dev1 ~= nil, "device_id 可计算")
check(dev1 and #dev1 == 24, "device_id 为 24 位")
check(dev1 and dev1:match("^[0-9A-F]+$") ~= nil, "device_id 为大写十六进制")
eq(dev1, dev1b, "device_id 同进程内稳定（缓存）")
eq(lic.device_pretty(), dev1:sub(1, 6) .. "-" .. dev1:sub(7, 12) .. "-"
	.. dev1:sub(13, 18) .. "-" .. dev1:sub(19, 24), "device_pretty 6 位分组")
if EXPECT_DEV then
	eq(dev1, EXPECT_DEV:upper(), "device_id 与参考算法 sha256 前 12 字节一致")
else
	print("  (skip expected device id: PW2TEST_EXPECT_DEV not set)")
end

-- 硬件兜底：eth0 是随机 MAC（addr_assign_type=1）→ 用任意永久以太网口
setup_fake_hw("00000000DEADBEEF", {
	eth0 = { mac = "02:99:99:99:99:99", assign = "1", type = "1" },
	["br-lan"] = { mac = "02:00:00:00:00:01", assign = "1", type = "1" },
	wlan0 = { mac = "02:aa:bb:cc:dd:ee", assign = "0", type = "1" },
}, "fake-machine-uuid-1234", "br-lan,eth0,wlan0")
local dev2 = lic.device_id()
if EXPECT_FALLBACK then
	eq(dev2, EXPECT_FALLBACK:upper(), "device_id 永久 MAC 兜底（随机 eth0 时不使用 eth0）")
else
	print("  (skip fallback expected: PW2TEST_EXPECT_DEV_FALLBACK not set)")
end

-- 硬件兜底：没有任何永久 MAC → eMMC CID
local emmc_root = WORK .. "/hw2"
mkdirp(emmc_root .. "/sys/class/block/mmcblk0/device")
write_file(emmc_root .. "/sys/class/block/mmcblk0/device/cid", "FAKECID0001")
setup_fake_hw("00000000DEADBEEF", {
	eth0 = { mac = "02:99:99:99:99:99", assign = "1", type = "1" },
}, "fake-machine-uuid-1234", "eth0")
lic.BLOCK_DIR = emmc_root .. "/sys/class/block"
local dev3 = lic.device_id()
if EXPECT_EMMC then
	eq(dev3, EXPECT_EMMC:upper(), "device_id eMMC CID 兜底")
else
	print("  (skip emmc expected: PW2TEST_EXPECT_DEV_EMMC not set)")
end

-- machine-id 首次自动生成且持久化
local mid_dir = WORK .. "/hw_mid"
mkdirp(mid_dir)
lic.PROC_CPUINFO = WORK .. "/hw/proc/cpuinfo"
lic.SYS_NET_DIR = WORK .. "/hw/sys/class/net"
lic.BLOCK_DIR = WORK .. "/hw/sys/block"
lic.DEV_RAW = mid_dir .. "/devid.raw"
lic.DEV_FILE = mid_dir .. "/machine-id"
lic._cache = {}
remove_file(lic.DEV_FILE)
lic.list_net_ifaces = function() return { "eth0" } end
local mid_dev1 = lic.device_id()
check(file_exists(lic.DEV_FILE), "machine-id 首次运行自动生成")
check(mid_dev1 ~= nil and #mid_dev1 == 24, "无 machine-id 时 device_id 仍可计算")
lic._cache = {}
local mid_dev2 = lic.device_id()
eq(mid_dev2, mid_dev1, "machine-id 生成后设备码稳定（重启不变）")
eq(read_file(lic.DEV_FILE):gsub("%s+$", "") ~= "", true, "machine-id 内容非空")

-- =====================================================================
-- 4. 验签 / 授权码格式（fixtures 由作者本机生成器签发）
-- =====================================================================
print("== verify ==")
reset_funcs()
local dirv = WORK .. "/verify"
mkdirp(dirv .. "/tmp")
set_paths(dirv)
local valid_code = fixture_text("valid")
local expired_code = fixture_text("expired")
local notstarted_code = fixture_text("notstarted")
local wrongdev_code = fixture_text("wrongdev")
local renewal_code = fixture_text("renewal")

local pv, verr = lic.verify(valid_code)
check(pv ~= nil, "有效授权码验签通过 (err=" .. tostring(verr) .. ")")
if pv then
	eq(pv.v, 1, "payload v=1")
	eq(pv.dev, TEST_DEV, "payload dev=测试设备码")
	eq(tostring(pv.customer):find("口令器测试", 1, true) ~= nil, true, "payload customer 水印")
	eq(type(pv.seq), "number", "payload seq 为数字")
	eq(type(pv.exp), "number", "payload exp 为数字")
	check(pv.nbf < pv.exp, "payload nbf < exp")
	check(pv.tag ~= "", "payload tag 非空")
	eq(lic.watermark(pv):find("客户", 1, true) ~= nil, true, "watermark 含客户")
end
local pw2 = lic.verify(wrongdev_code)
check(pw2 ~= nil and pw2.dev == WRONG_DEV, "其它设备码的授权码签名仍有效（再由设备码匹配拒绝）")
check(lic.verify(tamper(valid_code)) == nil, "被篡改的授权码验签失败")
check(select(2, lic.verify(tamper(valid_code))) == "bad_signature", "篡改错误码=bad_signature")
check(lic.verify("SG1.abc.def") == nil, "非法 b64 授权码被拒绝")
check(lic.verify("not-a-license") == nil, "非 SG1 授权码被拒绝")
check(select(2, lic.verify("SG2.abc.def")) == "bad_format", "前缀非 SG1 -> bad_format")
check(lic.verify("") == nil, "空授权码被拒绝")
check(lic.verify(nil) == nil, "nil 授权码不崩溃")

-- =====================================================================
-- 5. 未授权 / 激活 / 过期 / 设备码不符 / 重放 / 时间回拨
-- =====================================================================
print("== state / activate ==")
local dir = new_case("no_license")
use_device(TEST_DEV)
local st = lic.state()
check(st.active == false, "未导入授权码 -> 未授权")
eq(st.reason, "no_license", "未导入授权码 reason=no_license")
eq(st.reasonText, "未导入授权码", "未导入授权码中文文案")
eq(st.device, TEST_DEV, "state.device=测试设备码")
eq(st.devicePretty, "A1B2C3-D4E5F6-708192-A3B4C5", "state.devicePretty 分组显示")
eq(st.watermark, "未授权", "未授权 watermark")

-- 激活有效授权
local dir2 = new_case("activate")
use_device(TEST_DEV)
local act, aerr, acode = lic.activate(valid_code)
check(act ~= nil, "有效授权码激活成功 (err=" .. tostring(aerr) .. ")")
if act then
	eq(act.active, true, "激活后 active=true")
	eq(act.reason, "ok", "激活后 reason=ok")
	eq(act.reasonText, "已授权", "激活后中文状态")
	eq(act.seq, pv and pv.seq, "激活后 seq 与 payload 一致")
	check(act.remainingDays > 0, "激活后剩余天数 > 0")
	check(pv ~= nil and act.exp == pv.exp, "激活后 exp 与 payload 一致")
end
eq(file_exists(dir2 .. "/etc/pw2token/license.lic"), true, "license.lic 已写入")
eq((read_file(dir2 .. "/etc/pw2token/license.lic") or ""):gsub("%s+$", ""), valid_code,
	"license.lic 内容=授权码")
local st2 = lic.state()
eq(st2.active, true, "重新读取状态仍为已授权")
eq(st2.seqWatermark, pv and pv.seq, "序号高水位已推进")
check(file_exists(dir2 .. "/etc/pw2token/license.seq"), "license.seq 已写入")

-- 设备码不匹配
local dir3 = new_case("wrong_dev")
use_device(TEST_DEV)
local act3, aerr3, acode3 = lic.activate(wrongdev_code)
check(act3 == nil, "设备码不符的授权码激活被拒绝")
eq(acode3, "device_mismatch", "设备码不符错误码")
contains(aerr3, "设备码", "设备码不符中文提示")
eq(file_exists(dir3 .. "/etc/pw2token/license.lic"), false, "设备码不符不写 license.lic")

-- 授权码已过期（激活时拒绝）
local dir4 = new_case("activate_expired")
use_device(TEST_DEV)
local act4, aerr4, acode4 = lic.activate(expired_code)
check(act4 == nil, "过期授权码激活被拒绝")
eq(acode4, "expired", "过期授权码错误码=expired")
contains(aerr4, "已过期", "过期授权码中文提示")

-- 尚未生效（nbf 超出 24h 容差）
local dir5 = new_case("activate_notstarted")
use_device(TEST_DEV)
local act5, aerr5, acode5 = lic.activate(notstarted_code)
check(act5 == nil, "未生效授权码激活被拒绝")
eq(acode5, "not_started", "未生效授权码错误码=not_started")

-- 已安装的授权过期（原本有效，后来过期）→ 状态 expired
local dir6 = new_case("expired_installed")
use_device(TEST_DEV)
install_license(dir6, "expired")
local st6 = lic.state()
eq(st6.active, false, "过期授权 -> 未授权")
eq(st6.reason, "expired", "过期授权 reason=expired")
eq(st6.reasonText, "授权已过期", "过期授权中文文案")
eq(st6.customer, "口令器测试-过期", "过期状态仍显示客户水印")
check(st6.exp > 0, "过期状态 exp 可读")

-- 篡改过的 license.lic
local dir7 = new_case("tampered")
use_device(TEST_DEV)
write_file(dir7 .. "/etc/pw2token/license.lic", tamper(valid_code) .. "\n")
local st7 = lic.state()
eq(st7.reason, "bad_signature", "篡改的 license.lic -> bad_signature")
eq(st7.active, false, "篡改的 license.lic -> 未授权")

-- 未导入 / 文件乱码
local dir8 = new_case("garbage")
use_device(TEST_DEV)
write_file(dir8 .. "/etc/pw2token/license.lic", "garbage\n")
local st8 = lic.state()
eq(st8.reason, "bad_format", "乱码 license.lic -> bad_format")

-- 序号回滚（旧授权码替换新授权码）
local dir9 = new_case("replay")
use_device(TEST_DEV)
install_license(dir9, "expired") -- seq 比 valid 大
local st9a = lic.state()
eq(st9a.reason, "expired", "先安装高序号（已过期）授权")
install_license(dir9, "valid") -- seq 更小 → replay
local st9b = lic.state()
eq(st9b.reason, "replay", "旧序号授权码 -> replay")
eq(st9b.active, false, "旧序号授权码被拒绝（防回滚）")
contains(st9b.reasonText, "旧授权码", "回滚中文提示")

-- 时间回拨：把 license.ts 高水位推到 exp 之后 → 视为已过期
local dir10 = new_case("clock_rollback")
use_device(TEST_DEV)
install_license(dir10, "valid")
local st10a = lic.state()
eq(st10a.active, true, "时间正常时有效授权可用")
check(pv ~= nil, "有时间高水位测试基准")
if pv then
	write_file(dir10 .. "/etc/pw2token/license.ts", tostring(pv.exp + 86400))
	local st10b = lic.state()
	eq(st10b.active, false, "时间回拨（高水位 > exp）-> 未授权")
	eq(st10b.reason, "expired", "时间回拨 reason=expired")
	eq(st10b.now, pv.exp + 86400, "trusted_now 取时间高水位")
end

-- 续费：过期后导入更高序号的新授权 → 恢复
local dir11 = new_case("renewal")
use_device(TEST_DEV)
install_license(dir11, "expired")
eq(lic.state().reason, "expired", "续费场景：旧授权已过期")
local act11, aerr11 = lic.activate(renewal_code)
check(act11 ~= nil and act11.active == true, "续费授权导入后恢复可用 (err="
	.. tostring(aerr11) .. ")")
if act11 then
	eq(act11.reason, "ok", "续费后 reason=ok")
	check(act11.seq > st6.seq, "续费后序号更大")
end
-- 续费后再拿旧码导入 → replay
local act11b, _, acode11b = lic.activate(valid_code)
check(act11b == nil, "续费后旧授权码被拒绝")
eq(acode11b, "replay", "续费后旧授权码错误码=replay")

-- =====================================================================
-- 6. 24 小时宽限（每个授权期仅一次）
-- =====================================================================
print("== grace ==")
local dir12 = new_case("grace")
use_device(TEST_DEV)
install_license(dir12, "expired")
eq(lic.state().reason, "expired", "宽限前提：授权已过期")
local gst, gerr, gcode, guntil = lic.activate_grace()
check(gst ~= nil, "过期后申请 24h 宽限成功 (err=" .. tostring(gerr) .. ")")
if gst then
	eq(gst.active, true, "宽限期间 active=true")
	eq(gst.reason, "grace", "宽限期间 reason=grace")
	eq(gst.graceActive, true, "宽限期间 graceActive=true")
	eq(gst.graceUsed, true, "宽限期间 graceUsed=true")
	check(gst.graceUntil > 0, "宽限截止时间已记录")
	eq(guntil, gst.graceUntil, "activate_grace 返回宽限截止时间")
end
check(file_exists(dir12 .. "/etc/pw2token/license.grace"), "license.grace 已写入")
local gst2, _, gcode2 = lic.activate_grace()
check(gst2 == nil, "同一授权期不能重复申请宽限")
eq(gcode2, "grace_used", "重复宽限错误码=grace_used")
-- 宽限到期后再次锁定
if gst and gst.graceUntil > 0 then
	lic.trusted_now = function() return gst.graceUntil + 1 end
	local gst3 = lic.state()
	eq(gst3.active, false, "宽限到期后自动锁定")
	eq(gst3.reason, "expired", "宽限到期后 reason=expired")
	eq(gst3.graceUsed, true, "宽限到期后仍标记已用（本期不可再申请）")
end
-- 未过期时不能申请宽限
local dir13 = new_case("grace_not_needed")
use_device(TEST_DEV)
install_license(dir13, "valid")
local gst4, _, gcode4 = lic.activate_grace()
check(gst4 == nil, "授权有效时不能申请宽限")
eq(gcode4, "active", "授权有效时宽限错误码=active")

-- 宽限记录被清除前，续费成功会重置宽限
local dir14 = new_case("grace_reset")
use_device(TEST_DEV)
install_license(dir14, "expired")
check(lic.activate_grace() ~= nil, "宽限申请成功（续费前）")
local act14 = lic.activate(renewal_code)
check(act14 ~= nil and act14.active, "宽限后仍可续费")
eq(file_exists(dir14 .. "/etc/pw2token/license.grace"), false, "续费成功后宽限记录被清除")

-- =====================================================================
-- 7. openssl / 公钥缺失（不崩溃，中文提示）
-- =====================================================================
print("== missing deps ==")
local dir15 = new_case("no_openssl")
use_device(TEST_DEV)
install_license(dir15, "valid")
lic.openssl_available = function() return false end
local st15 = lic.state()
eq(st15.active, false, "openssl 缺失时不崩溃（未授权）")
eq(st15.reason, "openssl_missing", "openssl 缺失 reason=openssl_missing")
contains(st15.reasonText, "openssl-util", "openssl 缺失中文提示含 openssl-util")
local vv, ve = lic.verify(valid_code)
check(vv == nil and ve == "openssl_missing", "openssl 缺失时 verify 返回 openssl_missing")
local a15, ae15, ac15 = lic.activate(valid_code)
check(a15 == nil and ac15 == "openssl_missing", "openssl 缺失时激活给出明确错误")
contains(ae15, "openssl", "openssl 缺失激活中文提示")
reset_funcs()

local dir16 = new_case("no_pubkey")
use_device(TEST_DEV)
install_license(dir16, "valid")
local saved_pub = lic.PUB_FILE
lic.PUB_FILE = WORK .. "/missing-license.pub"
local st16 = lic.state()
eq(st16.reason, "no_public_key", "公钥缺失 reason=no_public_key")
contains(st16.reasonText, "公钥", "公钥缺失中文提示")
lic.PUB_FILE = saved_pub
reset_funcs()

-- =====================================================================
-- 8. summary / 兼容性字段
-- =====================================================================
print("== summary ==")
local dir17 = new_case("summary")
use_device(TEST_DEV)
local act17 = lic.activate(valid_code)
check(act17 ~= nil, "summary 场景激活成功")
local sum = lic.summary()
check(type(sum) == "table", "summary 返回 table")
eq(sum.active, true, "summary.active")
eq(sum.devicePretty, "A1B2C3-D4E5F6-708192-A3B4C5", "summary.devicePretty")
eq(sum.reason, "ok", "summary.reason")
check(sum.seq == (pv and pv.seq), "summary.seq")
check(sum.remainingDays > 0, "summary.remainingDays")
contains(sum.watermark, "客户", "summary.watermark")
check(lic.is_active() == true, "is_active() 便捷函数")
check(type(sum.graceUsed) == "boolean", "summary.graceUsed 布尔字段")

-- 公钥文件存在且是 PEM
local pub_txt = read_file(PROJ .. "/files/usr/share/pw2token/license.pub")
check(pub_txt ~= nil and pub_txt:find("BEGIN PUBLIC KEY", 1, true) ~= nil,
	"插件内置公钥 license.pub 存在且为 PEM")

-- 授权码格式自检：SG1 三段、payload 可解出 JSON
local parts = {}
for seg in valid_code:gmatch("[^.]+") do parts[#parts + 1] = seg end
eq(#parts, 3, "授权码为三段")
eq(parts[1], "SG1", "授权码前缀 SG1")
local raw_payload = lic.b64url_decode(parts[2])
check(raw_payload ~= nil and raw_payload:sub(1, 1) == "{", "payload 为 base64url JSON")

-- =====================================================================
-- 汇总
-- =====================================================================
print(string.format("license_test: PASS %d, FAIL %d", pass, fail))
for _, f in ipairs(failures) do print("  FAIL: " .. f) end
if fail == 0 then
	print("RESULT PASS " .. pass)
else
	print("RESULT FAIL " .. fail)
end
if os.getenv("PW2TEST_EXIT") == "1" then
	os.exit(fail == 0 and 0 or 1)
end
return { pass = pass, fail = fail, failures = failures }
