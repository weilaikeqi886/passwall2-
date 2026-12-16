-- PW2 口令器 V3 —— TikTok 网络环境深度体检、后台 IP 漂移/撞车巡检与百台系统容量监测
--
-- 核心优势：直接复用活跃 sing-box 槽位的本地多用户 SOCKS5 入站（127.0.0.1:19801/19802），
-- 不再每次体检临时 fork 一个 sing-box 进程，耗时从 2~8 秒降到 ~0.4 秒，零孤儿进程泄漏！

local U = require "pw2token.util"
local S = require "pw2token.state"
local N = require "pw2token.nodes"
local SB = require "pw2token.singbox"
local NFT = require "pw2token.nft"

local M = {}

M.CN_PROBE_TARGET = "119.29.29.29"
M.UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15"

local IP_SOURCES = {
	{ id = "ipcheck", url = "https://ipcheck.xiguanet.net/api/ip" },
	{ id = "ipapi",   url = "http://ip-api.com/json?fields=status,query,country,countryCode,city,isp,org,as,timezone" },
	{ id = "ipify",   url = "https://api.ipify.org?format=json" },
	{ id = "ipinfo",  url = "https://ipinfo.io/ip" },
}

-- 国家代码 -> TikTok 手机建议语言/地区对照
local COUNTRY_LANG = {
	US = "English (US) / 地区: 美国",
	GB = "English (UK) / 地区: 英国",
	CA = "English (CA) / 地区: 加拿大",
	AU = "English (AU) / 地区: 澳大利亚",
	JP = "日本語 / 地区: 日本",
	KR = "한국어 / 地区: 韩国",
	SG = "English (SG) / 地区: 新加坡",
	MY = "English / Melayu / 地区: 马来西亚",
	TH = "ไทย / 地区: 泰国",
	VN = "Tiếng Việt / 地区: 越南",
	ID = "Bahasa Indonesia / 地区: 印尼",
	PH = "English (PH) / 地区: 菲律宾",
	DE = "Deutsch / 地区: 德国",
	FR = "Français / 地区: 法国",
	TW = "繁體中文 / 地区: 台湾",
	HK = "繁體中文 / 地区: 香港",
}

local function build_curl(proxy_url, url, timeout_sec, extra)
	local parts = { "curl", "-sS" }
	if proxy_url and proxy_url ~= "" then
		parts[#parts + 1] = "-x"
		parts[#parts + 1] = U.shell_quote(proxy_url)
	end
	parts[#parts + 1] = "--connect-timeout"
	parts[#parts + 1] = "3"
	parts[#parts + 1] = "-m"
	parts[#parts + 1] = tostring(math.max(2, tonumber(timeout_sec) or 5))
	parts[#parts + 1] = "-A"
	parts[#parts + 1] = U.shell_quote(M.UA)
	if extra and extra ~= "" then parts[#parts + 1] = extra end
	parts[#parts + 1] = U.shell_quote(url)
	return table.concat(parts, " ")
end

local function extract_ip(source, out)
	if source.id == "ipinfo" then
		local ip = U.trim(out):match("(%d+%.%d+%.%d+%.%d+)")
		if ip then return { ip = ip, ip_source = "ipinfo.io" } end
		return nil
	end
	local obj = U.json_decode(U.trim(out))
	if type(obj) ~= "table" then return nil end
	if source.id == "ipcheck" then
		if obj.ok ~= false and U.ip_normalize(obj.ip) then
			return {
				ip = obj.ip,
				country = obj.country or obj.country_name,
				country_code = obj.country_code or obj.countryCode,
				city = obj.city,
				isp = obj.isp or obj.org,
				asn = obj.asn,
				timezone = obj.timezone,
				labels = obj.labels,
				ip_source = "ipcheck.xiguanet.net",
			}
		end
	elseif source.id == "ipapi" then
		if obj.status == "success" and U.ip_normalize(obj.query) then
			return {
				ip = obj.query,
				country = obj.country,
				country_code = obj.countryCode,
				city = obj.city,
				isp = obj.isp or obj.org,
				asn = obj.as,
				timezone = obj.timezone,
				ip_source = "ip-api.com",
			}
		end
	elseif source.id == "ipify" then
		if U.ip_normalize(obj.ip) then
			return { ip = obj.ip, ip_source = "api.ipify.org" }
		end
	end
	return nil
end

function M.probe_ip(proxy_url)
	for _, src in ipairs(IP_SOURCES) do
		local t0 = U.now_ms()
		local out, rc = U.exec(build_curl(proxy_url, src.url, 5))
		if rc == 0 and U.trim(out) ~= "" then
			local info = extract_ip(src, out)
			if info then
				info.rtt_ms = math.max(1, U.now_ms() - t0)
				return info
			end
		end
	end
	return nil
end

-- 探测国内阻断是否生效（通过节点 SOCKS 访问 119.29.29.29）
function M.probe_cn_block(proxy_url)
	local t0 = U.now_ms()
	local out, rc = U.exec(build_curl(
		proxy_url,
		"http://" .. M.CN_PROBE_TARGET .. "/",
		4,
		"-o /dev/null -w '__PW2HTTP:%{http_code}'"
	))
	local ms = math.max(0, U.now_ms() - t0)
	if rc == 97 or rc == 56 or rc == 52 then return true, ms end
	local code = out and out:match("__PW2HTTP:(%d+)")
	if rc == 0 and code and code ~= "000" then return false, ms end
	return nil, ms
end

-- 探测 TikTok 连通性（访问 TikTok 轻接口）
function M.probe_tiktok_reach(proxy_url)
	local t0 = U.now_ms()
	local out, rc = U.exec(build_curl(
		proxy_url,
		"https://www.tiktok.com/robots.txt",
		5,
		"-o /dev/null -w '__PW2HTTP:%{http_code}'"
	))
	local ms = math.max(0, U.now_ms() - t0)
	local code = tonumber(out and out:match("__PW2HTTP:(%d+)")) or 0
	return (rc == 0 and code >= 200 and code < 500), code, ms
end

-- 构造节点在活跃 sing-box 槽位里的复用 SOCKS5 代理 URL
function M.node_probe_proxy_url(node_id)
	local rt = SB.load_runtime()
	local active = rt.active_slot or "A"
	local sl = rt.slots and rt.slots[active] or nil
	if not sl or (sl.pid or 0) <= 0 or not U.pid_alive(sl.pid) then
		return nil, "引擎未运行"
	end
	local np = sl.node_ports and sl.node_ports[node_id] or nil
	if not np or not sl.socks_port or not sl.socks_secret then
		return nil, "该节点尚未加载进运行槽位"
	end
	return string.format("socks5h://%s:%s@127.0.0.1:%d", np.user, sl.socks_secret, sl.socks_port)
end

-- 探测单个节点并写回健康记录（含基准落地 IP 锁定与 IP 漂移告警）
function M.probe_node(node_id, opts)
	opts = opts or {}
	local t0 = U.now_ms()
	local db = N.load_db()
	local node = N.find_node(db, node_id)
	if not node then return nil, "节点不存在" end

	local proxy_url, err = M.node_probe_proxy_url(node_id)
	if not proxy_url then
		node.health = node.health or {}
		node.health.alive = false
		node.health.last_error = err
		node.health.checked_at = U.now()
		N.save_db(db)
		return nil, err
	end

	local ip_info = M.probe_ip(proxy_url)
	local h = node.health or {}
	h.checked_at = U.now()
	if not ip_info then
		h.alive = false
		h.last_error = "节点出口探测超时或不可用"
		node.health = h
		N.save_db(db)
		return {
			ok = false, node_id = node_id, node_name = node.name,
			alive = false, error = h.last_error, elapsed_ms = U.now_ms() - t0,
		}
	end

	-- 基准落地 IP 漂移判定
	if not h.baseline_ip or h.baseline_ip == "" or opts.reset_baseline then
		h.baseline_ip = ip_info.ip
		h.ip_drifted = false
	else
		h.ip_drifted = (h.baseline_ip ~= ip_info.ip)
	end

	h.alive = true
	h.exit_ip = ip_info.ip
	h.country = ip_info.country or ""
	h.country_code = ip_info.country_code or ""
	h.city = ip_info.city or ""
	h.isp = ip_info.isp or ""
	h.asn = ip_info.asn or ""
	h.timezone = ip_info.timezone or ""
	h.rtt_ms = ip_info.rtt_ms or 0
	h.ip_source = ip_info.ip_source or ""
	h.last_error = ""

	if opts.check_tiktok then
		local ok_tt, code_tt, ms_tt = M.probe_tiktok_reach(proxy_url)
		h.tiktok_ok = ok_tt
		h.tiktok_code = code_tt
		h.tiktok_ms = ms_tt
	end

	node.health = h
	N.save_db(db)
	return {
		ok = true,
		node_id = node_id,
		node_name = node.name,
		alive = true,
		exit_ip = h.exit_ip,
		baseline_ip = h.baseline_ip,
		ip_drifted = h.ip_drifted,
		country = h.country,
		country_code = h.country_code,
		city = h.city,
		isp = h.isp,
		asn = h.asn,
		timezone = h.timezone,
		rtt_ms = h.rtt_ms,
		ip_source = h.ip_source,
		tiktok_ok = h.tiktok_ok,
		tiktok_ms = h.tiktok_ms,
		elapsed_ms = U.now_ms() - t0,
	}
end

-- 统计所有节点的出口 IP 复用情况（返回 ip -> { node_ids, device_count }）
function M.exit_ip_map(st, db)
	st = st or S.load()
	db = db or N.load_db()
	local dev_by_node = {}
	for _, t in ipairs(st.tokens or {}) do
		if t.state == "bound" and t.node_id then
			dev_by_node[t.node_id] = (dev_by_node[t.node_id] or 0) + 1
		end
	end
	local map = {}
	for _, n in ipairs(db.nodes or {}) do
		local eip = n.health and n.health.exit_ip or ""
		if eip ~= "" then
			if not map[eip] then map[eip] = { nodes = {}, device_count = 0 } end
			map[eip].nodes[#map[eip].nodes + 1] = { id = n.id, name = n.name }
			map[eip].device_count = map[eip].device_count + (dev_by_node[n.id] or 0)
		end
	end
	return map
end

-- 单台已绑定设备的完整「TikTok 网络环境体检」（兼容 V2 selfcheck 全部字段 + V3 体检清单）
function M.selfcheck_device(mac_or_id, st, licensed)
	local started = U.now_ms()
	st = st or S.load()
	local settings = st.settings or {}
	local input = U.trim(tostring(mac_or_id or ""))

	local res = {
		ok = false,
		mac = nil,
		token_id = nil,
		node_id = nil,
		node_name = nil,
		expected_ip = U.JSON_NULL,
		actual_ip = nil,
		baseline_ip = nil,
		ip_drifted = false,
		country = nil,
		country_code = nil,
		city = nil,
		isp = nil,
		asn = nil,
		timezone = nil,
		ip_source = nil,
		probe_from = "singbox-slot",
		proxy_ready = false,
		checked_at = U.now(),
		elapsed_ms = 0,
		cn_block_enabled = (licensed and settings.cn_block) and true or false,
		cn_probe_target = M.CN_PROBE_TARGET,
		cn_probe_ms = nil,
		cn_block_ok = U.JSON_NULL,
		tiktok_ok = U.JSON_NULL,
		tiktok_ms = nil,
		random_mac = false,
		same_exit_ip_devices = 0,
		same_exit_ip_nodes = 0,
		checks = {},
		phone_hints = {},
		error = nil,
		code = nil,
	}
	local function finish()
		res.checked_at = U.now()
		res.elapsed_ms = math.max(0, U.now_ms() - started)
		return res
	end

	if not licensed then
		res.code = "system_unlicensed"
		res.error = "系统未授权：请先导入有效授权码"
		return finish()
	end

	local token
	local mac = U.mac_normalize(input)
	for _, t in ipairs(st.tokens or {}) do
		if t.state == "bound" and ((mac and t.mac == mac) or t.id == input) then
			token = t
			break
		end
	end
	if not token then
		res.code = "not_bound"
		res.error = "未找到该绑定设备（MAC 未绑定或已解绑）"
		return finish()
	end

	res.mac = token.mac
	res.token_id = token.id
	res.node_id = token.node_id or ""
	res.random_mac = U.is_random_mac(token.mac)

	if token.node_id == "_direct" then
		res.node_name = "直连"
		res.proxy_ready = true
		res.probe_from = "router"
		local ip_info = M.probe_ip(nil)
		if not ip_info then
			res.code = "probe_failed"
			res.error = "路由器直连出口探测失败"
			return finish()
		end
		res.ok = true
		res.actual_ip = ip_info.ip
		res.country = ip_info.country
		res.city = ip_info.city
		res.ip_source = ip_info.ip_source
		res.checks[#res.checks + 1] = { key = "direct", label = "代理模式", status = "warn", detail = "当前为直连模式，不适合运营 TikTok" }
		return finish()
	end

	local db = N.load_db()
	local node = N.find_node(db, token.node_id)
	if not node then
		res.code = "node_missing"
		res.error = "口令绑定的节点已被删除，请解绑后重选节点"
		return finish()
	end
	res.node_name = node.name

	local proxy_url, perr = M.node_probe_proxy_url(node.id)
	if not proxy_url then
		res.code = "proxy_not_ready"
		res.error = perr or "sing-box 槽位未就绪"
		return finish()
	end
	res.proxy_ready = true

	-- 1) 出口 IP + TikTok 连通性探测
	local pr = M.probe_node(node.id, { check_tiktok = true })
	if not pr or not pr.ok then
		res.code = "probe_failed"
		res.error = (pr and pr.error) or "出口探测失败（节点不可用或超时）"
		return finish()
	end

	res.ok = true
	res.actual_ip = pr.exit_ip
	res.baseline_ip = pr.baseline_ip
	res.expected_ip = pr.baseline_ip or U.JSON_NULL
	res.ip_drifted = pr.ip_drifted == true
	res.country = pr.country
	res.country_code = pr.country_code
	res.city = pr.city
	res.isp = pr.isp
	res.asn = pr.asn
	res.timezone = pr.timezone
	res.ip_source = pr.ip_source
	res.tiktok_ok = (pr.tiktok_ok == true)
	res.tiktok_ms = pr.tiktok_ms

	-- 2) 国内阻断实测
	if res.cn_block_enabled then
		local cn_ok, cn_ms = M.probe_cn_block(proxy_url)
		res.cn_probe_ms = cn_ms
		res.cn_block_ok = (cn_ok == nil) and U.JSON_NULL or cn_ok
	end

	-- 3) 出口 IP 复用统计
	local ipmap = M.exit_ip_map(st, N.load_db())
	local rec = ipmap[res.actual_ip]
	if rec then
		res.same_exit_ip_devices = rec.device_count or 0
		res.same_exit_ip_nodes = #(rec.nodes or {})
	end

	-- 4) 组装红黄绿 TikTok 环境体检清单
	local checks = res.checks
	local guard_ok = NFT.fw4_chains_ready() and NFT.tp_table_exists()
	checks[#checks + 1] = {
		key = "kill_switch", label = "Kill Switch / IPv6 防泄漏",
		status = guard_ok and "ok" or "err",
		detail = guard_ok and "pw2t_fwd 已生效，断链不回落国内宽带且阻断 IPv6" or "防火墙规则未完整加载，请点击修复规则",
	}
	checks[#checks + 1] = {
		key = "tiktok", label = "TikTok 连通性",
		status = res.tiktok_ok and "ok" or "warn",
		detail = res.tiktok_ok and string.format("连通正常（%dms）", res.tiktok_ms or 0) or "TikTok 接口访问异常，请检查节点质量",
	}
	checks[#checks + 1] = {
		key = "ip_drift", label = "出口 IP 稳定性",
		status = res.ip_drifted and "warn" or "ok",
		detail = res.ip_drifted
			and string.format("发生漂移！基准 %s → 当前 %s", tostring(res.baseline_ip), tostring(res.actual_ip))
			or string.format("稳定（基准 %s）", tostring(res.baseline_ip)),
	}
	checks[#checks + 1] = {
		key = "ip_share", label = "同出口 IP 设备数",
		status = (res.same_exit_ip_devices <= 1 and res.same_exit_ip_nodes <= 1) and "ok" or "warn",
		detail = string.format("该出口 IP 当前挂载 %d 台设备（涉及 %d 个节点）",
			res.same_exit_ip_devices, res.same_exit_ip_nodes),
	}
	checks[#checks + 1] = {
		key = "cn_block", label = "国内域名/IP 黑洞",
		status = (not res.cn_block_enabled) and "warn" or (res.cn_block_ok == true and "ok" or "err"),
		detail = (not res.cn_block_enabled) and "未开启（建议开启，避免国内后台流量混入海外出口）"
			or (res.cn_block_ok == true and "实测已阻断 119.29.29.29" or "实测未能阻断国内目标，请检查规则"),
	}
	checks[#checks + 1] = {
		key = "dns_guard", label = "DNS 加固（防 DoT/DoH3/国内 DoH）",
		status = settings.dns_guard and "ok" or "warn",
		detail = settings.dns_guard and "已开启，强制走节点专属远端 IPv4 DNS" or "未开启，国产安卓私人 DNS 可能绕过",
	}
	checks[#checks + 1] = {
		key = "captive_guard", label = "防切 4G/5G 护航",
		status = settings.captive_guard and "ok" or "warn",
		detail = settings.captive_guard and "已开启，本地应答厂商联网探针，防自动切蜂窝" or "未开启，国产安卓可能因国内黑洞误判无网",
	}
	if res.random_mac then
		checks[#checks + 1] = {
			key = "random_mac", label = "手机随机 MAC 风险",
			status = "warn",
			detail = "检测到随机 MAC（私有 Wi-Fi 地址），重连或重置网络可能掉绑，建议改为使用设备 MAC",
		}
	end

	-- 5) 手机端对应匹配提示
	if res.timezone and res.timezone ~= "" then
		res.phone_hints[#res.phone_hints + 1] = "手机时区建议设为：" .. res.timezone
	end
	if res.country_code and COUNTRY_LANG[res.country_code] then
		res.phone_hints[#res.phone_hints + 1] = "手机语言/地区建议：" .. COUNTRY_LANG[res.country_code]
	end
	res.phone_hints[#res.phone_hints + 1] = "务必拔出国内 SIM 卡（或开飞行模式仅开 Wi-Fi）、关闭 GPS 与 Wi-Fi/蓝牙扫描定位、关闭 iCloud 私人中继"

	return finish()
end

-- ---------------------------------------------------------------------------
-- 百台手机系统容量监测（DHCP 容量 / Conntrack / 内存 / FD）
-- ---------------------------------------------------------------------------

function M.system_capacity(st)
	st = st or S.load()
	local lan_cidr = (st.settings and st.settings.lan_cidr) or "192.168.10.0/24"
	local host_cap = U.cidr_host_capacity(lan_cidr)
	local leases = 0
	local raw_l = U.read_file("/tmp/dhcp.leases") or ""
	for line in raw_l:gmatch("[^\r\n]+") do
		if U.trim(line) ~= "" then leases = leases + 1 end
	end

	local ct_cur = tonumber(U.trim(U.read_file("/proc/sys/net/netfilter/nf_conntrack_count") or "0")) or 0
	local ct_max = tonumber(U.trim(U.read_file("/proc/sys/net/netfilter/nf_conntrack_max") or "65535")) or 65535

	local mem_total_mb, mem_avail_mb = 0, 0
	local meminfo = U.read_file("/proc/meminfo") or ""
	local mt = tonumber(meminfo:match("MemTotal:%s+(%d+)")) or 0
	local ma = tonumber(meminfo:match("MemAvailable:%s+(%d+)")) or 0
	mem_total_mb = math.floor(mt / 1024)
	mem_avail_mb = math.floor(ma / 1024)

	local eng = SB.engine_summary()
	local sb_rss_mb, sb_fds = 0, 0
	if eng.active_pid and eng.active_pid > 0 then
		local pst = U.read_file("/proc/" .. tostring(eng.active_pid) .. "/status") or ""
		sb_rss_mb = math.floor((tonumber(pst:match("VmRSS:%s+(%d+)")) or 0) / 1024)
		local fd_out = U.exec("ls /proc/" .. tostring(eng.active_pid) .. "/fd 2>/dev/null | wc -l")
		sb_fds = tonumber(U.trim(fd_out)) or 0
	end

	local warnings = {}
	if host_cap > 0 and leases >= math.floor(host_cap * 0.75) then
		warnings[#warnings + 1] = string.format(
			"LAN 网段 %s 容量告警：当前 DHCP 租约 %d / %d，超过 150 台手机建议将 LAN 掩码扩为 /22（1022 IP）",
			lan_cidr, leases, host_cap
		)
	end
	if ct_max > 0 and ct_cur >= math.floor(ct_max * 0.75) then
		warnings[#warnings + 1] = string.format(
			"Conntrack 连接表告警：%d / %d，建议调高 net.netfilter.nf_conntrack_max 至 131072",
			ct_cur, ct_max
		)
	end

	return {
		lan_cidr = lan_cidr,
		dhcp_leases = leases,
		dhcp_capacity = host_cap,
		conntrack_count = ct_cur,
		conntrack_max = ct_max,
		mem_total_mb = mem_total_mb,
		mem_avail_mb = mem_avail_mb,
		singbox_rss_mb = sb_rss_mb,
		singbox_fds = sb_fds,
		warnings = warnings,
	}
end

-- 后台低频错峰巡检：每次最多探测 N 个距离上次巡检超期的已绑定节点
function M.patrol_step(st, max_per_run)
	st = st or S.load()
	local interval_min = tonumber(st.settings and st.settings.patrol_interval_min) or 15
	if interval_min <= 0 then return 0 end
	max_per_run = tonumber(max_per_run) or 3
	local db = N.load_db()

	-- 找出所有当前有绑定设备的真实节点
	local bound_nodes = {}
	for _, t in ipairs(st.tokens or {}) do
		if t.state == "bound" and t.node_id and t.node_id ~= "_direct" then
			bound_nodes[t.node_id] = true
		end
	end

	local now_ts = U.now()
	local due = {}
	for _, n in ipairs(db.nodes or {}) do
		if bound_nodes[n.id] then
			local last = (n.health and tonumber(n.health.checked_at)) or 0
			if (now_ts - last) >= (interval_min * 60) then
				due[#due + 1] = { id = n.id, last = last }
			end
		end
	end
	table.sort(due, function(a, b) return a.last < b.last end)

	local ran = 0
	for _, item in ipairs(due) do
		if ran >= max_per_run then break end
		M.probe_node(item.id, { check_tiktok = false })
		ran = ran + 1
	end
	return ran
end

return M
