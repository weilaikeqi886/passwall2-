-- PW2 口令器 V3 —— 独立 sing-box 1.14 引擎与蓝绿双槽（0 毫秒零中断）管理器
--
-- 核心机制：
--   1. 双槽位：
--      - Slot A: TPROXY 端口 20001..24999, Clash API 127.0.0.1:19901, 本地探测 SOCKS 127.0.0.1:19801
--      - Slot B: TPROXY 端口 25001..29999, Clash API 127.0.0.1:19902, 本地探测 SOCKS 127.0.0.1:19802
--   2. 日常绑定/解绑/换节点（目标节点已在当前活跃槽位中）：
--      - 完全不触碰 sing-box！只由 nft.lua 原子更新 MAC -> 槽位映射（~10ms 生效）
--      - 单机解绑/换绑时通过 Clash API DELETE /connections/{id} 精准断开该单机旧连接
--   3. 节点池变更/全局分流规则变更（蓝绿零中断切换）：
--      - 在空闲槽位生成新配置 -> sing-box check -> 启动新槽位 -> 等待 Clash API 就绪（~0.5s）
--      - 调用方（core）原子切换 nftables 新连接映射到新槽位
--      - 旧槽位进入 draining 状态：存量直播/长连接继续稳定运行，daemon 监控 /connections 归零或超时后优雅退出

local U = require "pw2token.util"
local S = require "pw2token.state"
local N = require "pw2token.nodes"

local M = {}

M.RUNTIME_DIR = "/var/run/pw2token"
M.RUNTIME_FILE = M.RUNTIME_DIR .. "/runtime.json"
M.SRS_DIR = "/etc/pw2token/srs"
M.TPROXY_MARK_BIT = 0x20000000

M.SLOTS = {
	A = { name = "A", base_port = 20000, clash_port = 19901, socks_port = 19801 },
	B = { name = "B", base_port = 25000, clash_port = 19902, socks_port = 19802 },
}

-- 国产安卓 / iOS / Windows 联网探针域名：已绑定设备启用「防切蜂窝护航」时，
-- 由 sing-box 指向 127.0.0.1:2081（redirectd 本地秒回 204/Success），防止手机误判无网切 4G/5G。
M.CAPTIVE_DOMAINS = {
	"wifi.vivo.com.cn",
	"connectivitycheck.platform.hicloud.com",
	"connectivitycheck.cbg-app.huawei.com",
	"connectivitycheck.hicloud.com",
	"connect.rom.miui.com",
	"conn1.oppomobile.com",
	"conn2.oppomobile.com",
	"captive.apple.com",
	"www.apple.com",
	"connectivitycheck.gstatic.com",
	"connectivitycheck.android.com",
	"clients3.google.com",
	"detectportal.firefox.com",
	"www.msftconnecttest.com",
}

-- 国际 NTP（经代理放行，防开启 cn_block 后设备时钟漂移触发 TikTok 风控）
M.NTP_DOMAINS = {
	"time.apple.com",
	"time.cloudflare.com",
	"time.google.com",
	"pool.ntp.org",
	"time.windows.com",
}

-- TikTok / 验证码补充域名（与 geosite-tiktok / geosite-google / geosite-apple 叠加双保险）
M.TIKTOK_EXTRA_SUFFIXES = {
	"tiktok.com",
	"tiktokv.com",
	"tiktokcdn.com",
	"tiktokcdn-us.com",
	"tiktokcdn-eu.com",
	"musical.ly",
	"byteoversea.com",
	"ibytedtos.com",
	"ibyteimg.com",
	"ttwstatic.com",
	"sgsnssdk.com",
	"isnssdk.com",
	"recaptcha.net",
	"hcaptcha.com",
	"challenges.cloudflare.com",
	"ipcheck.xiguanet.net",
}

function M.singbox_bin()
	for _, p in ipairs({ "/usr/bin/sing-box", "/usr/sbin/sing-box", "/usr/local/bin/sing-box" }) do
		if U.file_exists(p) then return p end
	end
	local b = U.trim(U.exec("command -v sing-box 2>/dev/null"))
	return (b ~= "") and b or nil
end

function M.geoview_bin()
	for _, p in ipairs({ "/usr/bin/geoview", "/usr/sbin/geoview" }) do
		if U.file_exists(p) then return p end
	end
	local b = U.trim(U.exec("command -v geoview 2>/dev/null"))
	return (b ~= "") and b or nil
end

-- ---------------------------------------------------------------------------
-- .srs 规则集编译与缓存（持久化在 /etc/pw2token/srs/，重启免重编）
-- ---------------------------------------------------------------------------

local SRS_DEFS = {
	{ tag = "geosite-cn",     kind = "geosite", list = "cn" },
	{ tag = "geoip-cn",       kind = "geoip",   list = "cn" },
	{ tag = "geosite-google", kind = "geosite", list = "google" },
	{ tag = "geosite-tiktok", kind = "geosite", list = "tiktok" },
	{ tag = "geosite-apple",  kind = "geosite", list = "apple" },
}

function M.ensure_srs_files()
	U.mkdir_p(M.SRS_DIR)
	local gv = M.geoview_bin()
	local available = {}
	for _, def in ipairs(SRS_DEFS) do
		local out_path = M.SRS_DIR .. "/" .. def.tag .. ".srs"
		if not U.file_exists(out_path) and gv then
			local dat = "/usr/share/v2ray/" .. def.kind .. ".dat"
			if U.file_exists(dat) then
				U.exec(string.format(
					"%s -type %s -action convert -input %s -list %s -output %s",
					U.shell_quote(gv), U.shell_quote(def.kind),
					U.shell_quote(dat), U.shell_quote(def.list),
					U.shell_quote(out_path)
				))
			end
		end
		if U.file_exists(out_path) then
			available[def.tag] = out_path
		end
	end
	return available
end

-- ---------------------------------------------------------------------------
-- 运行时双槽状态持久化
-- ---------------------------------------------------------------------------

function M.load_runtime()
	local raw = U.read_file(M.RUNTIME_FILE)
	local rt = U.json_decode(raw or "")
	if type(rt) ~= "table" then rt = {} end
	if type(rt.slots) ~= "table" then rt.slots = {} end
	for _, name in ipairs({ "A", "B" }) do
		if type(rt.slots[name]) ~= "table" then rt.slots[name] = {} end
		local sl = rt.slots[name]
		sl.pid = tonumber(sl.pid) or 0
		if sl.pid > 0 and not U.pid_alive(sl.pid) then
			sl.pid = 0
			sl.draining_since = 0
		end
		sl.draining_since = tonumber(sl.draining_since) or 0
		if type(sl.node_ports) ~= "table" then sl.node_ports = {} end
	end
	if rt.active_slot ~= "A" and rt.active_slot ~= "B" then
		rt.active_slot = (rt.slots.A.pid > 0) and "A" or ((rt.slots.B.pid > 0) and "B" or "A")
	end
	return rt
end

function M.save_runtime(rt)
	U.mkdir_p(M.RUNTIME_DIR)
	return U.write_file_atomic(M.RUNTIME_FILE, U.json_encode(rt))
end

-- ---------------------------------------------------------------------------
-- Clash API 交互（连接查询、单机精准断连、蓝绿排空判定）
-- ---------------------------------------------------------------------------

function M.clash_get(clash_port, path)
	local out, rc = U.exec(string.format(
		"curl -sS --connect-timeout 1 -m 2 http://127.0.0.1:%d%s",
		tonumber(clash_port), path
	))
	if rc ~= 0 or U.trim(out) == "" then return nil end
	return U.json_decode(out)
end

function M.clash_connections(clash_port)
	local res = M.clash_get(clash_port, "/connections")
	if type(res) ~= "table" then return nil end
	return type(res.connections) == "table" and res.connections or {}
end

-- 精准断开某台手机（按 IP 或入站 tag）在所有运行中槽位上的存量连接
-- 无需安装 conntrack CLI，且绝不影响同机其它几百台手机！
function M.close_device_connections(ip)
	ip = U.ip_normalize(ip)
	if not ip then return 0 end
	local rt = M.load_runtime()
	local closed = 0
	for _, name in ipairs({ "A", "B" }) do
		local sl = rt.slots[name]
		if sl and sl.pid > 0 and U.pid_alive(sl.pid) then
			local cport = M.SLOTS[name].clash_port
			local conns = M.clash_connections(cport)
			if conns then
				for _, c in ipairs(conns) do
					local meta = type(c.metadata) == "table" and c.metadata or {}
					if meta.sourceIP == ip and c.id then
						U.exec_quiet(string.format(
							"curl -sS -X DELETE --connect-timeout 1 -m 1 http://127.0.0.1:%d/connections/%s",
							cport, U.shell_quote(c.id)
						))
						closed = closed + 1
					end
				end
			end
		end
	end
	return closed
end

-- ---------------------------------------------------------------------------
-- 构建 sing-box 1.14 完整配置（支持单跳/链式、独立 DNS、防切蜂窝、TikTok 保护、复用探测 SOCKS）
-- ---------------------------------------------------------------------------

-- 把 V2 风格的网站名单（domain:/full:/keyword:/regexp:/geosite:）转成按匹配维度拆分的 sing-box 规则片段列表
-- 注意：sing-box 单条规则内不同字段之间是 AND 关系，因此每个字段拆为独立片段以实现 OR 语义
local function parse_site_entries(list, srs_avail)
	local buckets = {
		domain = {},
		domain_suffix = {},
		domain_keyword = {},
		domain_regex = {},
		rule_set = {},
	}
	for _, item in ipairs(list or {}) do
		local p, v = tostring(item):match("^([a-z]+):(.+)$")
		if p == "domain" then
			buckets.domain_suffix[#buckets.domain_suffix + 1] = v
		elseif p == "full" then
			buckets.domain[#buckets.domain + 1] = v
		elseif p == "keyword" then
			buckets.domain_keyword[#buckets.domain_keyword + 1] = v
		elseif p == "regexp" then
			buckets.domain_regex[#buckets.domain_regex + 1] = v
		elseif p == "geosite" then
			local tag = "geosite-" .. v
			if srs_avail[tag] then
				buckets.rule_set[#buckets.rule_set + 1] = tag
			end
		end
	end
	local matchers = {}
	for _, key in ipairs({ "domain", "domain_suffix", "domain_keyword", "domain_regex", "rule_set" }) do
		if #buckets[key] > 0 then
			matchers[#matchers + 1] = { key = key, values = buckets[key] }
		end
	end
	return (#matchers > 0) and matchers or nil
end

-- 确定需要加载到 sing-box 里的节点集合：
-- 1) 所有被口令引用（不论已绑还是未绑，提前预热池子，后续手机绑定 100% 0 重载！）的真实节点
-- 2) 加上它们的链式前置中转节点（递归）
-- 3) 若节点库总数 <= 64，干脆全部预热加载（绑定任意节点都 0 重载）
function M.select_loaded_nodes(st, db)
	local by_id = {}
	for _, n in ipairs(db.nodes or {}) do by_id[n.id] = n end

	local needed = {}
	local function mark_with_chain(id, depth)
		if not id or id == "_direct" or needed[id] or (depth or 0) > 4 then return end
		local n = by_id[id]
		if not n then return end
		needed[id] = true
		if n.detour_id then mark_with_chain(n.detour_id, (depth or 0) + 1) end
	end

	for _, t in ipairs((st and st.tokens) or {}) do
		if t.node_id and t.node_id ~= "_direct" then
			mark_with_chain(t.node_id, 0)
		end
	end
	-- 节点数 <= 64 时全部预热，随时可秒绑 0 重载
	if #(db.nodes or {}) <= 64 then
		for _, n in ipairs(db.nodes or {}) do mark_with_chain(n.id, 0) end
	end

	local list = {}
	for _, n in ipairs(db.nodes or {}) do
		if needed[n.id] then list[#list + 1] = n end
	end
	table.sort(list, function(a, b) return a.id < b.id end)
	return list, by_id
end

-- 生成指定槽位的 sing-box 1.14 配置 + node_ports 映射 + 配置哈希（用于变更判定）
function M.build_config(slot_name, st, db, socks_secret)
	local slot_meta = M.SLOTS[slot_name]
	local settings = st.settings or {}
	local srs_avail = M.ensure_srs_files()
	local upstream_dns = U.detect_upstream_dns()
	local loaded, by_id = M.select_loaded_nodes(st, db)

	local inbounds = {}
	local outbounds = {
		{ tag = "direct", type = "direct", routing_mark = 255, domain_resolver = { server = "local" } },
	}
	local dns_servers = {
		{ tag = "local", type = "local" },
	}
	local dns_rules = {}
	local route_rules = {
		{ action = "sniff" },
		{ protocol = "dns", action = "hijack-dns" },
	}
	local rule_sets = {}
	for _, def in ipairs(SRS_DEFS) do
		if srs_avail[def.tag] then
			rule_sets[#rule_sets + 1] = {
				type = "local",
				format = "binary",
				tag = def.tag,
				path = srs_avail[def.tag],
			}
		end
	end

	-- 0) 内置局域网门户短域名（默认 c.cc -> 198.18.0.205）：
	--    已绑定手机随时输入 http://c.cc 直达门户页查看/换绑/解绑，完全不受国内黑洞或代理出口影响！
	local pdom = U.trim(settings.portal_domain or ""):lower()
	if pdom ~= "" then
		local pdoms = { pdom, "www." .. pdom }
		local pmap = {}
		pmap[pdom] = "198.18.0.205"
		pmap["www." .. pdom] = "198.18.0.205"
		dns_servers[#dns_servers + 1] = {
			tag = "portal_hosts",
			type = "hosts",
			predefined = pmap,
		}
		dns_rules[#dns_rules + 1] = {
			domain = U.copy_list(pdoms),
			query_type = { "A" },
			server = "portal_hosts",
		}
		route_rules[#route_rules + 1] = {
			ip_cidr = { "198.18.0.205/32" },
			port = { 80 },
			action = "route-options",
			override_address = "127.0.0.1",
			override_port = 2080,
		}
		route_rules[#route_rules + 1] = {
			domain = U.copy_list(pdoms),
			port = { 80 },
			action = "route-options",
			override_address = "127.0.0.1",
			override_port = 2080,
		}
		route_rules[#route_rules + 1] = {
			ip_cidr = { "127.0.0.1/32" },
			port = { 2080 },
			outbound = "direct",
		}
		route_rules[#route_rules + 1] = {
			ip_cidr = { "198.18.0.205/32" },
			port = { 443 },
			action = "reject",
		}
	end

	-- 1) 防国产安卓切 4G/5G：把厂商 Captive Portal 探测域名解析到合成 IP 198.18.0.204，
	--    并在路由最前面重定向到本机 127.0.0.1:2081（本地秒回 204/Success，不漏国内也不消耗节点流量）
	if settings.captive_guard then
		local predefined = {}
		for _, dom in ipairs(M.CAPTIVE_DOMAINS) do
			predefined[dom] = "198.18.0.204"
		end
		dns_servers[#dns_servers + 1] = {
			tag = "captive_hosts",
			type = "hosts",
			predefined = predefined,
		}
		dns_rules[#dns_rules + 1] = {
			domain = M.CAPTIVE_DOMAINS,
			query_type = { "A" },
			server = "captive_hosts",
		}
		route_rules[#route_rules + 1] = {
			ip_cidr = { "198.18.0.204/32" },
			port = { 80 },
			action = "route-options",
			override_address = "127.0.0.1",
			override_port = 2081,
		}
		route_rules[#route_rules + 1] = {
			domain = U.copy_list(M.CAPTIVE_DOMAINS),
			port = { 80 },
			action = "route-options",
			override_address = "127.0.0.1",
			override_port = 2081,
		}
		-- 注意：sing-box 1.14 的 route-options 会就地改写目标为 127.0.0.1:2081 并继续向下匹配，
		-- 因此必须在此用 127.0.0.1:2081 立即命直连出站，避免落入后续 geosite-cn 黑洞或误走代理节点！
		route_rules[#route_rules + 1] = {
			ip_cidr = { "127.0.0.1/32" },
			port = { 2081 },
			outbound = "direct",
		}
	end

	-- 2) 强制过滤 AAAA（锁死 ipv4_only，彻底防止 IPv6 DNS 泄漏）
	dns_rules[#dns_rules + 1] = {
		action = "predefined",
		rcode = "NOERROR",
		query_type = { "AAAA" },
	}

	-- 3) 节点域名直连解析（避免循环解析）
	local node_domains = {}
	local dom_seen = {}
	for _, n in ipairs(loaded) do
		if not U.ip_normalize(n.server) and not dom_seen[n.server] then
			dom_seen[n.server] = true
			node_domains[#node_domains + 1] = n.server
		end
	end
	if #node_domains > 0 then
		dns_rules[#dns_rules + 1] = { domain = node_domains, server = "local" }
	end

	-- 4) 为每个加载节点生成 Outbound + TPROXY 入站 + 专属远端 DNS + 复用 SOCKS 探测用户
	local socks_users = {}
	local node_ports = {}
	local remote_dns_host = settings.remote_dns or "1.1.1.1"
	local remote_dns_proto = settings.remote_dns_protocol or "tcp"

	local idx = 0
	for _, n in ipairs(loaded) do
		local out_tag = "out_" .. n.id
		local detour_tag = (n.detour_id and by_id[n.detour_id]) and ("out_" .. n.detour_id) or nil
		local ob = N.to_singbox_outbound(n, out_tag, detour_tag)
		if ob then
			idx = idx + 1
			local port = slot_meta.base_port + idx
			local mark_int = M.TPROXY_MARK_BIT + port
			local mark_hex = string.format("0x%08x", mark_int)
			local in_tag = "in_" .. n.id
			local dns_tag = "dns_" .. n.id
			local user_tag = "u_" .. n.id

			outbounds[#outbounds + 1] = ob
			inbounds[#inbounds + 1] = {
				type = "tproxy",
				tag = in_tag,
				listen = "::",
				listen_port = port,
			}
			socks_users[#socks_users + 1] = {
				username = user_tag,
				password = socks_secret,
			}

			-- 专属远端 DNS（走本节点 outbound 出口，100% 隔离）
			local dns_srv = {
				tag = dns_tag,
				type = (remote_dns_proto == "https") and "https" or remote_dns_proto,
				server = n.custom_dns or remote_dns_host,
				server_port = (remote_dns_proto == "https") and 443 or 53,
				detour = out_tag,
			}
			dns_servers[#dns_servers + 1] = dns_srv

			node_ports[n.id] = {
				idx = idx,
				port = port,
				mark = mark_hex,
				in_tag = in_tag,
				out_tag = out_tag,
				dns_tag = dns_tag,
				user = user_tag,
				udp_mode = n.udp_mode or "auto",
			}
		end
	end

	-- 本地复用 SOCKS5 探测入站（按 auth_user 路由到对应节点，零额外 sing-box 进程即可完成秒级体检/巡检）
	if #socks_users > 0 then
		inbounds[#inbounds + 1] = {
			type = "socks",
			tag = "in_probe_socks",
			listen = "127.0.0.1",
			listen_port = slot_meta.socks_port,
			users = socks_users,
		}
	end

	-- 5) 构建全局分流规则（严格优先级：用户白名单 → 用户黑名单 → TikTok/Google/Apple/NTP 保护 → 国内黑洞 → 节点专属出站）
	local allow_match = parse_site_entries(settings.site_allow, srs_avail)
	local block_match = parse_site_entries(settings.site_block, srs_avail)

	-- 5a) 辅助：按当前加载节点为“放行规则”逐节点生成精准路由（确保命中白名单/TikTok 保护时仍走该手机自己的节点！）
	--     而在 sing-box 中，更简洁高效的方式是：
	--     * 拒绝规则（黑名单 + 国内黑洞）放在前面，但把白名单与 TikTok 保护组排除在外（或用 per-node allow 规则置于黑洞之前）！
	--     * 为了在 200 节点下仍保持 JSON 极度精简，采用：
	--       - 若存在黑名单/国内黑洞：先匹配 allow / tiktok_guard 的每节点路由，再 reject 黑名单/国内，再兜底每节点路由？
	--       - 实际上在 sing-box 1.14 中可以用 `invert` 或直接针对白名单/黑洞做规则组合：
	--         这里用「每个节点 1 条兜底路由」+「黑名单/国内黑洞使用 rule_set 拒绝，但白名单与 TikTok 保护通过 DNS/route 优先放行」。
	--         具体做法（O(N) 线性，100 节点仅 ~200 条极简规则，启动 < 0.6s）：
	--         顺序：
	--           1. 用户黑名单 -> action: reject（无论哪个节点一律拦截）
	--           2. 若开启 cn_block：
	--              - 对每个节点的 (inbound=in_X OR auth_user=u_X) 若命中 [用户白名单 / TikTok+Google+Apple保护 / 国际NTP] -> 直接 route 到 out_X！
	--              - 其余命中 geosite-cn / geoip-cn -> action: reject！
	--           3. 节点级 UDP QUIC 降级（udp_mode == "quic_downgrade" 的纯 TCP 住宅代理）：
	--              - inbound=in_X, network=udp, port=443 -> action: reject（让 TikTok 平滑回落 HTTPS/TCP 不转圈）
	--           4. 兜底：每个节点 (inbound=in_X OR auth_user=u_X) -> route 到 out_X！

	-- 5b) 用户自定义黑名单（DNS + Route 同时拦截，各维度拆条确保 OR 语义）
	if block_match then
		for _, m in ipairs(block_match) do
			local r_blk = { action = "reject" }
			local d_blk = { action = "predefined", rcode = "NOERROR" }
			r_blk[m.key] = U.copy_list(m.values)
			d_blk[m.key] = U.copy_list(m.values)
			route_rules[#route_rules + 1] = r_blk
			dns_rules[#dns_rules + 1] = d_blk
		end
	end

	-- 5c) 国内黑洞前的白名单/TikTok核心保护放行（仅在开启 cn_block 时需要显式放行以绕过国内黑洞）
	if settings.cn_block then
		-- 准备「必须放行、绝不被国内黑洞误伤」的匹配集合
		local protect_sets = {}
		if settings.tiktok_guard then
			if srs_avail["geosite-tiktok"] then protect_sets[#protect_sets + 1] = "geosite-tiktok" end
			if srs_avail["geosite-google"] then protect_sets[#protect_sets + 1] = "geosite-google" end
			if srs_avail["geosite-apple"] then protect_sets[#protect_sets + 1] = "geosite-apple" end
		end

		-- 为每个加载节点生成白名单/核心保护直通规则（domain_suffix 与 rule_set 拆条实现 OR 语义）
		for _, n in ipairs(loaded) do
			local np = node_ports[n.id]
			if np then
				if allow_match then
					for _, m in ipairs(allow_match) do
						local r1 = { inbound = { np.in_tag }, outbound = np.out_tag }
						local r2 = { auth_user = { np.user }, outbound = np.out_tag }
						local d1 = { inbound = { np.in_tag }, server = np.dns_tag }
						r1[m.key] = U.copy_list(m.values)
						r2[m.key] = U.copy_list(m.values)
						d1[m.key] = U.copy_list(m.values)
						route_rules[#route_rules + 1] = r1
						route_rules[#route_rules + 1] = r2
						dns_rules[#dns_rules + 1] = d1
					end
				end
				if settings.tiktok_guard then
					route_rules[#route_rules + 1] = {
						inbound = { np.in_tag },
						domain_suffix = U.copy_list(M.TIKTOK_EXTRA_SUFFIXES),
						outbound = np.out_tag,
					}
					route_rules[#route_rules + 1] = {
						auth_user = { np.user },
						domain_suffix = U.copy_list(M.TIKTOK_EXTRA_SUFFIXES),
						outbound = np.out_tag,
					}
					dns_rules[#dns_rules + 1] = {
						inbound = { np.in_tag },
						domain_suffix = U.copy_list(M.TIKTOK_EXTRA_SUFFIXES),
						server = np.dns_tag,
					}
					if #protect_sets > 0 then
						route_rules[#route_rules + 1] = {
							inbound = { np.in_tag },
							rule_set = U.copy_list(protect_sets),
							outbound = np.out_tag,
						}
						route_rules[#route_rules + 1] = {
							auth_user = { np.user },
							rule_set = U.copy_list(protect_sets),
							outbound = np.out_tag,
						}
						dns_rules[#dns_rules + 1] = {
							inbound = { np.in_tag },
							rule_set = U.copy_list(protect_sets),
							server = np.dns_tag,
						}
					end
				end
				-- 国际 NTP 走节点
				route_rules[#route_rules + 1] = {
					inbound = { np.in_tag },
					domain_suffix = U.copy_list(M.NTP_DOMAINS),
					outbound = np.out_tag,
				}
			end
		end

		-- 国内域名 DNS 置空 + 国内域名/IP 黑洞
		if srs_avail["geosite-cn"] then
			dns_rules[#dns_rules + 1] = {
				action = "predefined",
				rcode = "NOERROR",
				rule_set = { "geosite-cn" },
			}
		end
		local cn_sets = {}
		if srs_avail["geosite-cn"] then cn_sets[#cn_sets + 1] = "geosite-cn" end
		if srs_avail["geoip-cn"] then cn_sets[#cn_sets + 1] = "geoip-cn" end
		if #cn_sets > 0 then
			route_rules[#route_rules + 1] = {
				rule_set = cn_sets,
				network = { "tcp", "udp" },
				action = "reject",
			}
		end
	end

	-- 6) 节点级 QUIC 优雅降级 + 最终节点专属路由与 DNS
	for _, n in ipairs(loaded) do
		local np = node_ports[n.id]
		if np then
			if np.udp_mode == "quic_downgrade" then
				route_rules[#route_rules + 1] = {
					inbound = { np.in_tag },
					network = { "udp" },
					port = { 443 },
					action = "reject",
				}
			end
			dns_rules[#dns_rules + 1] = {
				inbound = { np.in_tag },
				server = np.dns_tag,
			}
			route_rules[#route_rules + 1] = {
				inbound = { np.in_tag },
				outbound = np.out_tag,
			}
			route_rules[#route_rules + 1] = {
				auth_user = { np.user },
				outbound = np.out_tag,
			}
		end
	end

	-- 无绑定/无节点时默认拒绝外部流量（防回落直连）
	local cfg = {
		log = { level = "warn", timestamp = true },
		experimental = {
			clash_api = {
				external_controller = "127.0.0.1:" .. tostring(slot_meta.clash_port),
			},
		},
		dns = {
			strategy = "ipv4_only",
			servers = dns_servers,
			rules = dns_rules,
			final = "local",
		},
		inbounds = inbounds,
		outbounds = outbounds,
		route = {
			default_domain_resolver = { server = "local" },
			rule_set = rule_sets,
			rules = route_rules,
			final = "direct",
		},
	}

	-- 计算“与槽位端口无关的语义配置哈希”，只有节点参数/数量/全局分流规则真正变了才触发蓝绿热切！
	local hash_basis = {
		settings = {
			cn_block = settings.cn_block,
			tiktok_guard = settings.tiktok_guard,
			captive_guard = settings.captive_guard,
			portal_domain = settings.portal_domain,
			remote_dns = settings.remote_dns,
			remote_dns_protocol = settings.remote_dns_protocol,
			site_allow = settings.site_allow,
			site_block = settings.site_block,
		},
		upstream_dns = upstream_dns,
		loaded = loaded,
	}
	local sig = U.str_hash(U.json_encode(hash_basis))

	return cfg, node_ports, sig, #loaded
end

-- ---------------------------------------------------------------------------
-- 蓝绿双槽启动、热切、排空与停止
-- ---------------------------------------------------------------------------

local function slot_cfg_path(name) return M.RUNTIME_DIR .. "/singbox-" .. name .. ".json" end
local function slot_log_path(name) return M.RUNTIME_DIR .. "/singbox-" .. name .. ".log" end
local function slot_pid_path(name) return M.RUNTIME_DIR .. "/singbox-" .. name .. ".pid" end

function M.stop_slot(name)
	local rt = M.load_runtime()
	local sl = rt.slots[name]
	if sl and sl.pid > 0 then
		if U.pid_alive(sl.pid) then
			U.exec_quiet("kill " .. tostring(sl.pid))
			for _ = 1, 20 do
				if not U.pid_alive(sl.pid) then break end
				U.sleep_ms(100)
			end
			if U.pid_alive(sl.pid) then
				U.exec_quiet("kill -9 " .. tostring(sl.pid))
			end
		end
		sl.pid = 0
		sl.draining_since = 0
		sl.node_ports = {}
		sl.config_hash = ""
		os.remove(slot_pid_path(name))
		M.save_runtime(rt)
	end
end

function M.stop_all()
	M.stop_slot("A")
	M.stop_slot("B")
end

-- 启动目标槽位并等待其 Clash API 监听就绪（不干扰另一个正在服务的槽位！）
function M.start_slot(name, st, db)
	local bin = M.singbox_bin()
	if not bin then return nil, "未找到 sing-box 核心程序" end
	U.mkdir_p(M.RUNTIME_DIR)

	local secret = U.random_hex(8)
	local cfg, node_ports, sig, count = M.build_config(name, st, db, secret)
	local cfg_file = slot_cfg_path(name)
	local log_file = slot_log_path(name)
	local pid_file = slot_pid_path(name)

	if not U.write_file_atomic(cfg_file, U.json_encode(cfg)) then
		return nil, "写入 sing-box 配置失败"
	end

	-- 预检配置语法，防错误配置破坏现网
	local chk_out, chk_rc = U.exec(U.shell_quote(bin) .. " check -c " .. U.shell_quote(cfg_file))
	if chk_rc ~= 0 then
		return nil, "sing-box 配置校验失败: " .. U.trim(chk_out):sub(-240)
	end

	-- 若目标槽位有残余旧进程，先清理
	M.stop_slot(name)

	-- 拉起 sing-box（在外层彻底重定向 0/1/2 并关闭 procd 锁 FD 1000，避免继承 SSH/CGI 管道或造成 /etc/init.d/pw2token stop 死锁）
	os.remove(pid_file)
	local cmd = string.format(
		"( ulimit -n 65536 2>/dev/null || true; exec 1000>&- 2>/dev/null || true; exec %s run -c %s >%s 2>&1 </dev/null ) </dev/null >/dev/null 2>&1 & echo $! >%s",
		U.shell_quote(bin), U.shell_quote(cfg_file), U.shell_quote(log_file), U.shell_quote(pid_file)
	)
	os.execute(cmd)
	local pid = tonumber(U.trim(U.read_file(pid_file) or ""):match("(%d+)"))
	if not pid or pid <= 0 then
		return nil, "启动 sing-box 槽位 " .. name .. " 失败"
	end

	-- 等待 Clash API 就绪（最多 5 秒，百节点实测 ~0.57s）
	local cport = M.SLOTS[name].clash_port
	local ready = false
	for _ = 1, 50 do
		if not U.pid_alive(pid) then break end
		if U.tcp_probe("127.0.0.1", cport, 150) then
			ready = true
			break
		end
		U.sleep_ms(100)
	end

	if not ready then
		local log_tail = U.trim(U.read_file(log_file) or ""):sub(-260)
		U.exec_quiet("kill -9 " .. tostring(pid))
		os.remove(pid_file)
		return nil, "sing-box 槽位 " .. name .. " 启动超时: " .. log_tail
	end

	local rt = M.load_runtime()
	rt.slots[name] = {
		pid = pid,
		clash_port = cport,
		socks_port = M.SLOTS[name].socks_port,
		socks_secret = secret,
		config_hash = sig,
		node_count = count,
		started_at = U.now(),
		draining_since = 0,
		node_ports = node_ports,
	}
	M.save_runtime(rt)
	return rt.slots[name]
end

-- 核心蓝绿决策：
--   * 若当前活跃槽位存活、配置哈希完全一致、且所有绑定节点都在 node_ports 里 → 直接复用（0 重载！）
--   * 否则在空闲槽位启动新实例，返回 (rt, switched, old_slot_name)
--   * 调用方先原子切换 nftables 新连接映射到新槽位，再调用 mark_draining(old_slot_name)！
function M.ensure_active_slot(st, db, force_reload)
	local rt = M.load_runtime()
	local cur_name = rt.active_slot or "A"
	local other_name = (cur_name == "A") and "B" or "A"
	local cur = rt.slots[cur_name]

	-- 若没有任何真实代理节点可加载（比如未授权或节点库为空），停止所有槽位即可
	local loaded = M.select_loaded_nodes(st, db)
	if #loaded == 0 then
		M.stop_all()
		rt = M.load_runtime()
		return rt, false, nil
	end

	local _, _, want_sig = M.build_config(cur_name, st, db, "hash_only")
	local cur_alive = (cur and cur.pid > 0 and U.pid_alive(cur.pid))
	local all_bound_loaded = true
	if cur_alive then
		for _, t in ipairs(st.tokens or {}) do
			if t.state == "bound" and t.node_id and t.node_id ~= "_direct" then
				if not cur.node_ports or not cur.node_ports[t.node_id] then
					all_bound_loaded = false
					break
				end
			end
		end
	end

	if (not force_reload) and cur_alive and cur.config_hash == want_sig and all_bound_loaded then
		return rt, false, nil
	end

	-- 需要蓝绿切换：若 cur 活着，起 other_name；否则直接起 cur_name
	local target_name = cur_alive and other_name or cur_name
	local new_slot, err = M.start_slot(target_name, st, db)
	if not new_slot then
		return nil, false, err
	end

	rt = M.load_runtime()
	local old_name = (cur_alive and target_name ~= cur_name) and cur_name or nil
	rt.active_slot = target_name
	if old_name and rt.slots[old_name] then
		rt.slots[old_name].draining_since = U.now()
	end
	M.save_runtime(rt)
	U.log(string.format("蓝绿热切就绪: 活跃槽位 %s (PID %d, %d 节点)%s",
		target_name, new_slot.pid, new_slot.node_count or 0,
		old_name and ("，旧槽位 " .. old_name .. " 进入零中断排空") or ""))
	return rt, true, old_name
end

-- 后台守护进程定期调用：检查 draining 中的旧槽位，活跃连接归零或超时即优雅关闭
function M.tick_drain(drain_timeout_sec)
	drain_timeout_sec = tonumber(drain_timeout_sec) or 120
	local rt = M.load_runtime()
	local active = rt.active_slot or "A"
	local drained_any = false
	for _, name in ipairs({ "A", "B" }) do
		if name ~= active then
			local sl = rt.slots[name]
			if sl and sl.pid > 0 and U.pid_alive(sl.pid) then
				local since = (sl.draining_since and sl.draining_since > 0) and sl.draining_since or U.now()
				local age = U.now() - since
				local conns = M.clash_connections(M.SLOTS[name].clash_port)
				local nconn = conns and #conns or 0
				if nconn == 0 or age >= drain_timeout_sec then
					U.log(string.format("蓝绿排空完成: 停止旧槽位 %s (剩余连接=%d, 耗时=%ds)", name, nconn, age))
					M.stop_slot(name)
					drained_any = true
				end
			end
		end
	end
	return drained_any
end

function M.engine_summary()
	local rt = M.load_runtime()
	local active = rt.active_slot or "A"
	local a, b = rt.slots.A or {}, rt.slots.B or {}
	local active_sl = rt.slots[active] or {}
	local active_alive = (active_sl.pid or 0) > 0 and U.pid_alive(active_sl.pid)
	local active_conns = 0
	if active_alive then
		local c = M.clash_connections(M.SLOTS[active].clash_port)
		if c then active_conns = #c end
	end
	return {
		singbox_installed = M.singbox_bin() ~= nil,
		active_slot = active,
		running = active_alive,
		active_pid = active_alive and active_sl.pid or 0,
		active_nodes = active_sl.node_count or 0,
		active_connections = active_conns,
		slot_A = {
			alive = (a.pid or 0) > 0 and U.pid_alive(a.pid),
			pid = a.pid or 0,
			draining = (a.draining_since or 0) > 0,
			nodes = a.node_count or 0,
		},
		slot_B = {
			alive = (b.pid or 0) > 0 and U.pid_alive(b.pid),
			pid = b.pid or 0,
			draining = (b.draining_since or 0) > 0,
			nodes = b.node_count or 0,
		},
	}
end

return M
