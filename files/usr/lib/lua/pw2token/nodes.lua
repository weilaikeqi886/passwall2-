-- PW2 口令器 V3 —— 独立节点库、订阅解析、批量住宅落地导入、原生链式组装与 PassWall2 一键迁移
-- 支持协议：hysteria2 / vless / vmess / trojan / shadowsocks / socks5 / http
-- 依赖：仅标准 Lua 5.1 + luci.jsonc + 可选 lyaml（Clash YAML 订阅原生解析）

local U = require "pw2token.util"
local S = require "pw2token.state"

local lyaml_ok, lyaml = pcall(require, "lyaml")

local M = {}

local function default_db()
	return {
		version = 3,
		nodes = {},
		subscriptions = {},
	}
end

local function normalize_node(n)
	if type(n) ~= "table" then return nil end
	n.id = U.trim(n.id or "")
	if n.id == "" then n.id = "n" .. U.random_hex(4) end
	n.name = U.trim(n.name or n.id)
	n.protocol = U.trim(tostring(n.protocol or "")):lower()
	if n.protocol == "hy2" then n.protocol = "hysteria2" end
	if n.protocol == "ss" then n.protocol = "shadowsocks" end
	if n.protocol == "socks5" then n.protocol = "socks" end
	n.server = U.trim(tostring(n.server or ""))
	n.port = tonumber(n.port) or 0
	n.group = U.trim(tostring(n.group or "默认分组"))
	if n.group == "" then n.group = "默认分组" end
	-- 一节点多机限额：0 = 不限（保留一节点多机能力）；1 = 一机一IP独占；N = 最多 N 台
	n.max_devices = math.max(0, math.floor(tonumber(n.max_devices) or 0))
	-- 链式前置中转节点 ID（可选）
	n.detour_id = U.trim(tostring(n.detour_id or ""))
	if n.detour_id == "" or n.detour_id == n.id then n.detour_id = nil end
	-- UDP 策略：auto | enable | quic_downgrade（纯 TCP 住宅代理仅降级 UDP 443）
	local um = U.trim(tostring(n.udp_mode or "auto")):lower()
	if um ~= "auto" and um ~= "enable" and um ~= "quic_downgrade" then um = "auto" end
	n.udp_mode = um
	-- 节点级自定义远端 DNS（空则继承全局）
	local cdns = U.trim(tostring(n.custom_dns or ""))
	n.custom_dns = (cdns ~= "") and cdns or nil
	-- 节点健康与基准落地 IP（后台巡检与防漂移）
	if type(n.health) ~= "table" then n.health = {} end
	if type(n.params) ~= "table" then n.params = {} end
	n.sub_id = (n.sub_id and U.trim(n.sub_id) ~= "") and U.trim(n.sub_id) or nil
	n.updated_at = tonumber(n.updated_at) or U.now()
	return n
end

function M.load_db()
	local raw = U.read_file(S.NODES_FILE)
	local db = U.json_decode(raw or "")
	if type(db) ~= "table" then db = default_db() end
	if type(db.nodes) ~= "table" then db.nodes = {} end
	if type(db.subscriptions) ~= "table" then db.subscriptions = {} end
	local clean = {}
	for _, n in ipairs(db.nodes) do
		local cn = normalize_node(n)
		if cn and cn.server ~= "" and cn.port > 0 then
			clean[#clean + 1] = cn
		end
	end
	db.nodes = clean
	db.version = 3
	return db
end

function M.save_db(db)
	U.mkdir_p(S.DIR)
	db.version = 3
	return U.write_file_atomic(S.NODES_FILE, U.json_encode(db))
end

function M.find_node(db, id)
	if not db or not id then return nil end
	for _, n in ipairs(db.nodes or {}) do
		if n.id == id then return n end
	end
	return nil
end

function M.list_nodes(include_direct)
	local db = M.load_db()
	local out = {}
	if include_direct ~= false then
		out[#out + 1] = {
			id = "_direct",
			name = "直连（不经过代理节点）",
			protocol = "_direct",
			server = "",
			port = 0,
			group = "系统",
			max_devices = 0,
			direct = true,
			special = true,
			health = {},
		}
	end
	local name_by_id = {}
	for _, n in ipairs(db.nodes) do name_by_id[n.id] = n.name end
	for _, n in ipairs(db.nodes) do
		out[#out + 1] = {
			id = n.id,
			name = n.name,
			protocol = n.protocol,
			server = n.server,
			port = n.port,
			address = n.server, -- 兼容旧字段名
			group = n.group,
			max_devices = n.max_devices or 0,
			detour_id = n.detour_id or "",
			detour_name = n.detour_id and (name_by_id[n.detour_id] or n.detour_id) or "",
			udp_mode = n.udp_mode or "auto",
			custom_dns = n.custom_dns or "",
			sub_id = n.sub_id or "",
			health = n.health or {},
			updated_at = n.updated_at or 0,
			direct = false,
			special = false,
		}
	end
	return out, db
end

-- ---------------------------------------------------------------------------
-- 分享链接 / 批量静态住宅代理行解析器
-- ---------------------------------------------------------------------------

local function split_host_port(hp)
	hp = U.trim(hp or "")
	-- IPv6 [::1]:443
	local h6, p6 = hp:match("^%[([^%]]+)%]:(%d+)$")
	if h6 then return h6, tonumber(p6) end
	local h, p = hp:match("^([^:]+):(%d+)$")
	if h then return h, tonumber(p) end
	return nil, nil
end

local function parse_hysteria2(uri, group)
	local body = uri:gsub("^hysteria2://", ""):gsub("^hy2://", "")
	local main, frag = body:match("^([^#]+)#?(.*)$")
	local name = U.trim(U.url_decode(frag or ""))
	local base, qs = (main or body):match("^([^%?]+)%??(.*)$")
	local auth, hostport = (base or ""):match("^([^@]+)@(.+)$")
	if not hostport then return nil, "hysteria2 缺少认证信息" end
	hostport = hostport:gsub("/.*$", "")
	local server, port = split_host_port(hostport)
	if not server or not port then return nil, "hysteria2 地址/端口无效" end
	local q = U.parse_query(qs)
	local params = {
		password = U.url_decode(auth),
		sni = q.sni or q.peer or server,
		insecure = (q.insecure == "1" or q.insecure == "true" or q.allowInsecure == "1"),
		obfs = q.obfs or "",
		obfs_password = q["obfs-password"] or q.obfs_password or "",
		up_mbps = tonumber(q.upmbps or q.up) or 0,
		down_mbps = tonumber(q.downmbps or q.down) or 0,
	}
	if name == "" then name = "HY2-" .. server .. ":" .. port end
	return normalize_node({
		name = name, protocol = "hysteria2", server = server, port = port,
		group = group, params = params,
	})
end

local function parse_vless(uri, group)
	local body = uri:gsub("^vless://", "")
	local main, frag = body:match("^([^#]+)#?(.*)$")
	local name = U.trim(U.url_decode(frag or ""))
	local base, qs = (main or body):match("^([^%?]+)%??(.*)$")
	local uuid, hostport = (base or ""):match("^([^@]+)@(.+)$")
	if not hostport then return nil, "vless 缺少 UUID" end
	hostport = hostport:gsub("/.*$", "")
	local server, port = split_host_port(hostport)
	if not server or not port then return nil, "vless 地址/端口无效" end
	local q = U.parse_query(qs)
	local sec = (q.security or "none"):lower()
	local params = {
		uuid = U.url_decode(uuid),
		flow = q.flow or "",
		security = sec,
		sni = q.sni or q.host or server,
		fp = q.fp or "chrome",
		pbk = q.pbk or "",
		sid = q.sid or "",
		insecure = (q.allowInsecure == "1" or q.insecure == "1"),
		network = (q.type or "tcp"):lower(),
		path = q.path or "/",
		host = q.host or "",
		service_name = q.serviceName or q.service_name or "",
		alpn = q.alpn or "",
	}
	if name == "" then name = "VLESS-" .. server .. ":" .. port end
	return normalize_node({
		name = name, protocol = "vless", server = server, port = port,
		group = group, params = params,
	})
end

local function parse_trojan(uri, group)
	local body = uri:gsub("^trojan://", "")
	local main, frag = body:match("^([^#]+)#?(.*)$")
	local name = U.trim(U.url_decode(frag or ""))
	local base, qs = (main or body):match("^([^%?]+)%??(.*)$")
	local pass, hostport = (base or ""):match("^([^@]+)@(.+)$")
	if not hostport then return nil, "trojan 缺少密码" end
	hostport = hostport:gsub("/.*$", "")
	local server, port = split_host_port(hostport)
	if not server or not port then return nil, "trojan 地址/端口无效" end
	local q = U.parse_query(qs)
	local params = {
		password = U.url_decode(pass),
		sni = q.sni or q.peer or server,
		insecure = (q.allowInsecure == "1" or q.insecure == "1"),
		fp = q.fp or "",
		network = (q.type or "tcp"):lower(),
		path = q.path or "/",
		host = q.host or "",
		service_name = q.serviceName or "",
	}
	if name == "" then name = "Trojan-" .. server .. ":" .. port end
	return normalize_node({
		name = name, protocol = "trojan", server = server, port = port,
		group = group, params = params,
	})
end

local function parse_vmess(uri, group)
	local raw = uri:gsub("^vmess://", "")
	local dec = U.b64_decode(raw)
	if not dec then return nil, "vmess Base64 解码失败" end
	local j = U.json_decode(dec)
	if type(j) ~= "table" or not j.add or not j.port then return nil, "vmess JSON 无效" end
	local server, port = U.trim(j.add), tonumber(j.port)
	if server == "" or not port or port <= 0 then return nil, "vmess 地址/端口无效" end
	local params = {
		uuid = tostring(j.id or ""),
		alter_id = tonumber(j.aid) or 0,
		security = (j.scy and j.scy ~= "") and j.scy or "auto",
		tls = (j.tls == "tls" or j.tls == true),
		sni = (j.sni and j.sni ~= "") and j.sni or (j.host ~= "" and j.host or server),
		insecure = (j.skip_cert_verify == true or j.allowInsecure == "1"),
		network = tostring(j.net or "tcp"):lower(),
		path = tostring(j.path or "/"),
		host = tostring(j.host or ""),
		service_name = tostring(j.path or ""),
	}
	local name = U.trim(j.ps or ("VMess-" .. server .. ":" .. port))
	return normalize_node({
		name = name, protocol = "vmess", server = server, port = port,
		group = group, params = params,
	})
end

local function parse_ss(uri, group)
	local body = uri:gsub("^ss://", "")
	local main, frag = body:match("^([^#]+)#?(.*)$")
	local name = U.trim(U.url_decode(frag or ""))
	local base = (main or body):gsub("%?.*$", "")
	local method, password, server, port
	if base:find("@", 1, true) then
		local userinfo, hostport = base:match("^([^@]+)@(.+)$")
		local dec = U.b64_decode(userinfo)
		if dec and dec:find(":", 1, true) then
			method, password = dec:match("^([^:]+):(.*)$")
		else
			method, password = U.url_decode(userinfo):match("^([^:]+):(.*)$")
		end
		server, port = split_host_port(hostport:gsub("/.*$", ""))
	else
		local dec = U.b64_decode(base)
		if dec then
			local userinfo, hostport = dec:match("^([^@]+)@(.+)$")
			if userinfo and hostport then
				method, password = userinfo:match("^([^:]+):(.*)$")
				server, port = split_host_port(hostport)
			end
		end
	end
	if not server or not port or not method then return nil, "ss 链接格式无效" end
	if name == "" then name = "SS-" .. server .. ":" .. port end
	return normalize_node({
		name = name, protocol = "shadowsocks", server = server, port = port,
		group = group, params = { method = method, password = password or "" },
	})
end

local function parse_socks_or_http(uri, group, proto)
	local body = uri:gsub("^[a-z0-9]+://", "")
	local main, frag = body:match("^([^#]+)#?(.*)$")
	local name = U.trim(U.url_decode(frag or ""))
	local base = (main or body):gsub("/.*$", "")
	local user, pass, hostport = "", "", base
	if base:find("@", 1, true) then
		local auth, hp = base:match("^([^@]+)@(.+)$")
		hostport = hp
		local u, p = auth:match("^([^:]*):(.*)$")
		if u then
			user, pass = U.url_decode(u), U.url_decode(p)
		else
			local dec = U.b64_decode(auth)
			if dec and dec:find(":", 1, true) then
				user, pass = dec:match("^([^:]*):(.*)$")
			else
				user = U.url_decode(auth)
			end
		end
	end
	local server, port = split_host_port(hostport)
	if not server or not port then return nil, proto .. " 地址/端口无效" end
	if name == "" then name = proto:upper() .. "-" .. server .. ":" .. port end
	return normalize_node({
		name = name,
		protocol = (proto == "https") and "http" or proto,
		server = server,
		port = port,
		group = group,
		params = {
			username = user,
			password = pass,
			tls = (proto == "https"),
		},
	})
end

-- 解析单行文本：支持所有主流分享 URI + 住宅代理裸格式（ip:port:user:pass / ip:port / user:pass@ip:port）
function M.parse_line(line, group)
	line = U.trim(line or "")
	if line == "" or line:sub(1, 1) == "#" then return nil end
	local low = line:lower()
	if low:sub(1, 12) == "hysteria2://" or low:sub(1, 6) == "hy2://" then
		return parse_hysteria2(line, group)
	elseif low:sub(1, 8) == "vless://" then
		return parse_vless(line, group)
	elseif low:sub(1, 9) == "trojan://" then
		return parse_trojan(line, group)
	elseif low:sub(1, 8) == "vmess://" then
		return parse_vmess(line, group)
	elseif low:sub(1, 5) == "ss://" then
		return parse_ss(line, group)
	elseif low:sub(1, 9) == "socks5://" or low:sub(1, 8) == "socks://" then
		return parse_socks_or_http(line, group, "socks")
	elseif low:sub(1, 7) == "http://" then
		return parse_socks_or_http(line, group, "http")
	elseif low:sub(1, 8) == "https://" then
		return parse_socks_or_http(line, group, "https")
	end

	-- 住宅代理常见简写：
	--   1) ip:port:user:pass[#备注]
	--   2) user:pass@ip:port[#备注]
	--   3) ip:port[#备注]
	local main, frag = line:match("^([^#]+)#?(.*)$")
	local name = U.trim(frag or "")
	main = U.trim(main or line)
	if main:find("@", 1, true) then
		return parse_socks_or_http("socks5://" .. line, group, "socks")
	end
	local s, p, u, pw = main:match("^([^:]+):(%d+):([^:]*):(.*)$")
	if s and p then
		local port = tonumber(p)
		if port and port > 0 and port <= 65535 then
			return normalize_node({
				name = (name ~= "") and name or ("住宅-" .. s .. ":" .. p),
				protocol = "socks", server = s, port = port, group = group,
				params = { username = u, password = pw },
			})
		end
	end
	local s2, p2 = main:match("^([%w%.%-]+):(%d+)$")
	if s2 and p2 then
		local port = tonumber(p2)
		if port and port > 0 and port <= 65535 then
			return normalize_node({
				name = (name ~= "") and name or ("SOCKS-" .. s2 .. ":" .. p2),
				protocol = "socks", server = s2, port = port, group = group,
				params = {},
			})
		end
	end
	return nil, "无法识别的节点行: " .. line:sub(1, 60)
end

-- 解析 Clash YAML 的单个 proxy 对象
local function parse_clash_proxy(p, group)
	if type(p) ~= "table" then return nil end
	local ptype = tostring(p.type or ""):lower()
	local server = U.trim(tostring(p.server or ""))
	local port = tonumber(p.port) or 0
	local name = U.trim(tostring(p.name or (ptype .. "-" .. server)))
	if server == "" or port <= 0 then return nil end

	if ptype == "hysteria2" then
		return normalize_node({
			name = name, protocol = "hysteria2", server = server, port = port, group = group,
			params = {
				password = tostring(p.password or ""),
				sni = tostring(p.sni or server),
				insecure = (p["skip-cert-verify"] == true),
				obfs = tostring(p.obfs or ""),
				obfs_password = tostring(p["obfs-password"] or ""),
			},
		})
	elseif ptype == "vless" then
		local net = tostring(p.network or "tcp"):lower()
		local ws = type(p["ws-opts"]) == "table" and p["ws-opts"] or {}
		local grpc = type(p["grpc-opts"]) == "table" and p["grpc-opts"] or {}
		local reality = type(p["reality-opts"]) == "table" and p["reality-opts"] or nil
		local headers = type(ws.headers) == "table" and ws.headers or {}
		return normalize_node({
			name = name, protocol = "vless", server = server, port = port, group = group,
			params = {
				uuid = tostring(p.uuid or ""),
				flow = tostring(p.flow or ""),
				security = reality and "reality" or (p.tls == true and "tls" or "none"),
				sni = tostring(p.servername or p.sni or server),
				fp = tostring(p["client-fingerprint"] or "chrome"),
				pbk = reality and tostring(reality["public-key"] or "") or "",
				sid = reality and tostring(reality["short-id"] or "") or "",
				insecure = (p["skip-cert-verify"] == true),
				network = net,
				path = tostring(ws.path or "/"),
				host = tostring(headers.Host or headers.host or ""),
				service_name = tostring(grpc["grpc-service-name"] or ""),
			},
		})
	elseif ptype == "trojan" then
		local net = tostring(p.network or "tcp"):lower()
		local ws = type(p["ws-opts"]) == "table" and p["ws-opts"] or {}
		local grpc = type(p["grpc-opts"]) == "table" and p["grpc-opts"] or {}
		local headers = type(ws.headers) == "table" and ws.headers or {}
		return normalize_node({
			name = name, protocol = "trojan", server = server, port = port, group = group,
			params = {
				password = tostring(p.password or ""),
				sni = tostring(p.sni or server),
				insecure = (p["skip-cert-verify"] == true),
				fp = tostring(p["client-fingerprint"] or ""),
				network = net,
				path = tostring(ws.path or "/"),
				host = tostring(headers.Host or headers.host or ""),
				service_name = tostring(grpc["grpc-service-name"] or ""),
			},
		})
	elseif ptype == "vmess" then
		local net = tostring(p.network or "tcp"):lower()
		local ws = type(p["ws-opts"]) == "table" and p["ws-opts"] or {}
		local headers = type(ws.headers) == "table" and ws.headers or {}
		return normalize_node({
			name = name, protocol = "vmess", server = server, port = port, group = group,
			params = {
				uuid = tostring(p.uuid or ""),
				alter_id = tonumber(p.alterId) or 0,
				security = tostring(p.cipher or "auto"),
				tls = (p.tls == true),
				sni = tostring(p.servername or p.sni or server),
				insecure = (p["skip-cert-verify"] == true),
				network = net,
				path = tostring(ws.path or "/"),
				host = tostring(headers.Host or headers.host or ""),
			},
		})
	elseif ptype == "ss" then
		return normalize_node({
			name = name, protocol = "shadowsocks", server = server, port = port, group = group,
			params = {
				method = tostring(p.cipher or ""),
				password = tostring(p.password or ""),
			},
		})
	elseif ptype == "socks5" or ptype == "http" then
		return normalize_node({
			name = name, protocol = (ptype == "socks5") and "socks" or "http",
			server = server, port = port, group = group,
			params = {
				username = tostring(p.username or ""),
				password = tostring(p.password or ""),
				tls = (p.tls == true),
			},
		})
	end
	return nil
end

-- 解析整块文本（自动识别 Clash YAML / Base64 订阅 / 多行 URI 与住宅代理）
function M.parse_bulk(text, group)
	text = U.trim(text or "")
	if text == "" then return {}, { "输入内容为空" } end
	group = (group and U.trim(group) ~= "") and U.trim(group) or "手动导入"

	-- 1) 尝试 Clash YAML（含 proxies:）
	if lyaml_ok and text:find("proxies:", 1, true) then
		local ok, doc = pcall(lyaml.load, text)
		if ok and type(doc) == "table" and type(doc.proxies) == "table" then
			local list = {}
			for _, p in ipairs(doc.proxies) do
				local n = parse_clash_proxy(p, group)
				if n then list[#list + 1] = n end
			end
			if #list > 0 then return list, {} end
		end
	end

	-- 2) 如果整块不含换行且不含 ://，尝试整块 Base64 解码
	if not text:find("://", 1, true) and not text:find(":", 1, true) then
		local dec = U.b64_decode(text)
		if dec and (dec:find("://", 1, true) or dec:find("proxies:", 1, true)) then
			return M.parse_bulk(dec, group)
		end
	end

	-- 3) 逐行解析
	local list, errs = {}, {}
	local lineno = 0
	for line in text:gmatch("[^\r\n]+") do
		lineno = lineno + 1
		local s = U.trim(line)
		if s ~= "" and s:sub(1, 1) ~= "#" then
			local n, err = M.parse_line(s, group)
			if n then
				list[#list + 1] = n
			elseif err then
				errs[#errs + 1] = string.format("第 %d 行：%s", lineno, err)
			end
		end
	end
	return list, errs
end

-- 批量导入节点（可选直接绑定前置中转 detour_id 与最大设备数 max_devices）
function M.import_bulk(text, opts)
	opts = opts or {}
	local group = U.trim(opts.group or "手动导入")
	local detour_id = U.trim(opts.detour_id or "")
	local max_devices = math.max(0, math.floor(tonumber(opts.max_devices) or 0))
	local udp_mode = opts.udp_mode or "auto"

	local parsed, errs = M.parse_bulk(text, group)
	if #parsed == 0 then
		return nil, errs[1] or "未解析出任何有效节点"
	end

	local db = M.load_db()
	if detour_id ~= "" and not M.find_node(db, detour_id) then
		return nil, "指定的前置中转节点不存在: " .. detour_id
	end

	local added = {}
	for _, n in ipairs(parsed) do
		if detour_id ~= "" then n.detour_id = detour_id end
		n.max_devices = max_devices
		n.udp_mode = udp_mode
		n.updated_at = U.now()
		db.nodes[#db.nodes + 1] = n
		added[#added + 1] = n
	end
	M.save_db(db)
	return added, errs
end

function M.upsert_node(spec)
	if type(spec) ~= "table" then return nil, "参数无效" end
	local db = M.load_db()
	local existing = (spec.id and spec.id ~= "") and M.find_node(db, spec.id) or nil
	if existing then
		if spec.name ~= nil then existing.name = U.trim(spec.name) end
		if spec.group ~= nil then existing.group = U.trim(spec.group) end
		if spec.max_devices ~= nil then existing.max_devices = math.max(0, math.floor(tonumber(spec.max_devices) or 0)) end
		if spec.detour_id ~= nil then
			local did = U.trim(spec.detour_id)
			if did ~= "" and did ~= existing.id and not M.find_node(db, did) then
				return nil, "前置中转节点不存在"
			end
			existing.detour_id = (did ~= "" and did ~= existing.id) and did or nil
		end
		if spec.udp_mode ~= nil then existing.udp_mode = spec.udp_mode end
		if spec.custom_dns ~= nil then
			local d = U.trim(spec.custom_dns)
			existing.custom_dns = (d ~= "") and d or nil
		end
		if spec.server and U.trim(spec.server) ~= "" then existing.server = U.trim(spec.server) end
		if spec.port and tonumber(spec.port) and tonumber(spec.port) > 0 then existing.port = tonumber(spec.port) end
		if type(spec.params) == "table" then
			for k, v in pairs(spec.params) do existing.params[k] = v end
		end
		existing.updated_at = U.now()
		normalize_node(existing)
		M.save_db(db)
		return existing
	else
		local n = normalize_node(spec)
		if not n or n.server == "" or n.port <= 0 or n.protocol == "" then
			return nil, "节点协议、服务器或端口无效"
		end
		db.nodes[#db.nodes + 1] = n
		M.save_db(db)
		return n
	end
end

function M.delete_nodes(ids)
	local del = {}
	for _, id in ipairs(ids or {}) do del[id] = true end
	local db = M.load_db()
	local kept, removed = {}, 0
	for _, n in ipairs(db.nodes) do
		if del[n.id] then
			removed = removed + 1
		else
			if n.detour_id and del[n.detour_id] then n.detour_id = nil end
			kept[#kept + 1] = n
		end
	end
	db.nodes = kept
	M.save_db(db)
	return removed
end

-- 批量给多个落地节点绑定/解绑前置中转（一键链式代理）
function M.batch_set_chain(node_ids, detour_id, max_devices, udp_mode)
	local db = M.load_db()
	detour_id = U.trim(detour_id or "")
	if detour_id ~= "" and not M.find_node(db, detour_id) then
		return nil, "前置中转节点不存在"
	end
	local target = {}
	for _, id in ipairs(node_ids or {}) do target[id] = true end
	local updated = 0
	for _, n in ipairs(db.nodes) do
		if target[n.id] and n.id ~= detour_id then
			n.detour_id = (detour_id ~= "") and detour_id or nil
			if max_devices ~= nil then
				n.max_devices = math.max(0, math.floor(tonumber(max_devices) or 0))
			end
			if udp_mode ~= nil and udp_mode ~= "" then
				n.udp_mode = udp_mode
			end
			n.updated_at = U.now()
			updated = updated + 1
		end
	end
	M.save_db(db)
	return updated
end

-- ---------------------------------------------------------------------------
-- 订阅管理（支持 Clash YAML 与 Base64 链接订阅）
-- ---------------------------------------------------------------------------

function M.list_subscriptions()
	local db = M.load_db()
	return db.subscriptions or {}
end

function M.save_subscription(sub)
	if type(sub) ~= "table" then return nil, "参数无效" end
	local url = U.trim(sub.url or "")
	local name = U.trim(sub.name or "")
	if not url:match("^https?://") then return nil, "订阅链接必须以 http:// 或 https:// 开头" end
	if name == "" then name = "订阅-" .. U.random_hex(2) end
	local db = M.load_db()
	local found
	if sub.id and sub.id ~= "" then
		for _, s in ipairs(db.subscriptions) do
			if s.id == sub.id then found = s; break end
		end
	end
	if found then
		found.name = name
		found.url = url
		found.group = (sub.group and U.trim(sub.group) ~= "") and U.trim(sub.group) or name
	else
		found = {
			id = "sub_" .. U.random_hex(4),
			name = name,
			url = url,
			group = (sub.group and U.trim(sub.group) ~= "") and U.trim(sub.group) or name,
			node_count = 0,
			updated_at = 0,
			last_error = "",
		}
		db.subscriptions[#db.subscriptions + 1] = found
	end
	M.save_db(db)
	return found
end

function M.delete_subscription(sub_id, delete_nodes)
	local db = M.load_db()
	local kept_subs, removed = {}, 0
	for _, s in ipairs(db.subscriptions) do
		if s.id == sub_id then removed = removed + 1 else kept_subs[#kept_subs + 1] = s end
	end
	db.subscriptions = kept_subs
	if delete_nodes then
		local kept_nodes = {}
		for _, n in ipairs(db.nodes) do
			if n.sub_id ~= sub_id then kept_nodes[#kept_nodes + 1] = n end
		end
		db.nodes = kept_nodes
	end
	M.save_db(db)
	return removed
end

function M.sync_subscription(sub_id)
	local db = M.load_db()
	local sub
	for _, s in ipairs(db.subscriptions) do
		if s.id == sub_id then sub = s; break end
	end
	if not sub then return nil, "订阅不存在" end

	local cmd = string.format(
		"curl -fsSL --connect-timeout 10 -m 30 -A %s %s",
		U.shell_quote("clash.meta/1.18.0"),
		U.shell_quote(sub.url)
	)
	local out, rc = U.exec(cmd)
	if rc ~= 0 or U.trim(out) == "" then
		sub.last_error = "拉取失败: " .. U.trim(out):sub(1, 160)
		M.save_db(db)
		return nil, sub.last_error
	end

	local parsed, errs = M.parse_bulk(out, sub.group or sub.name)
	if #parsed == 0 then
		sub.last_error = "订阅内容未解析出有效节点"
		M.save_db(db)
		return nil, sub.last_error
	end

	-- 按名称保留原有节点 ID、max_devices、detour_id、health（不破坏已绑定口令！）
	local old_by_name = {}
	local kept_nodes = {}
	for _, n in ipairs(db.nodes) do
		if n.sub_id == sub.id then
			old_by_name[n.name] = n
		else
			kept_nodes[#kept_nodes + 1] = n
		end
	end
	for _, n in ipairs(parsed) do
		n.sub_id = sub.id
		local old = old_by_name[n.name]
		if old then
			n.id = old.id
			n.max_devices = old.max_devices
			n.detour_id = old.detour_id
			n.udp_mode = old.udp_mode
			n.custom_dns = old.custom_dns
			n.health = old.health
		end
		kept_nodes[#kept_nodes + 1] = n
	end
	db.nodes = kept_nodes
	sub.node_count = #parsed
	sub.updated_at = U.now()
	sub.last_error = ""
	M.save_db(db)
	return { count = #parsed, warnings = errs }
end

-- ---------------------------------------------------------------------------
-- 一键从本机现有 PassWall2 UCI 配置迁移节点（平滑告别 PassWall2）
-- ---------------------------------------------------------------------------

function M.passwall2_present()
	return U.file_exists("/etc/config/passwall2")
end

function M.import_from_passwall2()
	if not M.passwall2_present() then
		return nil, "本机未找到 /etc/config/passwall2"
	end
	local uci_ok, uci = pcall(require, "luci.model.uci")
	if not uci_ok then return nil, "无法加载 UCI 模块" end

	local db = M.load_db()
	local existing_by_id = {}
	for _, n in ipairs(db.nodes) do existing_by_id[n.id] = n end

	local imported, skipped = 0, 0
	local c = uci.cursor()
	c:foreach("passwall2", "nodes", function(s)
		local id = s[".name"]
		local proto = tostring(s.protocol or ""):lower()
		if not id or proto == "" or proto:sub(1, 1) == "_" or id:sub(1, 6) == "pw2cn_" then
			skipped = skipped + 1
			return
		end
		local server = U.trim(s.address or "")
		local port = tonumber(s.port) or 0
		if server == "" or port <= 0 then skipped = skipped + 1; return end

		local params = {}
		local mapped_proto = proto
		if proto == "hysteria2" then
			local obfs_type = U.trim(tostring(s.hysteria2_obfs_type or ""))
			local obfs_pass = U.trim(tostring(s.hysteria2_obfs_password or s.hysteria2_obfs or ""))
			if obfs_type == "" and obfs_pass ~= "" then obfs_type = "salamander" end
			params = {
				password = tostring(s.hysteria2_auth_password or s.password or ""),
				sni = tostring(s.tls_serverName or server),
				insecure = (s.tls_allowInsecure == "1"),
				obfs = obfs_type,
				obfs_password = obfs_pass,
				up_mbps = tonumber(s.hysteria2_up_mbps) or 0,
				down_mbps = tonumber(s.hysteria2_down_mbps) or 0,
			}
		elseif proto == "vless" then
			params = {
				uuid = tostring(s.uuid or ""),
				flow = tostring(s.flow or ""),
				security = (s.reality == "1") and "reality" or ((s.tls == "1") and "tls" or "none"),
				sni = tostring(s.tls_serverName or server),
				fp = tostring(s.fingerprint or "chrome"),
				pbk = tostring(s.reality_publicKey or ""),
				sid = tostring(s.reality_shortId or ""),
				insecure = (s.tls_allowInsecure == "1"),
				network = tostring(s.transport or "tcp"):lower(),
				path = tostring(s.ws_path or "/"),
				host = tostring(s.ws_host or ""),
				service_name = tostring(s.grpc_serviceName or ""),
			}
		elseif proto == "trojan" then
			params = {
				password = tostring(s.password or ""),
				sni = tostring(s.tls_serverName or server),
				insecure = (s.tls_allowInsecure == "1"),
				network = tostring(s.transport or "tcp"):lower(),
				path = tostring(s.ws_path or "/"),
				host = tostring(s.ws_host or ""),
			}
		elseif proto == "vmess" then
			params = {
				uuid = tostring(s.uuid or ""),
				alter_id = tonumber(s.alter_id) or 0,
				security = tostring(s.security or "auto"),
				tls = (s.tls == "1"),
				sni = tostring(s.tls_serverName or server),
				insecure = (s.tls_allowInsecure == "1"),
				network = tostring(s.transport or "tcp"):lower(),
				path = tostring(s.ws_path or "/"),
				host = tostring(s.ws_host or ""),
			}
		elseif proto == "shadowsocks" or proto == "ss" then
			mapped_proto = "shadowsocks"
			params = {
				method = tostring(s.method or ""),
				password = tostring(s.password or ""),
			}
		elseif proto == "socks" or proto == "http" then
			params = {
				username = tostring(s.username or ""),
				password = tostring(s.password or ""),
			}
		else
			skipped = skipped + 1
			return
		end

		local node = normalize_node({
			id = id, -- 保留原 PassWall2 节点 ID，老 state.json 里的口令直接无缝命中！
			name = tostring(s.remarks or id),
			protocol = mapped_proto,
			server = server,
			port = port,
			group = (s.group and U.trim(s.group) ~= "") and U.trim(s.group) or "PassWall2迁移",
			params = params,
		})
		if existing_by_id[id] then
			-- 保留原有 max_devices / detour_id / health
			local old = existing_by_id[id]
			node.max_devices = old.max_devices
			node.detour_id = old.detour_id
			node.udp_mode = old.udp_mode
			node.custom_dns = old.custom_dns
			node.health = old.health
			for idx, x in ipairs(db.nodes) do
				if x.id == id then db.nodes[idx] = node; break end
			end
		else
			db.nodes[#db.nodes + 1] = node
			existing_by_id[id] = node
		end
		imported = imported + 1
	end)

	M.save_db(db)
	return { imported = imported, skipped = skipped }
end

-- ---------------------------------------------------------------------------
-- 生成 sing-box 1.14 Outbound 对象（原生支持 detour 链式代理）
-- ---------------------------------------------------------------------------

local function build_transport(p)
	local net = tostring(p.network or "tcp"):lower()
	if net == "ws" then
		local t = { type = "ws", path = (p.path and p.path ~= "") and p.path or "/" }
		if p.host and p.host ~= "" then t.headers = { Host = p.host } end
		return t
	elseif net == "grpc" then
		return { type = "grpc", service_name = p.service_name or "" }
	elseif net == "http" or net == "h2" then
		local t = { type = "http", path = (p.path and p.path ~= "") and p.path or "/" }
		if p.host and p.host ~= "" then t.host = { p.host } end
		return t
	end
	return nil
end

function M.to_singbox_outbound(node, tag, detour_tag)
	local p = node.params or {}
	local out = {
		tag = tag,
		server = node.server,
		server_port = tonumber(node.port),
	}

	-- 关键：sing-box 1.14 链式出站只设 detour，不设 routing_mark；直连落地/中转才设 routing_mark + domain_resolver
	if detour_tag and detour_tag ~= "" then
		out.detour = detour_tag
	else
		out.routing_mark = 255
		out.domain_resolver = { server = "local" }
	end

	local proto = node.protocol
	if proto == "hysteria2" then
		out.type = "hysteria2"
		out.password = tostring(p.password or "")
		out.tls = {
			enabled = true,
			server_name = (p.sni and p.sni ~= "") and p.sni or node.server,
			insecure = (p.insecure == true),
		}
		if p.obfs and p.obfs ~= "" and p.obfs_password and p.obfs_password ~= "" then
			out.obfs = { type = "salamander", password = p.obfs_password }
		end
		if tonumber(p.up_mbps) and tonumber(p.up_mbps) > 0 then out.up_mbps = tonumber(p.up_mbps) end
		if tonumber(p.down_mbps) and tonumber(p.down_mbps) > 0 then out.down_mbps = tonumber(p.down_mbps) end
	elseif proto == "vless" then
		out.type = "vless"
		out.uuid = tostring(p.uuid or "")
		if p.flow and p.flow ~= "" then out.flow = p.flow end
		if p.security == "tls" or p.security == "reality" then
			out.tls = {
				enabled = true,
				server_name = (p.sni and p.sni ~= "") and p.sni or node.server,
				insecure = (p.insecure == true),
			}
			if p.fp and p.fp ~= "" then
				out.tls.utls = { enabled = true, fingerprint = p.fp }
			end
			if p.security == "reality" then
				out.tls.reality = {
					enabled = true,
					public_key = tostring(p.pbk or ""),
					short_id = tostring(p.sid or ""),
				}
			end
		end
		local tr = build_transport(p)
		if tr then out.transport = tr end
	elseif proto == "trojan" then
		out.type = "trojan"
		out.password = tostring(p.password or "")
		out.tls = {
			enabled = true,
			server_name = (p.sni and p.sni ~= "") and p.sni or node.server,
			insecure = (p.insecure == true),
		}
		if p.fp and p.fp ~= "" then
			out.tls.utls = { enabled = true, fingerprint = p.fp }
		end
		local tr = build_transport(p)
		if tr then out.transport = tr end
	elseif proto == "vmess" then
		out.type = "vmess"
		out.uuid = tostring(p.uuid or "")
		out.alter_id = tonumber(p.alter_id) or 0
		out.security = (p.security and p.security ~= "") and p.security or "auto"
		if p.tls == true then
			out.tls = {
				enabled = true,
				server_name = (p.sni and p.sni ~= "") and p.sni or node.server,
				insecure = (p.insecure == true),
			}
		end
		local tr = build_transport(p)
		if tr then out.transport = tr end
	elseif proto == "shadowsocks" then
		out.type = "shadowsocks"
		out.method = tostring(p.method or "aes-256-gcm")
		out.password = tostring(p.password or "")
	elseif proto == "socks" then
		out.type = "socks"
		out.version = "5"
		if p.username and p.username ~= "" then out.username = p.username end
		if p.password and p.password ~= "" then out.password = p.password end
	elseif proto == "http" then
		out.type = "http"
		if p.username and p.username ~= "" then out.username = p.username end
		if p.password and p.password ~= "" then out.password = p.password end
		if p.tls == true then
			out.tls = { enabled = true, server_name = node.server, insecure = (p.insecure == true) }
		end
	else
		return nil, "不支持的协议: " .. tostring(proto)
	end

	return out
end

return M
