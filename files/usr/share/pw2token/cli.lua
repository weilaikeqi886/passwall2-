#!/usr/bin/lua
-- PW2 口令器 V3 —— 命令行运维与自动化验收工具

local core = require "pw2token.core"
local U = core.util
local S = core.state
local N = core.nodes
local H = core.health

local function out_json(obj)
	print(U.json_encode(obj))
end

local function split_commas(s)
	local t = {}
	for x in tostring(s or ""):gmatch("[^,]+") do
		x = U.trim(x)
		if x ~= "" then t[#t + 1] = x end
	end
	return t
end

local cmd = arg[1] or "status"

if cmd == "sync" then
	local ok, err = core.sync()
	if not ok and err then
		io.stderr:write("sync failed: " .. tostring(err) .. "\n")
		os.exit(1)
	end
	os.exit(0)

elseif cmd == "apply" then
	local force = (arg[2] == "--force")
	local ok, err, info = core.apply({ force_reload = force, force_nft = force })
	if not ok then
		io.stderr:write("apply failed: " .. tostring(err) .. "\n")
		os.exit(1)
	end
	out_json({ ok = true, info = info })

elseif cmd == "repair" then
	local ok, err = core.repair()
	if not ok then
		io.stderr:write("repair failed: " .. tostring(err) .. "\n")
		os.exit(1)
	end
	out_json({ ok = true })

elseif cmd == "teardown" then
	local ok, err = core.teardown()
	out_json({ ok = ok and true or false, error = err })

elseif cmd == "patrol" then
	local n = core.patrol()
	out_json({ ok = true, probed = n })

elseif cmd == "status" then
	out_json(core.status())

elseif cmd == "nodes" then
	local list, db = N.list_nodes(true)
	out_json({ nodes = list, subscriptions = db.subscriptions or {} })

elseif cmd == "import-pw2" then
	local r, err = N.import_from_passwall2()
	if not r then
		out_json({ ok = false, error = err })
		os.exit(1)
	end
	core.apply()
	out_json({ ok = true, imported = r.imported, skipped = r.skipped })

elseif cmd == "import-nodes" then
	local src = arg[2] or ""
	local content = U.read_file(src) or src
	local added, errs = N.import_bulk(content, { group = arg[3] or "CLI导入", detour_id = arg[4] or "" })
	if not added then
		out_json({ ok = false, error = errs })
		os.exit(1)
	end
	core.apply()
	out_json({ ok = true, count = #added, nodes = added, warnings = errs })

elseif cmd == "list" then
	local st = S.load()
	out_json({ tokens = st.tokens, bound = core.bound_list(st), settings = st.settings })

elseif cmd == "create" then
	local tokens, err = core.create_tokens(split_commas(arg[2]), tonumber(arg[3] or "1") or 1, tonumber(arg[4] or "0") or 0)
	out_json({ ok = (tokens ~= nil), error = err, tokens = tokens })

elseif cmd == "bind" then
	local code, mac, ip, hostname = arg[2], arg[3], arg[4], arg[5]
	if not code or not mac then
		out_json({ ok = false, error = "参数不足: bind <口令> <MAC> [IP] [主机名]" })
		os.exit(2)
	end
	local t, err = core.bind(code, mac, ip, hostname)
	if not t then
		out_json({ ok = false, error = err })
		os.exit(1)
	end
	out_json({ ok = true, token = t })

elseif cmd == "unbind-mac" then
	local n, err = core.unbind_mac(arg[2])
	out_json({ ok = (err == nil), count = n or 0, error = err })

elseif cmd == "unbind-token" then
	local n, err = core.unbind_tokens({ arg[2] })
	out_json({ ok = (err == nil), count = n or 0, error = err })

elseif cmd == "delete-token" then
	local n, err = core.delete_tokens({ arg[2] })
	out_json({ ok = (err == nil), count = n or 0, error = err })

elseif cmd == "check-egress" or cmd == "selfcheck" then
	local res = core.selfcheck(arg[2] or "")
	out_json(res)
	if not res.ok then os.exit(1) end

elseif cmd == "probe-node" then
	local pr, err = H.probe_node(arg[2] or "", { check_tiktok = true })
	if not pr then
		out_json({ ok = false, error = err })
		os.exit(1)
	end
	out_json(pr)

elseif cmd == "settings" then
	out_json({ settings = S.load().settings })

elseif cmd == "set-enabled" then
	local _, err = core.set_settings({ enabled = (arg[2] == "1") })
	out_json({ ok = (err == nil), error = err })

elseif cmd == "set-cn-block" then
	local _, err = core.set_settings({ cn_block = (arg[2] == "1") })
	out_json({ ok = (err == nil), error = err })

elseif cmd == "set-dns-guard" then
	local _, err = core.set_settings({ dns_guard = (arg[2] == "1") })
	out_json({ ok = (err == nil), error = err })

elseif cmd == "set-block-webrtc" then
	local _, err = core.set_settings({ block_webrtc = (arg[2] == "1") })
	out_json({ ok = (err == nil), error = err })

elseif cmd == "set-captive-guard" then
	local _, err = core.set_settings({ captive_guard = (arg[2] == "1") })
	out_json({ ok = (err == nil), error = err })

elseif cmd == "set-site-allow" then
	local _, err = core.set_settings({ site_allow = split_commas(arg[2]) })
	out_json({ ok = (err == nil), error = err })

elseif cmd == "set-site-block" then
	local _, err = core.set_settings({ site_block = split_commas(arg[2]) })
	out_json({ ok = (err == nil), error = err })

elseif cmd == "resolve" then
	out_json({ ip = arg[2], mac = core.resolve_mac(arg[2]), hostname = core.client_hostname(arg[2]) })

elseif cmd == "license" then
	local lst = core.license_state()
	out_json({ ok = true, licensed = lst.active == true, license = lst, summary = core.license_summary() })

elseif cmd == "license-device" then
	local lst = core.license_state()
	out_json({ ok = true, device = lst.device or "", pretty = lst.devicePretty or "" })

elseif cmd == "license-activate" then
	local code = U.read_file(arg[2] or "") or (arg[2] or "")
	local st, err, ecode = core.license_activate(code)
	if not st then
		out_json({ ok = false, error = err, code = ecode })
		os.exit(1)
	end
	out_json({ ok = true, licensed = true, license = st })

elseif cmd == "license-grace" then
	local st, err, ecode, until_ts = core.license_grace()
	if not st then
		out_json({ ok = false, error = err, code = ecode })
		os.exit(1)
	end
	out_json({ ok = true, licensed = true, ["until"] = until_ts, license = st })

else
	print("usage: lua cli.lua <sync|apply|repair|teardown|patrol|status|nodes|import-pw2|import-nodes|list|create|bind|unbind-mac|unbind-token|delete-token|check-egress|probe-node|settings|set-enabled|set-cn-block|set-dns-guard|set-block-webrtc|set-captive-guard|set-site-allow|set-site-block|resolve|license|license-device|license-activate|license-grace>")
	os.exit(2)
end
