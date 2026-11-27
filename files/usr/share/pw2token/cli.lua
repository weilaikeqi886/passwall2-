#!/usr/bin/lua
-- PassWall2 口令器 命令行工具（供初始化脚本、守护进程、测试与运维使用）
-- 用法:
--   lua cli.lua sync
--   lua cli.lua apply
--   lua cli.lua repair
--   lua cli.lua status
--   lua cli.lua nodes
--   lua cli.lua list
--   lua cli.lua bind <口令> <MAC> [IP] [主机名]
--   lua cli.lua unbind-mac <MAC>
--   lua cli.lua unbind-token <id>
--   lua cli.lua delete-token <id>
--   lua cli.lua create <node1,node2,...> [数量] [有效期分钟]
--   lua cli.lua settings
--   lua cli.lua set-enabled <0|1>
--   lua cli.lua teardown            # 卸载时清理 (删除 ACL 段、恢复 acl_enable)
--   lua cli.lua resolve <IP>        # 调试: 根据 IP 查 MAC

local core = require "pw2token"

local function out_json(obj)
	print(core.json_encode(obj))
end

local function split_commas(s)
	local t = {}
	for x in tostring(s or ""):gmatch("[^,]+") do
		x = x:gsub("^%s+", ""):gsub("%s+$", "")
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
	local ok, err = core.apply()
	if not ok then
		io.stderr:write("apply failed: " .. tostring(err) .. "\n")
		os.exit(1)
	end
	out_json({ ok = true })
elseif cmd == "repair" then
	local ok, err = core.repair()
	if not ok then
		io.stderr:write("repair failed: " .. tostring(err) .. "\n")
		os.exit(1)
	end
	out_json({ ok = true })
elseif cmd == "status" then
	out_json(core.status())
elseif cmd == "nodes" then
	out_json({ nodes = core.list_nodes(), passwall2 = core.passwall2_info() })
elseif cmd == "list" then
	local st = core.load()
	local list = {}
	for _, t in ipairs(st.tokens) do list[#list + 1] = t end
	out_json({ tokens = list, bound = core.bound_list(st), settings = st.settings })
elseif cmd == "bind" then
	local code, mac, ip, hostname = arg[2], arg[3], arg[4], arg[5]
	if not code or not mac then
		out_json({ ok = false, error = "参数不足" })
		os.exit(2)
	end
	local t, err = core.bind(code, mac, ip, hostname)
	if not t then
		out_json({ ok = false, error = err })
		os.exit(1)
	end
	local ok2, err2 = core.apply()
	out_json({ ok = ok2 and true or false, error = err2, token = t })
elseif cmd == "unbind-mac" then
	local n, err = core.unbind_mac(arg[2])
	out_json({ ok = (err == nil), count = n or 0, error = err })
elseif cmd == "unbind-token" then
	local n, err = core.unbind_tokens({ arg[2] })
	out_json({ ok = (err == nil), count = n or 0, error = err })
elseif cmd == "delete-token" then
	local n, err = core.delete_tokens({ arg[2] })
	out_json({ ok = (err == nil), count = n or 0, error = err })
elseif cmd == "create" then
	local ids = split_commas(arg[2])
	local count = tonumber(arg[3] or "1") or 1
	local validity = tonumber(arg[4] or "0") or 0
	local tokens, err = core.create_tokens(ids, count, validity)
	out_json({ ok = (tokens ~= nil), error = err, tokens = tokens })
elseif cmd == "settings" then
	local st = core.load()
	out_json({ settings = st.settings, acl = st.acl })
elseif cmd == "set-enabled" then
	local _, err = core.set_settings({ enabled = (arg[2] == "1") })
	out_json({ ok = (err == nil), error = err })
elseif cmd == "resolve" then
	out_json({ ip = arg[2], mac = core.resolve_mac(arg[2]), hostname = core.client_hostname(arg[2]) })
elseif cmd == "teardown" then
	-- 删除所有本插件的 ACL 段
	local st = core.load()
	st.tokens = {}
	st.acl.sig = ""
	core.save(st)
	local ok, err = core.apply_with_state(core.load())
	out_json({ ok = ok and true or false, error = err })
else
	print("usage: lua cli.lua <sync|apply|repair|status|nodes|list|bind|unbind-mac|unbind-token|delete-token|create|settings|set-enabled|resolve|teardown>")
	os.exit(2)
end
