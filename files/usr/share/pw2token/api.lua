-- PW2 口令器 V3 —— LuCI 管理端 JSON API
-- 由 /usr/share/ucode/luci/controller/pw2token.uc 按请求独立调用。

local core = require "pw2token.core"
local U = core.util
local S = core.state
local N = core.nodes
local H = core.health

local reqfile = arg[1]
local raw = reqfile and (U.read_file(reqfile) or "") or ""
local params = U.json_decode(raw)
if type(params) ~= "table" then params = {} end

local query = (arg[2] and arg[2] ~= "") and arg[2] or (os.getenv("QUERY_STRING") or "")
if query ~= "" then
	for k, v in pairs(U.parse_query(query)) do
		if params[k] == nil then params[k] = v end
	end
end

local function split_list(v)
	if type(v) == "table" then return v end
	local t = {}
	for x in tostring(v or ""):gmatch("[^,]+") do
		local item = U.trim(x)
		if item ~= "" then t[#t + 1] = item end
	end
	return t
end

local function num(v, default)
	local n = tonumber(v)
	return (n == nil) and default or n
end

local function flag(v)
	return (v == true or v == 1 or v == "1" or v == "true")
end

local action = params.action or "status"
local res = { ok = false }

local ok_run, err_run = pcall(function()
	if action == "status" then
		res = core.status()
		res.ok = true

	elseif action == "list" then
		local st = S.load()
		local node_list, db = N.list_nodes(true)
		-- 附加每个节点当前绑定设备数 + 出口 IP 复用数
		local dev_cnt = {}
		for _, t in ipairs(st.tokens) do
			if t.state == "bound" and t.node_id then
				dev_cnt[t.node_id] = (dev_cnt[t.node_id] or 0) + 1
			end
		end
		local ipmap = H.exit_ip_map(st, db)
		for _, n in ipairs(node_list) do
			n.bound_count = dev_cnt[n.id] or 0
			local eip = n.health and n.health.exit_ip or ""
			n.same_exit_ip_devices = (eip ~= "" and ipmap[eip]) and ipmap[eip].device_count or 0
			n.same_exit_ip_nodes = (eip ~= "" and ipmap[eip]) and #(ipmap[eip].nodes or {}) or 0
		end
		res = {
			ok = true,
			status = core.status(),
			tokens = st.tokens,
			bound = core.bound_list(st, db),
			settings = st.settings,
			nodes = node_list,
			subscriptions = db.subscriptions or {},
		}

	-- ---------------- 节点 / 订阅 / 链式组装 / PassWall2 迁移 ----------------
	elseif action == "nodes" then
		local node_list, db = N.list_nodes(true)
		res = { ok = true, nodes = node_list, subscriptions = db.subscriptions or {}, passwall2_present = N.passwall2_present() }

	elseif action == "node_import_bulk" then
		local added, errs = N.import_bulk(params.text or "", {
			group = params.group,
			detour_id = params.detour_id,
			max_devices = params.max_devices,
			udp_mode = params.udp_mode,
		})
		if not added then
			res = { ok = false, error = errs or "导入失败" }
		else
			-- 可选：导入同时直接按每个节点生成口令
			local created_tokens = {}
			local gen_cnt = math.max(0, math.floor(num(params.create_token_count, 0)))
			if gen_cnt > 0 and core.license_active() then
				local nids = {}
				for _, n in ipairs(added) do nids[#nids + 1] = n.id end
				local toks = core.create_tokens(nids, gen_cnt, num(params.validity, 0))
				if toks then created_tokens = toks end
			else
				core.apply()
			end
			res = {
				ok = true,
				count = #added,
				nodes = added,
				warnings = errs or {},
				created_tokens = created_tokens,
			}
		end

	elseif action == "node_save" then
		local n, err = N.upsert_node(params.node or params)
		if not n then
			res = { ok = false, error = err or "保存节点失败" }
		else
			local ok2, err2 = core.apply()
			res = { ok = (ok2 ~= false), node = n, error = err2 }
		end

	elseif action == "node_delete" then
		local cnt = N.delete_nodes(split_list(params.ids))
		local ok2, err2 = core.apply()
		res = { ok = (ok2 ~= false), count = cnt, error = err2 }

	elseif action == "node_batch_chain" then
		local cnt, err = N.batch_set_chain(
			split_list(params.ids),
			params.detour_id or "",
			params.max_devices ~= nil and num(params.max_devices, 0) or nil,
			params.udp_mode
		)
		if not cnt then
			res = { ok = false, error = err or "批量配置失败" }
		else
			local ok2, err2 = core.apply()
			res = { ok = (ok2 ~= false), count = cnt, error = err2 }
		end

	elseif action == "node_probe" then
		local pr, err = H.probe_node(params.id or params.node_id, {
			check_tiktok = flag(params.check_tiktok),
			reset_baseline = flag(params.reset_baseline),
		})
		if not pr then
			res = { ok = false, error = err or "节点探测失败" }
		else
			res = pr
		end

	elseif action == "node_import_pw2" then
		local r, err = N.import_from_passwall2()
		if not r then
			res = { ok = false, error = err or "导入失败" }
		else
			core.apply()
			res = { ok = true, imported = r.imported, skipped = r.skipped }
		end

	elseif action == "sub_save" then
		local s, err = N.save_subscription(params)
		res = s and { ok = true, subscription = s } or { ok = false, error = err or "保存订阅失败" }

	elseif action == "sub_delete" then
		local cnt = N.delete_subscription(params.id, flag(params.delete_nodes))
		if flag(params.delete_nodes) then core.apply() end
		res = { ok = true, count = cnt }

	elseif action == "sub_sync" then
		local r, err = N.sync_subscription(params.id)
		if not r then
			res = { ok = false, error = err or "更新订阅失败" }
		else
			core.apply()
			res = { ok = true, count = r.count, warnings = r.warnings or {} }
		end

	-- ---------------- 口令 / 绑定管理 ----------------
	elseif action == "create" then
		local tokens, err = core.create_tokens(split_list(params.nodes), num(params.count, 1), num(params.validity, 0))
		res = tokens and { ok = true, tokens = tokens, count = #tokens } or { ok = false, error = err or "生成失败" }

	elseif action == "delete" then
		local n, err = core.delete_tokens(split_list(params.ids))
		res = { ok = (err == nil), count = n or 0, error = err }

	elseif action == "unbind" or action == "unbind_batch" then
		local n, err = core.unbind_tokens(split_list(params.ids))
		res = { ok = (err == nil), count = n or 0, error = err, message = err }

	elseif action == "unbind_mac" then
		local n, err = core.unbind_mac(params.mac)
		res = { ok = (err == nil), count = n or 0, error = err }

	elseif action == "unbind_node" then
		local n, err = core.unbind_by_node(params.node_id or params.id)
		res = { ok = (err == nil), count = n or 0, error = err, message = err }

	elseif action == "rename_binding" then
		local info, err = core.rename_binding(params.id or params.mac, params.name)
		res = { ok = (info ~= nil), binding = info, error = err, message = err }

	elseif action == "bind" then
		local token, err, kind = core.bind(params.code, params.mac, params.ip, params.hostname)
		if not token then
			res = { ok = false, error = err, message = err, code = kind or "bind_failed" }
		else
			res = { ok = true, token = token, bound = core.bound_list() }
		end

	elseif action == "extend" then
		local t, err = core.extend_token(params.id, num(params.minutes, 0))
		res = { ok = (t ~= nil), token = t, error = err }

	elseif action == "set_validity" then
		local t, err = core.set_token_validity(params.id, num(params.minutes, 0))
		res = { ok = (t ~= nil), token = t, error = err }

	-- ---------------- 设置 / 体检 / 运维 ----------------
	elseif action == "settings_save" then
		local new = {}
		local keys = {
			"enabled", "cn_block", "tiktok_guard", "captive_guard",
			"block_webrtc", "dns_guard", "block_supl",
			"portal_title", "portal_desc", "portal_footer", "portal_domain",
			"self_unbind_mode", "self_unbind_pin",
			"token_length", "default_validity_min",
			"drain_timeout_sec", "patrol_interval_min",
			"remote_dns", "remote_dns_protocol",
			"whitelist", "site_allow", "site_block",
		}
		for _, k in ipairs(keys) do
			if params[k] ~= nil then new[k] = params[k] end
		end
		local settings, err = core.set_settings(new)
		res = {
			ok = (settings ~= nil),
			settings = settings,
			error = err,
			message = err,
		}

	elseif action == "selfcheck" then
		local target = params.mac or params.id or params.token_id
		if not target or tostring(target) == "" then
			res = { ok = false, error = "缺少设备 MAC 或口令 ID", code = "bad_request" }
		else
			res = core.selfcheck(target)
		end

	elseif action == "apply" then
		local ok, err, info = core.apply({ force_reload = flag(params.force_reload) })
		res = { ok = (ok == true), error = err, info = info }

	elseif action == "repair" then
		local ok, err = core.repair()
		res = { ok = (ok == true), error = err }

	elseif action == "redetect_lan" then
		local ok, err, lan = core.redetect_lan()
		res = { ok = (ok == true), error = err, lan = lan }

	-- ---------------- SG1 离线授权 ----------------
	elseif action == "license_status" then
		local lst = core.license_state()
		res = {
			ok = true,
			licensed = lst.active == true,
			license = lst,
			summary = core.license_summary(),
			module_available = core.license_available(),
		}

	elseif action == "license_activate" then
		local code = tostring(params.code or "")
		if code == "" then
			res = { ok = false, error = "授权码为空", message = "请粘贴以 SG1. 开头的授权码" }
		else
			local st, err, ecode = core.license_activate(code)
			if st then
				res = { ok = true, licensed = true, license = st, applied = st.applied ~= false, message = "授权已导入并生效", error = st.applyError }
			else
				res = { ok = false, error = err, message = err, code = ecode }
			end
		end

	elseif action == "license_grace" then
		local st, err, ecode, until_ts = core.license_grace()
		if st then
			res = { ok = true, licensed = true, license = st, applied = st.applied ~= false, ["until"] = until_ts, message = "已启用 24 小时宽限" }
		else
			res = { ok = false, error = err, message = err, code = ecode }
		end

	else
		res = { ok = false, error = "未知操作: " .. tostring(action) }
	end
end)

if not ok_run then
	res = { ok = false, error = "接口异常: " .. tostring(err_run) }
end

print(core.json_encode(res))
