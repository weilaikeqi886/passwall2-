-- PassWall2 口令器 —— 管理接口（Lua 实现）
-- 由 ucode 控制器 /usr/share/ucode/luci/controller/pw2token.uc 调用：
--   lua /usr/share/pw2token/api.lua /tmp/pw2token-req.json
-- 请求体为 JSON 对象（参数同 URL 表单），响应打印到 stdout。
-- 鉴权由 LuCI 登录态负责，本脚本不再校验。

local core = require "pw2token"

local reqfile = arg[1]
local raw = ""
if reqfile then
	local f = io.open(reqfile, "r")
	if f then
		raw = f:read("*a") or ""
		f:close()
	end
end

local params = core.json_decode(raw)
if type(params) ~= "table" then params = {} end

local function split_list(s)
	local t = {}
	for x in tostring(s or ""):gmatch("[^,]+") do
		x = x:gsub("^%s+", ""):gsub("%s+$", "")
		if x ~= "" then t[#t + 1] = x end
	end
	return t
end

local function num(v, default)
	local n = tonumber(v)
	if n == nil then return default end
	return n
end

local action = params.action or "status"
local res = { ok = false }

local ok_run, err_run = pcall(function()
	if action == "status" then
		res = core.status()
		res.ok = true
		res.passwall2_info = core.passwall2_info()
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
			res = { ok = false, error = "授权码为空", message = "请粘贴以 SG1. 开头的授权码（或 .lic 文件内容）" }
		else
			local st, err, ecode = core.license_activate(code)
			if st then
				res = {
					ok = true,
					licensed = true,
					license = st,
					applied = st.applied ~= false,
					message = "授权已导入并生效",
					error = st.applyError,
				}
			else
				res = { ok = false, error = err, message = err, code = ecode }
			end
		end
	elseif action == "license_grace" then
		local st, err, ecode, until_ts = core.license_grace()
		if st then
			res = {
				ok = true,
				licensed = true,
				license = st,
				applied = st.applied ~= false,
				["until"] = until_ts,
				message = "已启用 24 小时宽限，请尽快续费",
			}
		else
			res = { ok = false, error = err, message = err, code = ecode }
		end
	elseif action == "nodes" then
		res = { ok = true, nodes = core.list_nodes(), passwall2 = core.passwall2_info() }
	elseif action == "list" then
		local st = core.load()
		res = {
			ok = true,
			tokens = st.tokens,
			bound = core.bound_list(st),
			settings = st.settings,
			acl = st.acl,
			nodes = core.list_nodes(),
			passwall2 = core.passwall2_info(),
		}
	elseif action == "create" then
		local tokens, err = core.create_tokens(split_list(params.nodes), num(params.count, 1), num(params.validity, 0))
		if tokens then
			res = { ok = true, tokens = tokens, count = #tokens }
		else
			res = { ok = false, error = err or "生成失败" }
		end
	elseif action == "delete" then
		local n, err = core.delete_tokens(split_list(params.ids))
		res = { ok = (err == nil), count = n or 0, error = err }
	elseif action == "unbind" then
		local n, err = core.unbind_tokens(split_list(params.ids))
		res = { ok = (err == nil), count = n or 0, error = err }
	elseif action == "unbind_batch" then
		-- 批量解绑：一次调用、一次 apply（同一批只重启一次 PassWall2）
		local n, err = core.unbind_tokens(split_list(params.ids))
		res = { ok = (err == nil), count = n or 0, error = err, message = err }
	elseif action == "rename_binding" then
		-- 修改已绑定设备的显示名：id 或 mac + name（name 为空 = 恢复自动名称）
		local info, err = core.rename_binding(params.id or params.mac, params.name)
		res = { ok = (info ~= nil), binding = info, error = err, message = err }
	elseif action == "bind" then
		-- 管理接口绑定（与门户使用同一套规则：未解绑口令被其它设备绑定时拒绝）
		local token, err, kind = core.bind(params.code, params.mac, params.ip, params.hostname)
		if not token then
			res = { ok = false, error = err, message = err, code = kind or "bind_failed" }
		else
			local ok2, err2 = core.apply()
			res = { ok = (ok2 ~= false), token = token, error = err2, message = err2 }
			if ok2 ~= false then res.bound = core.bound_list() end
		end
	elseif action == "unbind_mac" then
		local n, err = core.unbind_mac(params.mac)
		res = { ok = (err == nil), count = n or 0, error = err }
	elseif action == "extend" then
		local t, err = core.extend_token(params.id, num(params.minutes, 0))
		res = { ok = (t ~= nil), token = t, error = err }
	elseif action == "set_validity" then
		local t, err = core.set_token_validity(params.id, num(params.minutes, 0))
		res = { ok = (t ~= nil), token = t, error = err }
	elseif action == "settings_save" then
		local new = {
			enabled = (params.enabled == "1" or params.enabled == "true" or params.enabled == true),
			cn_block = (params.cn_block == "1" or params.cn_block == "true"
				or params.cn_block == true or params.cn_block == 1),
			block_webrtc = (params.block_webrtc == "1" or params.block_webrtc == "true"
				or params.block_webrtc == true or params.block_webrtc == 1),
			portal_title = params.portal_title,
			portal_desc = params.portal_desc,
			portal_footer = params.portal_footer,
			token_length = num(params.token_length, 6),
			default_validity_min = num(params.default_validity_min, 0),
			whitelist = params.whitelist,
		}
		local settings, err = core.set_settings(new)
		res = {
			ok = (settings ~= nil),
			settings = settings,
			cn_block = settings and settings.cn_block or false,
			block_webrtc = settings and settings.block_webrtc or false,
			error = err,
		}
	elseif action == "repair" then
		local ok, err = core.repair()
		res = { ok = ok and true or false, error = err }
	elseif action == "redetect_lan" then
		local ok, err, lan = core.redetect_lan()
		res = { ok = ok and true or false, error = err, lan = lan }
	elseif action == "apply" then
		local ok, err = core.apply()
		res = { ok = ok and true or false, error = err }
	elseif action == "restart_passwall2" then
		local ok = core.restart_passwall2()
		local errmsg = nil
		if not ok then errmsg = "未找到 PassWall2 服务" end
		res = { ok = ok, error = errmsg }
	else
		res = { ok = false, error = "未知操作: " .. tostring(action) }
	end
end)
if not ok_run then
	res = { ok = false, error = "接口异常: " .. tostring(err_run) }
end

print(core.json_encode(res))
