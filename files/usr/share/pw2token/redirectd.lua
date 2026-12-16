#!/usr/bin/lua
-- PW2 口令器 V3 —— 双端口非阻塞门户 & 防切蜂窝护航服务
--
-- 彻底修复 V1/V2 的 nixio:settimeout 不存在与单线程阻塞隐患，采用纯 nixio.poll 事件循环：
--   * 端口 2080（0.0.0.0:2080）：未绑定设备 HTTP 80 重定向到此 -> 302 跳转门户页（/__pw2token_health__ 返回 204）
--   * 端口 2081（127.0.0.1:2081）：已绑定设备的国产安卓/iOS/Windows 联网探针由 sing-box 导向此端口 ->
--     本地秒回 204/Success，杜绝开启国内黑洞后手机误判「Wi-Fi无网」自动切回 4G/5G 蜂窝流量！

local nixio = require "nixio"
local jsonc = require "luci.jsonc"

local STATE_FILE = "/etc/pw2token/state.json"
local PID_FILE = "/var/run/pw2token-redirectd.pid"
local PORT_REDIRECT = 2080
local PORT_CAPTIVE = 2081

local cached_cfg, cached_mtime = nil, 0

local function write_pid()
	local ok, pid = pcall(nixio.getpid)
	if ok and pid then
		local f = io.open(PID_FILE, "w")
		if f then f:write(tostring(pid) .. "\n"); f:close() end
	end
end

local function load_portal_cfg()
	local st_stat = nixio.fs.stat(STATE_FILE)
	local mtime = st_stat and st_stat.mtime or 0
	if mtime > 0 and mtime == cached_mtime and cached_cfg then
		return cached_cfg
	end
	cached_mtime = mtime
	cached_cfg = { enabled = false, lan_ip = "", portal_domain = "c.cc" }
	local f = io.open(STATE_FILE, "r")
	if not f then return cached_cfg end
	local raw = f:read("*a")
	f:close()
	local ok, st = pcall(jsonc.parse, raw or "")
	if not ok or type(st) ~= "table" or type(st.settings) ~= "table" then return cached_cfg end
	cached_cfg.enabled = (st.settings.enabled ~= false)
	cached_cfg.lan_ip = tostring(st.settings.lan_ip or "")
	local pdom = tostring(st.settings.portal_domain or "c.cc"):lower():gsub("^%s+", ""):gsub("%s+$", "")
	cached_cfg.portal_domain = pdom
	return cached_cfg
end

local function resp_204()
	return "HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
end

local function resp_200(ctype, body)
	return "HTTP/1.1 200 OK\r\nContent-Type: " .. ctype .. "\r\nContent-Length: " .. tostring(#body)
		.. "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n" .. body
end

local function resp_portal_302(url)
	if not url then return resp_204() end
	local body = '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
		.. '<meta name="viewport" content="width=device-width,initial-scale=1">'
		.. '<meta http-equiv="refresh" content="0;url=' .. url .. '">'
		.. '<title>正在跳转</title></head>'
		.. '<body style="font-family:-apple-system,\'PingFang SC\',\'Microsoft YaHei\',sans-serif;'
		.. 'background:#0b1220;color:#e8eefc;margin:0;padding:40px 20px;text-align:center">'
		.. '<p style="font-size:16px">正在打开口令绑定页…</p>'
		.. '<p><a style="color:#6aa4ff" href="' .. url .. '">如果未自动跳转，请点这里</a></p>'
		.. '<script>location.replace(' .. string.format("%q", url) .. ');</script>'
		.. '</body></html>'
	return "HTTP/1.1 302 Found\r\n"
		.. "Location: " .. url .. "\r\n"
		.. "Content-Type: text/html; charset=utf-8\r\n"
		.. "Content-Length: " .. tostring(#body) .. "\r\n"
		.. "Cache-Control: no-store, no-cache, must-revalidate\r\n"
		.. "Pragma: no-cache\r\n"
		.. "Connection: close\r\n\r\n" .. body
end

-- 读取请求首行（非阻塞 poll，最多等待 150ms，绝不卡死其他连接）
local function read_req_head(conn)
	pcall(conn.setblocking, conn, false)
	local pset = { { fd = conn, events = nixio.poll_flags("in") } }
	local ready = nixio.poll(pset, 150)
	if ready and ready > 0 and pset[1].revents and pset[1].revents ~= 0 then
		local ok, data = pcall(conn.recv, conn, 2048)
		if ok and type(data) == "string" then return data end
	end
	return ""
end

local function send_and_close(conn, resp)
	pcall(conn.setblocking, conn, false)
	local pset = { { fd = conn, events = nixio.poll_flags("out") } }
	local ready = nixio.poll(pset, 300)
	if ready and ready > 0 then
		pcall(conn.send, conn, resp)
	end
	pcall(conn.close, conn)
end

local function handle_redirect(conn)
	local req = read_req_head(conn)
	local path = req:match("^[A-Z]+%s+([^%s]+)") or "/"
	if path == "/__pw2token_health__" then
		send_and_close(conn, resp_204())
		return
	end
	local cfg = load_portal_cfg()
	if cfg.lan_ip == "" then
		send_and_close(conn, resp_204())
		return
	end
	local host = (req:match("[Hh]ost:%s*([^\r\n]+)") or ""):lower():gsub(":%d+$", ""):gsub("%s+$", "")
	local is_short = (cfg.portal_domain ~= "" and (host == cfg.portal_domain or host == ("www." .. cfg.portal_domain)))
	if (not is_short) and (not cfg.enabled) then
		send_and_close(conn, resp_204())
		return
	end
	local url = "http://" .. cfg.lan_ip .. "/pw2token/"
	-- 透传扫码携带的 ?code=XXXXXX 参数，实现 http://c.cc/?code=407965 一步扫码换绑
	local qcode = path:match("[?&]code=([A-Za-z0-9_%-]+)")
	if qcode and #qcode > 0 and #qcode <= 32 then
		url = url .. "?code=" .. qcode
	end
	send_and_close(conn, resp_portal_302(url))
end

-- 已绑定设备防切 4G/5G 联网探针精准应答（兼容 iOS / Android / vivo / 华为 / 小米 / OPPO / Windows / Firefox）
local function handle_captive_ok(conn)
	local req = read_req_head(conn)
	local path = (req:match("^[A-Z]+%s+([^%s]+)") or "/"):lower()
	local host = (req:match("[Hh]ost:%s*([^\r\n]+)") or ""):lower()

	if path:find("hotspot%-detect", 1) or path:find("success%.html", 1) or host:find("apple%.com", 1) then
		send_and_close(conn, resp_200("text/html; charset=utf-8",
			"<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"))
	elseif path:find("connecttest%.txt", 1) or host:find("msftconnecttest", 1) then
		send_and_close(conn, resp_200("text/plain", "Microsoft Connect Test"))
	elseif path:find("ncsi%.txt", 1) then
		send_and_close(conn, resp_200("text/plain", "Microsoft NCSI"))
	elseif path:find("canonical%.html", 1) or host:find("firefox", 1) then
		send_and_close(conn, resp_200("text/html", '<meta http-equiv="refresh" content="0;url=https://support.mozilla.org/kb/captive-portal"/>'))
	elseif path:find("success%.txt", 1) then
		send_and_close(conn, resp_200("text/plain", "success\n"))
	else
		-- Android / vivo / Huawei / Xiaomi / OPPO / Google 均认可 204 No Content 为网络畅通
		send_and_close(conn, resp_204())
	end
end

local function make_listener(addr, port)
	local srv = nixio.socket("inet", "stream")
	if not srv then return nil, "创建 socket 失败" end
	pcall(srv.setopt, srv, "socket", "reuseaddr", 1)
	pcall(srv.setblocking, srv, false)
	local ok, err = srv:bind(addr, port)
	if not ok then
		srv:close()
		return nil, string.format("绑定 %s:%d 失败: %s", addr, port, tostring(err))
	end
	srv:listen(128)
	return srv
end

local function serve()
	write_pid()
	local s_redir, err1 = make_listener("0.0.0.0", PORT_REDIRECT)
	if not s_redir then return nil, err1 end
	local s_cap, err2 = make_listener("127.0.0.1", PORT_CAPTIVE)
	if not s_cap then
		s_redir:close()
		return nil, err2
	end

	local poll_in = nixio.poll_flags("in")
	while true do
		local pset = {
			{ fd = s_redir, events = poll_in },
			{ fd = s_cap,   events = poll_in },
		}
		local n = nixio.poll(pset, 1000)
		if n and n > 0 then
			if pset[1].revents and pset[1].revents ~= 0 then
				for _ = 1, 16 do
					local conn = s_redir:accept()
					if not conn then break end
					pcall(handle_redirect, conn)
				end
			end
			if pset[2].revents and pset[2].revents ~= 0 then
				for _ = 1, 16 do
					local conn = s_cap:accept()
					if not conn then break end
					pcall(handle_captive_ok, conn)
				end
			end
		end
	end
end

local ok, err = serve()
if not ok then
	io.stderr:write("[pw2token-redirectd] " .. tostring(err) .. "\n")
	os.exit(1)
end
