#!/usr/bin/lua
-- PassWall2 口令器 —— 未绑定设备 HTTP 重定向服务
--
-- 未绑定设备的 TCP 80 会被 nftables 重定向到本机 2080 端口，由本进程处理：
--   * 统一返回 302 跳转到门户页（HTTP 状态 + text/html + meta refresh/JS 兜底）
--   * 不读取 /www 下任何探针文件，也不再改写 /www
--
-- 健壮性说明（0.4.1 修复）：
--   旧实现 accept 后阻塞式 recv，遇到「只建连不发请求」的客户端会卡死整个单线程服务，
--   导致端口 2080 所有后续连接超时（手机就无法自动弹出门户页）。
--   现在改为：accept 后设置超时 + 用 nixio.select 短等待尽量读掉请求头（读不到也直接响应），
--   保证任何异常客户端都不会阻塞后续连接；daemon 另做健康检查兜底。

local nixio = require "nixio"
local jsonc = require "luci.jsonc"

local STATE_FILE = "/etc/pw2token/state.json"
local LISTEN_ADDR = "0.0.0.0"
local LISTEN_PORT = 2080

local function portal_url()
	local f = io.open(STATE_FILE, "r")
	if not f then return nil end
	local raw = f:read("*a")
	f:close()
	local ok, st = pcall(jsonc.parse, raw or "")
	if not ok or type(st) ~= "table" or type(st.settings) ~= "table" then
		return nil
	end
	local ip = tostring(st.settings.lan_ip or "")
	local enabled = st.settings.enabled
	if ip == "" then return nil end
	if enabled == false then
		-- 门户关闭时强制跳转也算失败，让系统判定网络可用（204）
		return nil
	end
	return "http://" .. ip .. "/pw2token/"
end

local function build_response(url)
	if not url then
		return "HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
	end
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

-- 尽量读掉请求头（最多 8 次 × 0.3s），读不到也继续响应；
-- 这样既避免 close 时未读数据触发 RST，也绝不阻塞在某个客户端上。
local function drain_request(conn)
	for _ = 1, 8 do
		local readable = nixio.select({ conn }, nil, nil, 0.3)
		if not readable or not readable[1] then
			return
		end
		local data = conn:recv(4096)
		if not data then
			return
		end
	end
end

local function serve()
	local srv = nixio.socket("inet", "stream")
	if not srv then return nil, "创建 socket 失败" end
	-- nixio 的 setopt 要求整数参数（1 = 开启）
	pcall(srv.setopt, srv, "socket", "reuseaddr", 1)
	local ok, err = srv:bind(LISTEN_ADDR, LISTEN_PORT)
	if not ok then
		srv:close()
		return nil, "绑定端口失败: " .. tostring(err)
	end
	srv:listen(128)
	while true do
		local conn = srv:accept()
		if conn then
			pcall(conn.settimeout, conn, 2)
			pcall(drain_request, conn)
			local url = portal_url()
			local resp = build_response(url)
			pcall(conn.send, conn, resp)
			pcall(conn.close, conn)
		end
	end
end

local ok, err = serve()
if not ok then
	io.stderr:write("[pw2token-redirect] " .. tostring(err) .. "\n")
	os.exit(1)
end
