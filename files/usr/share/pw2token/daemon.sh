#!/bin/sh
# PassWall2 口令器 —— 后台同步/守护
# 每 3 秒同步状态到 nftables 集合并检查过期绑定。
# 由 /etc/init.d/pw2token 通过 procd 拉起。
#
# 0.4.1 起增加重定向服务健康检查：重定向服务是单线程 HTTP 服务，
# 若因异常客户端卡住会导致门户无法弹出；这里每 30 秒做一次
# “连接 + 发请求 + 等响应”级别探测，失败则结束该进程由 procd 重新拉起。
#
# 0.5.0（需授权版）起每 60 秒调用一次授权守卫（license-guard）：
# 授权过期/设备不符/旧码回放时自动锁定（关闭门户、清理 ACL 与 nft 集合）；
# 导入有效授权后恢复。状态未变化时守卫不做任何操作，不会重启 PassWall2。

PIDFILE=/var/run/pw2token-daemon.pid
echo $$ > "$PIDFILE"

cleanup() {
	rm -f "$PIDFILE"
	exit 0
}
trap cleanup INT TERM

CHECK_COUNTER=0
LICENSE_COUNTER=0
while :; do
	lua /usr/share/pw2token/cli.lua sync >/dev/null 2>&1

	LICENSE_COUNTER=$((LICENSE_COUNTER + 1))
	if [ "$LICENSE_COUNTER" -ge 20 ]; then
		LICENSE_COUNTER=0
		lua /usr/share/pw2token/cli.lua license-guard >/dev/null 2>&1
	fi

	CHECK_COUNTER=$((CHECK_COUNTER + 1))
	if [ "$CHECK_COUNTER" -ge 10 ]; then
		CHECK_COUNTER=0
		# 应用层探测：能建立连接、能发出请求、能在 2 秒内收到 302/204 才算健康
		if ! lua -e '
			local n = require "nixio"
			local s = n.socket("inet", "stream")
			if not s then os.exit(1) end
			s:settimeout(2)
			if not s:connect("127.0.0.1", 2080) then s:close(); os.exit(1) end
			s:send("GET /__pw2token_health__ HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
			local data = s:recv(256)
			s:close()
			if data and (data:find("302", 1, true) or data:find("204", 1, true)) then
				os.exit(0)
			end
			os.exit(1)
		' >/dev/null 2>&1; then
			logger -t pw2token "redirect service unresponsive, restart it"
			pkill -f '/usr/share/pw2token/redirectd.lua' 2>/dev/null
		fi
	fi

	sleep 3
done
