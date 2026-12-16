#!/bin/sh
# PW2 口令器 V3 —— 轻量事件驱动守护进程
# 由 /etc/init.d/pw2token 通过 procd 拉起。
#
# 彻底修复 V1/V2 的两大隐患：
#   1. sync 改为每 5 秒检查一次且采用配置哈希比对，无变化 0 刷 nftables、0 写磁盘；
#      同时负责蓝绿旧槽位平滑排空、sing-box 异常自愈与过期解绑；
#   2. redirectd 健康检查改用纯 curl/nixio.poll 非阻塞探测 + PID 文件精准重启，
#      告别 nixio:settimeout 报错与缺失 pkill 导致的 syslog 无限刷屏；
#   3. 每 60 秒调度一次低频错峰后台巡检（检测出口 IP 漂移与节点存活）。

PIDFILE=/var/run/pw2token-daemon.pid
REDIR_PIDFILE=/var/run/pw2token-redirectd.pid
echo $$ > "$PIDFILE"

CHILD_PID=""
cleanup() {
	[ -n "$CHILD_PID" ] && kill "$CHILD_PID" 2>/dev/null || true
	rm -f "$PIDFILE"
	exit 0
}
trap cleanup INT TERM

CHECK_COUNTER=0
PATROL_COUNTER=0

check_redirectd() {
	if command -v curl >/dev/null 2>&1; then
		code=$(curl -sS --connect-timeout 1 -m 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:2080/__pw2token_health__ 2>/dev/null)
		[ "$code" = "204" ] || [ "$code" = "302" ] && return 0
		return 1
	fi
	lua -e '
		local U = require "pw2token.util"
		os.exit(U.tcp_probe("127.0.0.1", 2080, 1500) and 0 or 1)
	' >/dev/null 2>&1
}

restart_redirectd() {
	logger -t pw2token "redirectd unresponsive, restarting via PID file"
	if [ -f "$REDIR_PIDFILE" ]; then
		rpid=$(cat "$REDIR_PIDFILE" 2>/dev/null)
		[ -n "$rpid" ] && kill "$rpid" 2>/dev/null || true
	fi
}

while :; do
	lua /usr/share/pw2token/cli.lua sync >/dev/null 2>&1

	CHECK_COUNTER=$((CHECK_COUNTER + 1))
	if [ "$CHECK_COUNTER" -ge 6 ]; then
		CHECK_COUNTER=0
		if ! check_redirectd; then
			restart_redirectd
		fi
	fi

	PATROL_COUNTER=$((PATROL_COUNTER + 1))
	if [ "$PATROL_COUNTER" -ge 12 ]; then
		PATROL_COUNTER=0
		lua /usr/share/pw2token/cli.lua patrol >/dev/null 2>&1 &
		CHILD_PID=$!
		wait "$CHILD_PID" 2>/dev/null || true
		CHILD_PID=""
	fi

	sleep 5 &
	CHILD_PID=$!
	wait "$CHILD_PID" 2>/dev/null || true
	CHILD_PID=""
done
