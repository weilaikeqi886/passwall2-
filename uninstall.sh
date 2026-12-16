#!/bin/sh
# PW2 口令器 V3 —— 干净卸载脚本（零残留）
# 用法：
#   sh /usr/share/pw2token/uninstall.sh          # 保留 /etc/pw2token 数据与授权
#   sh /usr/share/pw2token/uninstall.sh --purge  # 连数据与授权一起彻底删除

set -u
PURGE=0
for arg in "$@"; do
	[ "$arg" = "--purge" ] && PURGE=1
done

say() { echo "[pw2token-v3-uninstall] $*"; }

# 1. 停止服务、蓝绿 sing-box 槽位与守护进程
if [ -x /etc/init.d/pw2token ]; then
	/etc/init.d/pw2token stop >/dev/null 2>&1 || true
	/etc/init.d/pw2token disable >/dev/null 2>&1 || true
fi
if [ -f /usr/share/pw2token/cli.lua ]; then
	lua /usr/share/pw2token/cli.lua teardown >/dev/null 2>&1 || true
fi

# 兜底清理可能残留的 PID（含 cnlist）
for pf in /var/run/pw2token-daemon.pid /var/run/pw2token-redirectd.pid /var/run/pw2token-cnlist.pid /var/run/pw2token/singbox-A.pid /var/run/pw2token/singbox-B.pid; do
	if [ -f "$pf" ]; then
		pid=$(cat "$pf" 2>/dev/null)
		[ -n "$pid" ] && kill "$pid" 2>/dev/null || true
		rm -f "$pf"
	fi
done
sleep 1

# 2. 清理独立 nft 表、策略路由与 fw4 规则文件
nft delete table inet pw2t_tp >/dev/null 2>&1 || true
ip -4 rule del pref 100 fwmark 0x20000000/0x20000000 table 200 >/dev/null 2>&1 || true
ip -4 route flush table 200 >/dev/null 2>&1 || true

rm -f /etc/nftables.d/99-pw2token.nft \
	/etc/init.d/pw2token \
	/etc/hotplug.d/iface/99-pw2token \
	/usr/lib/lua/pw2token.lua \
	/usr/lib/lua/pw2license.lua \
	/usr/share/luci/menu.d/luci-app-pw2token.json \
	/usr/share/ucode/luci/controller/pw2token.uc \
	/www/cgi-bin/pw2token \
	/www/luci-static/resources/view/pw2token/main.js

rm -rf /usr/lib/lua/pw2token \
	/usr/share/pw2token \
	/www/pw2token \
	/www/luci-static/resources/view/pw2token \
	/var/run/pw2token \
	/var/run/pw2token-cnlist.lock \
	/tmp/.pw2token.lock \
	/tmp/pw2t-*.nft \
	/tmp/pw2t-req-*.json \
	/tmp/pw2t-resp-*.json \
	/tmp/pw2t-err-*.log \
	/tmp/pw2token-fw4.log \
	/tmp/pw2token-migrate.log \
	/tmp/pw2token-api.err \
	/tmp/pw2token-passwall2.log \
	/tmp/pw2token-req.json \
	/tmp/pw2token-resp.json \
	/tmp/pw2cn* \
	/tmp/hosts/pw2token

kill -HUP $(pidof dnsmasq 2>/dev/null) >/dev/null 2>&1 || true

# 3. 重载 fw4 清理所有 pw2t_* 链/集合/计数器
if command -v fw4 >/dev/null 2>&1 || [ -x /sbin/fw4 ] || [ -x /usr/sbin/fw4 ]; then
	fw4 restart >/dev/null 2>&1 || true
fi

# 4. 可选彻底删除数据与授权
if [ "$PURGE" = "1" ]; then
	rm -rf /etc/pw2token
	say "已彻底删除 /etc/pw2token（含口令/节点/授权数据）"
else
	say "已保留 /etc/pw2token（重装后授权与数据自动恢复）"
fi

rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true
say "PW2 口令器 V3 卸载完成（零残留）"
