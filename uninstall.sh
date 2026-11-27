#!/bin/sh
# PassWall2 口令器 —— 卸载脚本（在路由器上以 root 运行）
# 用法: sh uninstall.sh [--purge]
#   默认保留 /etc/pw2token/state.json（口令与绑定记录），方便重新安装后继续使用；
#   --purge 时一并删除。

set -e
PURGE=0
[ "$1" = "--purge" ] && PURGE=1

MARK=__PW2TOKEN__
BACKUP_DIR=/etc/pw2token/backup/www
PORTAL_PATHS="hotspot-detect.html library/test/success.html generate_204 gen_204 connecttest.txt redirect canonical.html success.txt ncsi.txt"

say() { echo "[pw2token] $*"; }

[ "$(id -u)" = "0" ] || { echo "请以 root 运行" >&2; exit 1; }

# 1. 停止服务
/etc/init.d/pw2token stop >/dev/null 2>&1 || true
/etc/init.d/pw2token disable >/dev/null 2>&1 || true

# 2. 清理 PassWall2 ACL / 恢复 acl_enable
if [ -f /usr/share/pw2token/cli.lua ]; then
	lua /usr/share/pw2token/cli.lua teardown >/dev/null 2>&1 || true
fi

# 3. 移除 nft 规则
rm -f /etc/nftables.d/99-pw2token.nft
if command -v fw4 >/dev/null 2>&1; then
	fw4 restart >/dev/null 2>&1 || true
fi

# 4. 清理/恢复 /www 文件（新版本不再写 /www；仅清理旧版本遗留）
if [ -f "$BACKUP_DIR/index.html" ] && [ -f /www/index.html ] && grep -q "$MARK" /www/index.html 2>/dev/null; then
	cp -p "$BACKUP_DIR/index.html" /www/index.html
	say "已恢复 /www/index.html"
fi
for p in $PORTAL_PATHS; do
	path="/www/$p"
	if [ -f "$path" ] && grep -q "$MARK" "$path" 2>/dev/null; then
		rm -f "$path"
	fi
done
rm -rf /www/library/test 2>/dev/null || true
if [ -f /www/index.html ] && grep -q "$MARK" /www/index.html 2>/dev/null; then
	rm -f /www/index.html
fi

# 5. 删除安装的文件
rm -f /etc/init.d/pw2token
rm -f /etc/hotplug.d/iface/99-pw2token
rm -f /usr/lib/lua/pw2token.lua /usr/lib/lua/pw2license.lua
rm -rf /usr/share/pw2token
rm -f /usr/share/luci/menu.d/luci-app-pw2token.json
rm -f /usr/share/ucode/luci/controller/pw2token.uc
rm -rf /www/pw2token
rm -f /www/cgi-bin/pw2token /www/cgi-bin/pw2token-admin
rm -rf /www/luci-static/resources/view/pw2token

# 6. 状态数据
if [ "$PURGE" = "1" ]; then
	rm -rf /etc/pw2token
	say "已删除状态数据 /etc/pw2token（含授权码 / 设备码 / 口令绑定）"
else
	say "已保留状态数据 /etc/pw2token（含授权码与设备码 machine-id；--purge 可删除）"
	say "重新安装后设备码不变，无需重新签发授权码"
fi

rm -rf /tmp/luci-indexcache* /tmp/luci-* 2>/dev/null || true
say "卸载完成，刷新 LuCI 页面即可"
