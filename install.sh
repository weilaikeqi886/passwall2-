#!/bin/sh
# PassWall2 口令器 —— 安装 / 更新脚本（在路由器上以 root 运行）
# 用法: sh install.sh
# 幂等: 重复执行即更新文件，保留已有状态（/etc/pw2token/state.json）

set -e

PKG_DIR=$(cd "$(dirname "$0")" && pwd)
FILES="$PKG_DIR/files"
MARK=__PW2TOKEN__
BACKUP_DIR=/etc/pw2token/backup/www
PORTAL_PATHS="hotspot-detect.html library/test/success.html generate_204 gen_204 connecttest.txt redirect canonical.html success.txt ncsi.txt"

say() { echo "[pw2token] $*"; }
fail() { echo "[pw2token] 错误: $*" >&2; exit 1; }

FIRST_INSTALL=0
[ -f /etc/pw2token/state.json ] || FIRST_INSTALL=1

[ "$(id -u)" = "0" ] || fail "请以 root 身份运行"
[ -d "$FILES" ] || fail "安装包不完整: 缺少 $FILES"
command -v lua >/dev/null 2>&1 || fail "缺少 lua（LuCI Lua 运行时）"
command -v nft >/dev/null 2>&1 || fail "缺少 nftables"
[ -x /usr/sbin/fw4 ] || [ -x /sbin/fw4 ] || command -v fw4 >/dev/null 2>&1 || fail "本固件不是 firewall4(nftables)，暂不支持"
[ -x /etc/init.d/dnsmasq ] || true

# 需授权版：运行时用 openssl 校验 SG1 授权码（iStoreOS 一般自带 openssl-util）。
# 缺失不阻断安装，但会在管理页显示「缺少 openssl，无法校验授权」的中文提示。
command -v openssl >/dev/null 2>&1 || say "警告: 未检测到 openssl，授权码将无法校验（请安装 openssl-util）"

# ---------- 1. 探测 LAN ----------
LAN_IF=$(uci -q get network.lan.device || true)
[ -n "$LAN_IF" ] || LAN_IF=$(uci -q get network.lan.ifname || true)
[ -n "$LAN_IF" ] || LAN_IF=br-lan
LAN_CIDR=$(ip -4 addr show "$LAN_IF" 2>/dev/null | awk '/inet /{print $2; exit}')
[ -n "$LAN_CIDR" ] || fail "无法获取 LAN 网段（$LAN_IF）"
LAN_IP=${LAN_CIDR%%/*}
say "LAN: $LAN_IF $LAN_IP ($LAN_CIDR)"

# ---------- 2. 备份 /www 原有文件（只备份第一次） ----------
mkdir -p "$BACKUP_DIR"
backup_www() {
	rel="$1"
	src="/www/$rel"
	[ -f "$src" ] || return 0
	if grep -q "$MARK" "$src" 2>/dev/null; then
		return 0
	fi
	dst="$BACKUP_DIR/$rel"
	[ -f "$dst" ] && return 0
	mkdir -p "$(dirname "$dst")"
	cp -p "$src" "$dst"
}
backup_www index.html
for p in $PORTAL_PATHS; do backup_www "$p"; done
say "已备份原有 /www 入口文件到 $BACKUP_DIR"

# ---------- 3. 安装文件 ----------
cd "$FILES"
cp -a etc/init.d/pw2token /etc/init.d/pw2token
cp -a etc/hotplug.d/iface/99-pw2token /etc/hotplug.d/iface/99-pw2token
cp -a etc/nftables.d/99-pw2token.nft /etc/nftables.d/99-pw2token.nft
mkdir -p /usr/lib/lua /usr/share/pw2token /usr/share/luci/menu.d
cp -a usr/lib/lua/pw2token.lua /usr/lib/lua/pw2token.lua
cp -a usr/lib/lua/pw2license.lua /usr/lib/lua/pw2license.lua
cp -a usr/share/pw2token/license.pub /usr/share/pw2token/license.pub
cp -a usr/share/pw2token/cli.lua /usr/share/pw2token/cli.lua
cp -a usr/share/pw2token/api.lua /usr/share/pw2token/api.lua
cp -a usr/share/pw2token/daemon.sh /usr/share/pw2token/daemon.sh
cp -a usr/share/pw2token/cnlist.sh /usr/share/pw2token/cnlist.sh
cp -a usr/share/pw2token/redirectd.lua /usr/share/pw2token/redirectd.lua
cp -a usr/share/pw2token/VERSION /usr/share/pw2token/VERSION
cp -a usr/share/pw2token/EDITION /usr/share/pw2token/EDITION
cp -a usr/share/pw2token/EDITION /usr/share/pw2token/EDITION
cp -a usr/share/luci/menu.d/luci-app-pw2token.json /usr/share/luci/menu.d/luci-app-pw2token.json
mkdir -p /usr/share/ucode/luci/controller
cp -a usr/share/ucode/luci/controller/pw2token.uc /usr/share/ucode/luci/controller/pw2token.uc
mkdir -p /www/pw2token /www/cgi-bin /www/luci-static/resources/view/pw2token
cp -a www/pw2token/index.html /www/pw2token/index.html
cp -a www/pw2token/admin.html /www/pw2token/admin.html
cp -a www/pw2token/admin.js /www/pw2token/admin.js
cp -a www/cgi-bin/pw2token /www/cgi-bin/pw2token
cp -a www/luci-static/resources/view/pw2token/main.js /www/luci-static/resources/view/pw2token/main.js
cp -a "$PKG_DIR/install.sh" /usr/share/pw2token/install.sh 2>/dev/null || true
cp -a "$PKG_DIR/uninstall.sh" /usr/share/pw2token/uninstall.sh 2>/dev/null || true

chmod 0755 /etc/init.d/pw2token /etc/hotplug.d/iface/99-pw2token \
	/usr/share/pw2token/daemon.sh /usr/share/pw2token/cnlist.sh /www/cgi-bin/pw2token
chmod 0644 /etc/nftables.d/99-pw2token.nft /usr/lib/lua/pw2token.lua \
	/usr/lib/lua/pw2license.lua /usr/share/pw2token/license.pub \
	/usr/share/pw2token/EDITION /usr/share/pw2token/cli.lua /usr/share/pw2token/api.lua /usr/share/pw2token/redirectd.lua \
	/usr/share/ucode/luci/controller/pw2token.uc \
	/usr/share/luci/menu.d/luci-app-pw2token.json \
	/www/pw2token/index.html /www/pw2token/admin.html /www/pw2token/admin.js \
	/www/luci-static/resources/view/pw2token/main.js
say "文件安装完成"

# ---------- 4. 清理旧版本写入 /www 的探针文件 ----------
# 新版本改用 302 重定向服务（/usr/share/pw2token/redirectd.lua，端口 2080），
# 不再改写 /www 下的任何文件；这里把旧版本留下的探针文件恢复/删除。
restore_legacy_www() {
	rel="$1"
	path="/www/$rel"
	backup="$BACKUP_DIR/$rel"
	[ -f "$path" ] || return 0
	grep -q "$MARK" "$path" 2>/dev/null || return 0
	if [ "$rel" = "index.html" ] && [ -f "$backup" ]; then
		cp -p "$backup" "$path"
	else
		rm -f "$path"
	fi
}
restore_legacy_www index.html
for p in $PORTAL_PATHS; do restore_legacy_www "$p"; done
rm -rf /www/library/test 2>/dev/null || true
say "已清理旧版 /www 探针文件（新版本使用 302 重定向服务，不再改动 /www）"

# ---------- 5. 首次创建状态并应用 nft / ACL ----------
if ! fw4 restart >/tmp/pw2token-fw4.log 2>&1; then
	fail "fw4 restart 失败，请检查 /tmp/pw2token-fw4.log（可先运行 uninstall.sh 回退）"
fi
sleep 1
nft list chain inet fw4 pw2t_pre >/dev/null 2>&1 || {
	tail -5 /tmp/pw2token-fw4.log 2>/dev/null
	fail "防火墙规则未加载（/etc/nftables.d/99-pw2token.nft 可能有语法错误）"
}
lua /usr/share/pw2token/cli.lua apply >/tmp/pw2token-apply.log 2>&1 || {
	say "apply 失败: $(cat /tmp/pw2token-apply.log 2>/dev/null | head -3)"
	fail "nftables/ACL 初始化失败"
}
say "nftables 与 PassWall2 ACL 初始化完成"

# 首次安装默认不开启门户，避免直接切断现有设备；在管理页或 PW2TOKEN_ENABLE=1 时开启
if [ "$FIRST_INSTALL" = "1" ] && [ "${PW2TOKEN_ENABLE:-0}" != "1" ]; then
	lua /usr/share/pw2token/cli.lua set-enabled 0 >/dev/null 2>&1 || true
	say "首次安装：强制门户默认关闭，请在管理页「设置」中开启"
fi

# 需授权版：首次安装不写入任何授权（未授权态，门户强制关闭），
# 请在管理页「授权」页复制设备码 → 用授权码生成器签发 → 粘贴导入；
# 升级安装时 /etc/pw2token/license.* 与 machine-id 会原样保留（设备码不变）。
if [ "$FIRST_INSTALL" = "1" ]; then
	say "需授权版：尚未导入授权码（功能已锁定）；管理页「授权」页可查看设备码并导入"
fi

# ---------- 6. 启动服务 ----------
/etc/init.d/pw2token enable >/dev/null 2>&1 || true
/etc/init.d/pw2token restart >/dev/null 2>&1 || true

# ---------- 7. 清理 LuCI 缓存 ----------
rm -rf /tmp/luci-indexcache* /tmp/luci-* 2>/dev/null || true

say "安装完成"
echo "----------------------------------------------"
echo " 管理入口: LuCI → 服务 → PassWall2 口令器"
echo "           http://$LAN_IP/cgi-bin/luci/admin/services/pw2token"
echo " 授权步骤: 管理页「授权」→ 复制设备码 → 用授权码生成器签发 → 粘贴授权码导入"
echo " 门户地址: http://$LAN_IP/pw2token/"
echo " 命令行:   lua /usr/share/pw2token/cli.lua status"
echo "           lua /usr/share/pw2token/cli.lua license"
echo "----------------------------------------------"
