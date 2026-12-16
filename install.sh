#!/bin/sh
# PW2 口令器 V3 —— 独立 sing-box 零中断版 安装 / 升级脚本
# 适用：iStoreOS 25.12.x / OpenWrt 25.12+ (firewall4/nftables, x86_64)
# 特点：幂等升级，保留 /etc/pw2token 下已有授权、设备码、口令与节点库。

set -e

PKG_DIR=$(cd "$(dirname "$0")" && pwd)
FILES="$PKG_DIR/files"
[ -d "$FILES" ] || FILES="$PKG_DIR/payload/files"
APK_DIR="$PKG_DIR/payload/packages"

say() { echo "[pw2token-v3] $*"; }
fail() { echo "[pw2token-v3] 错误: $*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || fail "请以 root 身份运行"
[ -d "$FILES" ] || fail "安装包不完整：缺少 files 目录"

FIRST_INSTALL=0
[ -f /etc/pw2token/state.json ] || FIRST_INSTALL=1

# ---------- 1. 如携带离线 apk 包（.run 安装模式），先安装精简核心依赖 ----------
if [ -d "$APK_DIR" ] && ls "$APK_DIR"/*.apk >/dev/null 2>&1; then
	NEED_APK=0
	command -v sing-box >/dev/null 2>&1 || NEED_APK=1
	command -v geoview >/dev/null 2>&1 || NEED_APK=1
	[ -f /usr/share/v2ray/geoip.dat ] && [ -f /usr/share/v2ray/geosite.dat ] || NEED_APK=1
	lua -e 'require "lyaml"' >/dev/null 2>&1 || NEED_APK=1
	if [ "$NEED_APK" = "1" ]; then
		say "检测到离线依赖包，安装 sing-box / geoview / geo 数据 / lyaml..."
		if command -v apk >/dev/null 2>&1; then
			apk add --repositories-file /dev/null --allow-untrusted "$APK_DIR"/*.apk 2>&1 || \
				apk add --allow-untrusted --no-network "$APK_DIR"/*.apk 2>&1 || \
				fail "离线安装 apk 依赖失败"
		else
			say "警告: 未检测到 apk 包管理器，跳过离线 apk 安装（假定系统已预装 sing-box）"
		fi
	else
		say "核心依赖（sing-box / geoview / geoip / geosite / lyaml）已就绪，跳过重复安装"
	fi
fi

# ---------- 2. 基础运行环境校验 ----------
command -v lua >/dev/null 2>&1 || fail "缺少 lua 运行时"
command -v nft >/dev/null 2>&1 || fail "缺少 nftables"
command -v sing-box >/dev/null 2>&1 || fail "缺少 sing-box 核心（请先安装 sing-box 1.12+）"
command -v fw4 >/dev/null 2>&1 || [ -x /sbin/fw4 ] || [ -x /usr/sbin/fw4 ] || fail "本固件不是 firewall4(nftables)"

EDITION=$(cat "$FILES/usr/share/pw2token/EDITION" 2>/dev/null | tr -d ' \r\n')
[ -n "$EDITION" ] || EDITION="licensed"
if [ "$EDITION" = "licensed" ]; then
	command -v openssl >/dev/null 2>&1 || say "警告: 未检测到 openssl，授权码验签将不可用（请安装 openssl-util）"
fi

# ---------- 3. 停止旧服务（如正在运行） ----------
if [ -x /etc/init.d/pw2token ]; then
	/etc/init.d/pw2token stop >/dev/null 2>&1 || true
fi

# ---------- 4. 拷贝 V3 文件树 ----------
mkdir -p /usr/lib/lua/pw2token /usr/share/pw2token /usr/share/luci/menu.d \
	/usr/share/ucode/luci/controller /etc/init.d /etc/hotplug.d/iface \
	/etc/nftables.d /www/pw2token /www/cgi-bin /www/luci-static/resources/view/pw2token

cp -a "$FILES/etc/init.d/pw2token" /etc/init.d/pw2token
cp -a "$FILES/etc/hotplug.d/iface/99-pw2token" /etc/hotplug.d/iface/99-pw2token
cp -a "$FILES/etc/nftables.d/99-pw2token.nft" /etc/nftables.d/99-pw2token.nft

cp -a "$FILES/usr/lib/lua/pw2token.lua" /usr/lib/lua/pw2token.lua
cp -a "$FILES/usr/lib/lua/pw2license.lua" /usr/lib/lua/pw2license.lua
cp -a "$FILES/usr/lib/lua/pw2token/"*.lua /usr/lib/lua/pw2token/

cp -a "$FILES/usr/share/pw2token/"* /usr/share/pw2token/
cp -a "$FILES/usr/share/luci/menu.d/luci-app-pw2token.json" /usr/share/luci/menu.d/luci-app-pw2token.json
cp -a "$FILES/usr/share/ucode/luci/controller/pw2token.uc" /usr/share/ucode/luci/controller/pw2token.uc

cp -a "$FILES/www/pw2token/"* /www/pw2token/
cp -a "$FILES/www/cgi-bin/pw2token" /www/cgi-bin/pw2token
cp -a "$FILES/www/luci-static/resources/view/pw2token/main.js" /www/luci-static/resources/view/pw2token/main.js

[ -f "$PKG_DIR/uninstall.sh" ] && cp -a "$PKG_DIR/uninstall.sh" /usr/share/pw2token/uninstall.sh

chmod 0755 /etc/init.d/pw2token /etc/hotplug.d/iface/99-pw2token \
	/usr/share/pw2token/daemon.sh /usr/share/pw2token/cnlist.sh \
	/usr/share/pw2token/redirectd.lua /usr/share/pw2token/cli.lua \
	/usr/share/pw2token/uninstall.sh /www/cgi-bin/pw2token 2>/dev/null || true

say "V3 程序文件已安装（版本: $(cat /usr/share/pw2token/VERSION) / ${EDITION}）"

# ---------- 5. 如本机曾运行 V1/V2 + PassWall2，平滑迁移节点并解除旧 PassWall2 ACL 冲突 ----------
if [ -f /etc/config/passwall2 ]; then
	if [ ! -f /etc/pw2token/nodes.json ]; then
		say "检测到本机存在 PassWall2 配置，自动迁移节点到独立节点库..."
		lua /usr/share/pw2token/cli.lua import-pw2 >/tmp/pw2token-migrate.log 2>&1 || true
	fi
	# 清理旧版口令器写入 PassWall2 的 pw2t_* ACL 与 pw2cn_* wrapper，避免与 V3 蓝绿 TPROXY 抢流量
	if grep -q "pw2t_\|pw2cn_" /etc/config/passwall2 2>/dev/null; then
		say "清理旧版 PassWall2 残留 ACL/wrapper 以防流量冲突..."
		for sec in $(uci show passwall2 2>/dev/null | awk -F'[.=]' '/=acl_rule$/ && $2 ~ /^pw2t_/ {print $2}' | sort -u); do
			uci -q delete "passwall2.$sec" || true
		done
		for w in $(uci show passwall2 2>/dev/null | awk -F'[.=]' '/=nodes$/ && $2 ~ /^pw2cn_/ {print $2}' | sort -u); do
			uci -q delete "passwall2.$w" || true
		done
		uci -q delete passwall2.pw2_allow 2>/dev/null || true
		uci -q delete passwall2.pw2_block 2>/dev/null || true
		uci -q delete passwall2.pw2_google 2>/dev/null || true
		uci -q delete passwall2.cn_block 2>/dev/null || true
		uci commit passwall2 2>/dev/null || true
		if [ -x /etc/init.d/passwall2 ]; then
			/etc/init.d/passwall2 stop >/dev/null 2>&1 || true
		fi
	fi
fi

# ---------- 6. 加载 fw4 规则并启动 V3 服务 ----------
if ! fw4 restart >/tmp/pw2token-fw4.log 2>&1; then
	tail -10 /tmp/pw2token-fw4.log 2>/dev/null || true
	fail "fw4 restart 失败（请检查 /etc/nftables.d/99-pw2token.nft）"
fi
nft list chain inet fw4 pw2t_pre >/dev/null 2>&1 || fail "pw2t_pre 链未加载"
nft list chain inet fw4 pw2t_fwd >/dev/null 2>&1 || fail "pw2t_fwd 链未加载"

# 首次安装默认关闭门户，避免立即锁住当前管理电脑
if [ "$FIRST_INSTALL" = "1" ] && [ "${PW2TOKEN_ENABLE:-0}" != "1" ]; then
	lua /usr/share/pw2token/cli.lua set-enabled 0 >/dev/null 2>&1 || true
fi

/etc/init.d/pw2token enable >/dev/null 2>&1 || true
/etc/init.d/pw2token restart >/dev/null 2>&1 || fail "启动 /etc/init.d/pw2token 失败"

# 清理 LuCI 缓存
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true

LAN_IP=$(lua -e 'local c=require "pw2token.core"; print(c.state.load().settings.lan_ip or "192.168.1.1")' 2>/dev/null || echo "路由器IP")
echo "=============================================="
echo " PW2 口令器 V3 安装完成（独立 sing-box 零中断版）"
echo " 版本:     $(cat /usr/share/pw2token/VERSION) (${EDITION})"
echo " 管理入口: http://${LAN_IP}/cgi-bin/luci/admin/services/pw2token"
echo " 门户地址: http://${LAN_IP}/pw2token/"
echo " 命令行:   lua /usr/share/pw2token/cli.lua status"
echo "=============================================="
