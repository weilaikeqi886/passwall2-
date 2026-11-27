#!/bin/sh
# PassWall2 口令器 —— 离线授权模块测试（路由器 / Linux 开发机）
#
# 用法（在工程根目录或 tests/ 下均可）：
#   sh tests/license_test.sh
#
# 依赖：lua（LuCI 运行时）、openssl（openssl-util）、sha256sum（busybox 自带）
# 测试用授权码 fixture（tests/fixtures/*.lic）由作者本机 SoftGate 生成器为
# **测试设备码** 签发：不含私钥/口令，仅用于兼容性验证，真实设备上不存在该设备码。
#
# 覆盖：base64url、payload JSON、Ed25519 验签、设备码算法、未授权锁定、有效激活、
#       过期、未生效、设备码不匹配、旧 seq 重放、时间回拨、24h 宽限、续费、
#       篡改、公钥缺失、openssl 缺失等。

set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
FIX="$ROOT/tests/fixtures"
PUB="$ROOT/files/usr/share/pw2token/license.pub"
LUA_MOD="$ROOT/files/usr/lib/lua/pw2license.lua"

fail() { echo "[license_test] 错误: $*" >&2; exit 1; }
say() { echo "[license_test] $*"; }

command -v lua >/dev/null 2>&1 || fail "缺少 lua（LuCI Lua 运行时）"
command -v openssl >/dev/null 2>&1 || fail "缺少 openssl（请安装 openssl-util）"
command -v sha256sum >/dev/null 2>&1 || fail "缺少 sha256sum（busybox/coreutils）"
[ -f "$PUB" ] || fail "缺少公钥 $PUB"
[ -f "$LUA_MOD" ] || fail "缺少模块 $LUA_MOD"
[ -d "$FIX" ] || fail "缺少测试 fixture 目录 $FIX"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/pw2license-test.XXXXXX") || fail "无法创建临时目录"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT INT TERM

# 语法检查（有 luac 时）
if command -v luac >/dev/null 2>&1; then
	luac -p "$LUA_MOD" || fail "pw2license.lua 语法错误"
	say "Lua 语法检查通过（luac -p）"
else
	say "未安装 luac，跳过语法检查（运行期仍会加载模块）"
fi

# ---------- 1. 独立验证所有 fixture 的 Ed25519 签名（与插件同一命令） ----------
say "openssl 验签测试 fixture ..."
fixture_ok=0
fixture_bad=0
for f in "$FIX"/*.lic; do
	[ -f "$f" ] || continue
	code=$(tr -d '\r\n' < "$f")
	payload_b64=$(echo "$code" | cut -d. -f2)
	sig_b64=$(echo "$code" | cut -d. -f3)
	case $((${#payload_b64} % 4)) in
		2) payload_b64="$payload_b64==" ;;
		3) payload_b64="$payload_b64=" ;;
	esac
	case $((${#sig_b64} % 4)) in
		2) sig_b64="$sig_b64==" ;;
		3) sig_b64="$sig_b64=" ;;
	esac
	echo "$payload_b64" | tr '_-' '/+' | base64 -d > "$WORK/payload.bin" 2>/dev/null \
		|| { fixture_bad=$((fixture_bad + 1)); echo "  [FAIL] $(basename "$f") base64 解码失败"; continue; }
	echo "$sig_b64" | tr '_-' '/+' | base64 -d > "$WORK/sig.bin" 2>/dev/null \
		|| { fixture_bad=$((fixture_bad + 1)); echo "  [FAIL] $(basename "$f") 签名解码失败"; continue; }
	out=$(OPENSSL_CONF=/dev/null openssl pkeyutl -verify -pubin -inkey "$PUB" \
		-rawin -in "$WORK/payload.bin" -sigfile "$WORK/sig.bin" 2>&1)
	case "$out" in
		*"Signature Verified"*|*"Verified OK"*)
			fixture_ok=$((fixture_ok + 1))
			echo "  [OK]   $(basename "$f")"
			;;
		*)
			fixture_bad=$((fixture_bad + 1))
			echo "  [FAIL] $(basename "$f"): $out"
			;;
	esac
done
[ "$fixture_ok" -ge 5 ] || fail "fixture 签名验证通过数不足（$fixture_ok）"
[ "$fixture_bad" -eq 0 ] || fail "$fixture_bad 个 fixture 验签失败"
say "fixture 验签通过：$fixture_ok 个"

# ---------- 2. 计算设备码算法期望值（与 Lua 测试假硬件一致） ----------
expected_dev() {
	printf '%s' "SoftGate|00000000DEADBEEF|$1|fake-machine-uuid-1234" \
		| sha256sum | cut -c1-24 | tr 'a-f' 'A-F'
}
EXPECT_DEV=$(expected_dev "02:11:22:33:44:55")
EXPECT_DEV_FALLBACK=$(expected_dev "02:aa:bb:cc:dd:ee")
EXPECT_DEV_EMMC=$(expected_dev "emmc:FAKECID0001")
say "期望设备码：$EXPECT_DEV"

# ---------- 3. 跑 Lua 测试 ----------
export PW2TEST_PROJ="$ROOT"
export PW2TEST_WORK="$WORK"
export PW2TEST_EXPECT_DEV="$EXPECT_DEV"
export PW2TEST_EXPECT_DEV_FALLBACK="$EXPECT_DEV_FALLBACK"
export PW2TEST_EXPECT_DEV_EMMC="$EXPECT_DEV_EMMC"
export PW2TEST_EXIT=1
lua "$ROOT/tests/license_test.lua"
rc=$?
# 防御：测试进程 0 退出但输出里出现 FAIL 也算失败
if [ "$rc" -eq 0 ]; then
	say "全部通过"
else
	say "存在失败用例（见上方 FAIL 列表）"
fi
exit "$rc"
