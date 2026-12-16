#!/bin/sh
# PassWall2 口令器 —— 中国国内 IPv4 CIDR 列表同步（ICMP 国内阻断数据源）
#
# 作用:
#   维护 nftables 集合 inet fw4 pw2t_cn_nets（定义在 /etc/nftables.d/99-pw2token.nft）：
#     - settings.cn_block = true  -> 集合灌入国内 CIDR（绑定设备的国内 ICMP 被 drop）
#     - settings.cn_block = false -> 清空集合（集合为空不匹配任何流量 -> ICMP 放行）
#
# 列表来源（优先 -> 备用）:
#   1. https://ipcheck.xiguanet.net/cn.zone                     （纯文本，一行一个 CIDR）
#   2. https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone
#   缓存到 /etc/pw2token/cn.zone：缺失 / 超过 7 天 / 行数过少时自动刷新；
#   下载内容逐行校验 IPv4 CIDR，排序、去重并合并重叠/相邻区间（nft interval set
#   不允许重叠元素，合并可避免 `nft -f` 整批失败）。
#
# 用法（由 /etc/init.d/pw2token 以 procd 独立实例每 60s 调用一次）:
#   cnlist.sh loop        常驻循环：立即同步一次，之后每 60s 一次
#   cnlist.sh sync        立即同步一次（幂等，适合人工/测试调用）
#   cnlist.sh status      查看开关、缓存、nft set 现状
#   cnlist.sh flush       强制清空 nft set（仅供调试；正常关闭请用管理页开关）
#
# 调试/测试环境变量:
#   PW2T_CN_FIXTURE=<file>     用本地文件代替下载（测试用，放宽行数阈值）
#   PW2T_CN_PRIMARY=<url>      覆盖首选源
#   PW2T_CN_FALLBACK=<url>     覆盖备用源
#   PW2T_CN_REFRESH_SEC=<n>    缓存有效期（默认 604800 = 7 天）
#   PW2T_CN_MIN_LINES=<n>      缓存最少行数阈值（默认 1000）
#   PW2T_CN_VERBOSE=1          输出调试信息（人工运行时用）
#
# 退出码（sync）: 0=已同步/无需同步（含网络失败但有旧缓存），1=失败（无可用列表）

STATE=/etc/pw2token/state.json
DIR=/etc/pw2token
CACHE=$DIR/cn.zone
STAMP=$DIR/cn.zone.ts
APPLIED=$DIR/cn.zone.applied
TMP=/tmp/pw2cn
LOCK=/var/run/pw2token-cnlist.lock
LOCK_WAIT=20
SET=pw2t_cn_nets
NFT_BATCH=/tmp/pw2cn_apply.nft
NFT_ERR=/tmp/pw2cn_apply.err
CHUNK=400

# 说明：显式传入空值可禁用对应来源（如 PW2T_CN_FALLBACK= 只测首选源）
PRIMARY=${PW2T_CN_PRIMARY-https://ipcheck.xiguanet.net/cn.zone}
FALLBACK=${PW2T_CN_FALLBACK-https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone}
FIXTURE=${PW2T_CN_FIXTURE-}
REFRESH_SEC=${PW2T_CN_REFRESH_SEC:-604800}
MIN_LINES=${PW2T_CN_MIN_LINES:-1000}
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36'

log() {
	[ -n "$PW2T_CN_VERBOSE" ] && echo "[cnlist] $*" >&2
	logger -t pw2token-cn "$*" 2>/dev/null || true
	return 0
}

# ---------------------------------------------------------------------------
# 基础
# ---------------------------------------------------------------------------

now() { date +%s 2>/dev/null || echo 0; }

set_exists() {
	nft list set inet fw4 "$SET" >/dev/null 2>&1
}

# nft set 当前元素数（优先 jsonfilter 精确解析）
set_count() {
	cnt=0
	if command -v jsonfilter >/dev/null 2>&1; then
		cnt=$(nft -j list set inet fw4 "$SET" 2>/dev/null \
			| jsonfilter -e '@.nftables[*].set.elem[*]' 2>/dev/null | grep -c . 2>/dev/null)
	else
		cnt=$(nft list set inet fw4 "$SET" 2>/dev/null \
			| grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?' | grep -c . 2>/dev/null)
	fi
	printf '%s\n' "${cnt:-0}"
}

cn_block_on() {
	if command -v jsonfilter >/dev/null 2>&1; then
		# 注意：jsonfilter 从文件读取必须用 -i（直接跟路径会等 stdin 导致挂起）
		out=$(jsonfilter -i "$STATE" -e '@.settings.cn_block' 2>/dev/null)
		case "$out" in
			true|1) return 0 ;;
			false|0) return 1 ;;
		esac
	fi
	grep -q '"cn_block"[[:space:]]*:[[:space:]]*true' "$STATE" 2>/dev/null
}

md5_of() {
	if command -v md5sum >/dev/null 2>&1; then
		md5sum "$1" | awk '{print $1}'
	else
		cksum "$1" | awk '{print $1 "-" $2}'
	fi
}

acquire_lock() {
	i=0
	while ! mkdir "$LOCK" 2>/dev/null; do
		pid=$(cat "$LOCK/pid" 2>/dev/null)
		if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
			rm -rf "$LOCK"
			continue
		fi
		i=$((i + 1))
		[ "$i" -gt "$LOCK_WAIT" ] && return 1
		sleep 1
	done
	echo $$ > "$LOCK/pid"
	return 0
}

release_lock() {
	rm -rf "$LOCK"
}

# ---------------------------------------------------------------------------
# 列表规范化：逐行校验 IPv4 CIDR，输出「排序、去重、合并重叠/相邻」的 CIDR
#   用法: normalize <源文件> <输出文件>
#   返回 0=成功（输出行数在 stdout 外的全局变量 NORM_COUNT）
# ---------------------------------------------------------------------------

normalize() {
	src=$1
	dst=$2
	rm -f "$dst"
	awk '
		function ip2int(s,   a) {
			split(s, a, ".")
			return a[1] * 16777216 + a[2] * 65536 + a[3] * 256 + a[4]
		}
		{
			line = $0
			gsub(/\r/, "", line)
			sub(/#.*/, "", line)
			gsub(/^[ \t]+|[ \t]+$/, "", line)
			if (line == "") next
			if (line !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) next
			split(line, p, "/")
			ip = p[1]
			plen = (p[2] == "" ? 32 : p[2] + 0)
			split(ip, o, ".")
			ok = 1
			for (i = 1; i <= 4; i++) if (o[i] + 0 > 255) ok = 0
			if (plen < 0 || plen > 32) ok = 0
			if (!ok) next
			s = ip2int(ip)
			size = 2 ^ (32 - plen)
			if (s % size != 0) next     # 主机位非 0 的非法 CIDR
			printf "%.0f %.0f\n", s, s + size - 1
		}
	' "$src" 2>/dev/null \
		| LC_ALL=C sort -n -k1,1 -k2,2 2>/dev/null \
		| awk '
		function int2ip(n,   a, b, c, d) {
			a = int(n / 16777216); n -= a * 16777216
			b = int(n / 65536);    n -= b * 65536
			c = int(n / 256);      d = n - c * 256
			return a "." b "." c "." d
		}
		function emit(s, e,   size, plen, t) {
			while (s <= e) {
				size = 1
				while (s % (size * 2) == 0 && s + size * 2 - 1 <= e) size *= 2
				plen = 32
				t = size
				while (t > 1) { t /= 2; plen-- }
				print int2ip(s) "/" plen
				s += size
			}
		}
		NR == 1 { cs = $1; ce = $2; next }
		{
			if ($1 <= ce + 1) { if ($2 > ce) ce = $2 }
			else { emit(cs, ce); cs = $1; ce = $2 }
		}
		END { if (NR > 0) emit(cs, ce) }
	' > "$dst" 2>/dev/null

	NORM_COUNT=$(wc -l < "$dst" 2>/dev/null | awk '{print $1 + 0}')
	[ "${NORM_COUNT:-0}" -gt 0 ]
}

# ---------------------------------------------------------------------------
# 下载 / 刷新缓存
# ---------------------------------------------------------------------------

dl() {
	url=$1
	out=$2
	rm -f "$out"
	case "$url" in
		file://*)
			cp "${url#file://}" "$out" 2>/dev/null || return 1
			;;
		http://*|https://*)
			if command -v curl >/dev/null 2>&1; then
				curl -fsSL --connect-timeout 8 -m 40 -A "$UA" -o "$out" "$url" 2>/dev/null || return 1
			elif command -v wget >/dev/null 2>&1; then
				wget -q -T 20 -U "$UA" -O "$out" "$url" 2>/dev/null || return 1
			else
				return 1
			fi
			;;
		*)
			return 1
			;;
	esac
	[ -s "$out" ]
}

# 用本地 fixture 刷新缓存（测试用）
refresh_from_fixture() {
	[ -f "$FIXTURE" ] || { log "fixture 不存在: $FIXTURE"; return 1; }
	normalize "$FIXTURE" "$TMP.zone" || { log "fixture 无有效 CIDR: $FIXTURE"; return 1; }
	mv "$TMP.zone" "$CACHE" || return 1
	now > "$STAMP"
	log "已按 fixture 更新列表: $FIXTURE（$NORM_COUNT 条）"
	return 0
}

# 依次尝试首选源/备用源刷新缓存
refresh_from_network() {
	for url in "$PRIMARY" "$FALLBACK"; do
		[ -n "$url" ] || continue
		if ! dl "$url" "$TMP.raw"; then
			log "下载失败: $url"
			continue
		fi
		if ! normalize "$TMP.raw" "$TMP.zone"; then
			log "列表无效（无有效 IPv4 CIDR）: $url"
			continue
		fi
		if [ "${NORM_COUNT:-0}" -lt "$MIN_LINES" ]; then
			log "列表行数过少（$NORM_COUNT < $MIN_LINES），弃用: $url"
			continue
		fi
		mv "$TMP.zone" "$CACHE" || return 1
		now > "$STAMP"
		rm -f "$TMP.raw"
		log "已刷新国内 CIDR 列表: 来源=$url 规范化后=$NORM_COUNT 条"
		return 0
	done
	return 1
}

cache_age() {
	[ -f "$CACHE" ] || { echo 999999999; return; }
	stamp=$(cat "$STAMP" 2>/dev/null)
	[ -n "$stamp" ] || stamp=0
	if [ "$stamp" -le 0 ] 2>/dev/null; then
		# 无时间戳时退回文件 mtime
		stamp=$(stat -c %Y "$CACHE" 2>/dev/null || echo 0)
	fi
	[ "$stamp" -gt 0 ] 2>/dev/null || { echo 999999999; return; }
	echo $(( $(now) - stamp ))
}

cache_lines() {
	[ -f "$CACHE" ] || { echo 0; return; }
	wc -l < "$CACHE" 2>/dev/null | awk '{print $1 + 0}'
}

ensure_cache() {
	if [ -n "$FIXTURE" ]; then
		refresh_from_fixture && return 0
		[ -f "$CACHE" ] && return 0
		return 1
	fi
	need=0
	[ -f "$CACHE" ] || need=1
	lines=$(cache_lines)
	[ "${lines:-0}" -lt "$MIN_LINES" ] && need=1
	age=$(cache_age)
	[ "${age:-0}" -gt "$REFRESH_SEC" ] && need=1
	if [ "$need" = "1" ]; then
		refresh_from_network || log "刷新失败，继续使用旧缓存（若有）"
	fi
	[ -f "$CACHE" ]
}

# ---------------------------------------------------------------------------
# nft set 应用
# ---------------------------------------------------------------------------

# 生成 nft -f 批处理文件（flush + 分块 add element，避免单行过长）
build_batch() {
	rm -f "$NFT_BATCH"
	awk -v chunk="$CHUNK" -v setname="$SET" '
		BEGIN { printf "flush set inet fw4 %s\n", setname }
		{
			acc = (length(acc) ? acc ", " : "") $0
			n++
			if (n % chunk == 0) { printf "add element inet fw4 %s { %s }\n", setname, acc; acc = "" }
		}
		END { if (n > 0 && n % chunk != 0) printf "add element inet fw4 %s { %s }\n", setname, acc }
	' "$TMP.norm" > "$NFT_BATCH" 2>/dev/null
	[ -s "$NFT_BATCH" ]
}

applied_matches() {
	[ -f "$APPLIED" ] || return 1
	# shellcheck disable=SC2046
	set -- $(cat "$APPLIED" 2>/dev/null)
	[ "$1" = "$APPLIED_MD5" ] && [ "$2" = "$APPLIED_COUNT" ]
}

write_applied() {
	printf '%s %s %s\n' "$APPLIED_MD5" "$APPLIED_COUNT" "$(now)" > "$APPLIED.tmp" 2>/dev/null \
		&& mv "$APPLIED.tmp" "$APPLIED"
}

# 返回: 0=成功/无需操作 1=失败
apply_set() {
	set_exists || { log "nft 集合 inet fw4 $SET 不存在（fw4 未加载 include？）"; return 1; }
	# 用规范化文件整体 md5 做变更检测（内容变化才重建）
	APPLIED_MD5=$(md5_of "$TMP.norm")
	APPLIED_COUNT=$(wc -l < "$TMP.norm" | awk '{print $1 + 0}')
	cur=$(set_count)
	cur=${cur:-0}
	if [ "$cur" = "$APPLIED_COUNT" ] && applied_matches; then
		return 0
	fi
	if ! build_batch; then
		log "生成 nft 批处理失败"
		return 1
	fi
	if ! nft -f "$NFT_BATCH" >"$NFT_ERR" 2>&1; then
		log "nft 应用失败: $(tail -2 "$NFT_ERR" 2>/dev/null | tr '\n' ' ')"
		return 1
	fi
	new=$(set_count)
	new=${new:-0}
	if [ "$new" != "$APPLIED_COUNT" ]; then
		log "警告: set 元素数 $new != 列表条数 $APPLIED_COUNT"
		return 1
	fi
	write_applied
	log "已应用国内 CIDR 集合: $new 条（绑定设备国内 ICMP 已阻断）"
	return 0
}

flush_set() {
	if set_exists; then
		cur=$(set_count)
		if [ "${cur:-0}" -gt 0 ]; then
			if nft flush set inet fw4 "$SET" 2>/dev/null; then
				rm -f "$APPLIED"
				log "cn_block=false：已清空 $SET（$cur 条）"
			else
				log "清空 nft 集合失败: $SET"
				return 1
			fi
		else
			rm -f "$APPLIED" 2>/dev/null
		fi
	else
		rm -f "$APPLIED" 2>/dev/null
	fi
	return 0
}

# ---------------------------------------------------------------------------
# 同步主流程
# ---------------------------------------------------------------------------

sync_once() {
	mkdir -p "$DIR" 2>/dev/null

	if ! cn_block_on; then
		flush_set
		return 0
	fi

	if ! ensure_cache; then
		log "无可用国内 CIDR 列表（首次下载失败且无缓存），本次跳过"
		return 1
	fi

	# 使用前再规范化一次（缓存可能被人工替换为未规范化的原始列表）
	normalize "$CACHE" "$TMP.norm" || { log "缓存无有效 CIDR: $CACHE"; return 1; }
	lines=${NORM_COUNT:-0}
	if [ -z "$FIXTURE" ] && [ "$lines" -lt "$MIN_LINES" ]; then
		log "缓存行数过少（$lines < $MIN_LINES），尝试刷新"
		refresh_from_network || true
		normalize "$CACHE" "$TMP.norm" || { log "刷新后仍无有效列表"; return 1; }
		lines=${NORM_COUNT:-0}
		if [ -z "$FIXTURE" ] && [ "$lines" -lt "$MIN_LINES" ]; then
			log "缓存行数仍过少（$lines），保留现有 nft set 不动"
			return 1
		fi
	fi

	apply_set
}

status() {
	on=0
	cn_block_on && on=1
	echo "cn_block        : $on"
	if [ -n "$FIXTURE" ]; then
		echo "fixture         : $FIXTURE"
	else
		echo "source primary  : $PRIMARY"
		echo "source fallback : $FALLBACK"
	fi
	if [ -f "$CACHE" ]; then
		echo "cache           : $CACHE  lines=$(cache_lines)  age_sec=$(cache_age)  md5=$(md5_of "$CACHE")"
	else
		echo "cache           : 缺失（$CACHE）"
	fi
	if [ -f "$APPLIED" ]; then
		echo "applied         : $(cat "$APPLIED" 2>/dev/null)"
	else
		echo "applied         : 无记录"
	fi
	if set_exists; then
		echo "nft set         : inet fw4 $SET  元素=$(set_count)"
	else
		echo "nft set         : 不存在（inet fw4 $SET）"
	fi
	echo "refresh policy  : ${REFRESH_SEC}s / min ${MIN_LINES} lines"
	echo "loop interval   : 60s (procd instance cnlist)"
}

usage() {
	cat <<'EOF'
用法: cnlist.sh <sync|loop|status|flush>
  sync    立即同步一次（幂等）
  loop    常驻循环，每 60s 同步一次（由 procd 调用）
  status  查看开关/缓存/nft set 状态
  flush   强制清空 nft set（调试用；正常关闭请用管理页「阻断国内域名/IP」开关）
EOF
}

main() {
	mode=${1:-sync}
	case "$mode" in
		sync)
			if ! acquire_lock; then
				log "另一个 cnlist 实例正在运行，跳过"
				return 0
			fi
			trap 'release_lock' EXIT INT TERM
			sync_once
			rc=$?
			release_lock
			trap - EXIT INT TERM
			return $rc
			;;
		loop)
			mkdir -p /var/run 2>/dev/null
			echo $$ > /var/run/pw2token-cnlist.pid
			trap 'rm -f /var/run/pw2token-cnlist.pid; exit 0' TERM INT
			log "国内 CIDR 列表同步循环已启动（每 60s）"
			while :; do
				if acquire_lock; then
					sync_once >/dev/null 2>&1 || true
					release_lock
				fi
				sleep 60 &
				wait $! 2>/dev/null || true
			done
			;;
		status)
			status
			return 0
			;;
		flush)
			if ! acquire_lock; then
				log "另一个 cnlist 实例正在运行，跳过"
				return 0
			fi
			trap 'release_lock' EXIT INT TERM
			if set_exists; then
				nft flush set inet fw4 "$SET" 2>/dev/null
				rm -f "$APPLIED"
				log "已清空 $SET（调试操作）"
			fi
			release_lock
			trap - EXIT INT TERM
			return 0
			;;
		-h|--help|help)
			usage
			return 0
			;;
		*)
			usage >&2
			return 2
			;;
	esac
}

main "$@"
