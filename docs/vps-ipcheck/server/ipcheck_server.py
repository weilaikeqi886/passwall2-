#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ipcheck.xiguanet.net —— 中文 IP 检测页 + JSON API 后端

纯 Python 3 标准库实现（无第三方依赖），同时监听 HTTP(:80) 与 HTTPS(:443，
证书存在时)。前置 Cloudflare 橙云，本服务作为源站；同时也可直连源站访问。

目录结构（部署在 VPS /opt/ipcheck/）：
    ipcheck_server.py        本文件
    www/index.html           页面
    data/records.json        IP 记录库（JSON map：网段 -> 标签数组，热加载）
    data/cn.zone             中国国内 IPv4 CIDR 列表（由 update-cn-zone.sh 每日更新）
    acme-webroot/            Let's Encrypt HTTP-01 验签目录
    tls/fullchain.pem        TLS 证书链（由 acme.sh 安装）
    tls/privkey.pem          TLS 私钥

对外接口：
    GET  /               中文 IP 检测页（含 IP 记录查询）
    GET  /api/ip         JSON: {ok, ip, country, country_code, region, city,
                               isp, asn, org, timezone, cf_colo, source}
    GET  /api/lookup     JSON: 按 /24 查询 IP 记录标签
                         ?ip=38.71.115.123 / ?cidr=38.71.115.0%2F24
                         命中: {ok:true, matched:true, segment, tags:[...]}
                         未命中: {ok:true, matched:false, segment, tags:[]}
                         非法输入: HTTP 400 {ok:false, error:"invalid_input", message}
    GET  /api/health     健康检查（含记录数、cn.zone 状态）
    GET  /cn.zone       中国国内 IPv4 CIDR 列表（text/plain，一行一个，no-store）
    GET  /.well-known/acme-challenge/<token>   ACME 验证文件

环境变量（均有默认值）：
    HTTP_PORT=80  HTTPS_PORT=443  GEO_CACHE_TTL=600  GEO_TIMEOUT=4
    ALLOWED_HOSTS=ipcheck.xiguanet.net
    RECORDS_PATH=/opt/ipcheck/data/records.json
    CN_ZONE_PATH=/opt/ipcheck/data/cn.zone
"""

import http.server
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request

APP_DIR = os.path.dirname(os.path.abspath(__file__))
WWW_DIR = os.path.join(APP_DIR, "www")
DATA_DIR = os.path.join(APP_DIR, "data")
ACME_DIR = os.path.join(APP_DIR, "acme-webroot")
TLS_CERT = os.path.join(APP_DIR, "tls", "fullchain.pem")
TLS_KEY = os.path.join(APP_DIR, "tls", "privkey.pem")
RECORDS_PATH = (os.environ.get("RECORDS_PATH") or
                os.path.join(DATA_DIR, "records.json"))
CN_ZONE_PATH = (os.environ.get("CN_ZONE_PATH") or
                os.path.join(DATA_DIR, "cn.zone"))
MAX_CN_ZONE_BYTES = 8 * 1024 * 1024     # 防御性上限：cn.zone 正常约 90 KB

HTTP_PORT = int(os.environ.get("HTTP_PORT", "80"))
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "443"))
GEO_CACHE_TTL = int(os.environ.get("GEO_CACHE_TTL", "600"))       # 秒
GEO_TIMEOUT = float(os.environ.get("GEO_TIMEOUT", "4"))
GEO_CACHE_MAX = 5000
ALLOWED_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("ALLOWED_HOSTS", "ipcheck.xiguanet.net,xiguanet.net").split(",")
    if h.strip()
}
SERVER_NAME = "ipcheck/1.1"

# ip-api.com 免费接口（http，中文；免费版不支持 https）
GEO_API = ("http://ip-api.com/json/{ip}?lang=zh-CN"
           "&fields=status,message,country,countryCode,region,regionName,city,"
           "timezone,isp,org,as,query")
# 备用：ipwho.is（https，免费，支持中文）
GEO_API_FALLBACK = "https://ipwho.is/{ip}?lang=zh-CN"

_state = {"started": time.time(), "geo_ok": 0, "geo_fail": 0}


# --------------------------------------------------------------------------
# GeoIP 查询 + 10 分钟内存缓存
# --------------------------------------------------------------------------
_cache = {}
_cache_lock = threading.Lock()


def _cache_get(ip):
    now = time.time()
    with _cache_lock:
        item = _cache.get(ip)
        if not item:
            return None
        # 缓存里存的是 (expire_ts, payload)；geo_ok=False 的负缓存短一些
        expire, payload = item
        if now >= expire:
            _cache.pop(ip, None)
            return None
        return payload


def _cache_put(ip, payload, ok):
    ttl = GEO_CACHE_TTL if ok else min(60, GEO_CACHE_TTL)
    with _cache_lock:
        if len(_cache) >= GEO_CACHE_MAX:
            # 简单淘汰：清理已过期项，仍超限则丢掉最早插入的 1/4
            now = time.time()
            for k in [k for k, v in _cache.items() if v[0] <= now]:
                _cache.pop(k, None)
            if len(_cache) >= GEO_CACHE_MAX:
                for k in list(_cache.keys())[: GEO_CACHE_MAX // 4]:
                    _cache.pop(k, None)
        _cache[ip] = (time.time() + ttl, payload)


def _empty_geo():
    return {
        "country": "", "country_code": "", "region": "", "city": "",
        "isp": "", "asn": "", "org": "", "timezone": "",
    }


def _http_json(url, timeout):
    req = urllib.request.Request(url, headers={
        "User-Agent": SERVER_NAME,
        "Accept": "application/json",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(64 * 1024)
    return json.loads(raw.decode("utf-8", "replace"))


def _fetch_geo_ipapi(ip):
    data = _http_json(GEO_API.format(ip=urllib.parse.quote(ip, safe="")), GEO_TIMEOUT)
    if data.get("status") != "success":
        return None
    asn = ""
    as_field = (data.get("as") or "").strip()
    if as_field:
        asn = as_field.split()[0]
    geo = _empty_geo()
    geo.update({
        "country": data.get("country") or "",
        "country_code": (data.get("countryCode") or "").upper(),
        "region": data.get("regionName") or "",
        "city": data.get("city") or "",
        "isp": data.get("isp") or "",
        "asn": asn,
        "org": data.get("org") or "",
        "timezone": data.get("timezone") or "",
    })
    return geo


def _fetch_geo_ipwhois(ip):
    data = _http_json(GEO_API_FALLBACK.format(ip=urllib.parse.quote(ip, safe="")),
                      GEO_TIMEOUT)
    if not data.get("success"):
        return None
    conn = data.get("connection") or {}
    tz = data.get("timezone") or {}
    asn = conn.get("asn")
    geo = _empty_geo()
    geo.update({
        "country": data.get("country") or "",
        "country_code": (data.get("country_code") or "").upper(),
        "region": data.get("region") or "",
        "city": data.get("city") or "",
        "isp": conn.get("isp") or "",
        "asn": ("AS%s" % asn) if asn else "",
        "org": conn.get("org") or "",
        "timezone": tz.get("id") or "",
    })
    return geo


def geo_lookup(ip):
    """查询 IP 归属信息；命中缓存直接返回。查询失败返回空字段（IP 照常返回）。"""
    cached = _cache_get(ip)
    if cached is not None:
        return cached

    # 内网/保留地址不做外部查询
    try:
        addr = ipaddress.ip_address(ip)
        if not addr.is_global:
            geo = _empty_geo()
            _cache_put(ip, geo, False)
            return geo
    except ValueError:
        geo = _empty_geo()
        return geo

    geo = None
    for fetcher in (_fetch_geo_ipapi, _fetch_geo_ipwhois):
        try:
            geo = fetcher(ip)
            if geo:
                _state["geo_ok"] += 1
                break
        except Exception as exc:  # noqa: BLE001 —— 外部接口失败不能影响主流程
            log("geoip %s via %s failed: %r" % (ip, fetcher.__name__, exc))
    if not geo:
        _state["geo_fail"] += 1
        geo = _empty_geo()
        _cache_put(ip, geo, False)
        return geo
    _cache_put(ip, geo, True)
    return geo


# --------------------------------------------------------------------------
# IP 记录库（records.json）：按 /24 匹配，文件变更热加载
# --------------------------------------------------------------------------
_RE_IPV4_FULL = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_RE_C_SEGMENT = re.compile(
    r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\.(?:[xX*]|\d{1,3}))?$")

_records_lock = threading.Lock()
_records_state = {"sig": None, "map": {}, "error": "", "loaded_at": 0.0, "count": 0}


def parse_query(value):
    """解析查询输入 -> (segment 或 None, 错误提示 或 None)。

    支持：38.71.115.X / 38.71.115.* / 38.71.115.0/24 / 38.71.115.0 /
          38.71.115.123 / 38.71.115（都归一化到 a.b.c.0/24）
    """
    s = (value or "").strip()
    if not s:
        return None, "请输入要查询的 IP 或网段"
    if len(s) > 120 or any(ch.isspace() for ch in s):
        return None, "输入内容过长或包含空白字符"
    if ":" in s:
        return None, "目前仅支持 IPv4（C 段 / /24 网段）查询"
    if "/" in s:
        net_part, _, plen = s.partition("/")
        plen = plen.strip()
        if not plen.isdigit():
            return None, "网段格式不正确，示例：38.71.115.0/24"
        if int(plen) != 24:
            return None, "目前仅支持 /24 网段的记录匹配"
        s = net_part.strip()
    match = _RE_IPV4_FULL.match(s)
    if match:
        octets = [int(x) for x in match.groups()]
    else:
        match = _RE_C_SEGMENT.match(s)
        if not match:
            return None, "格式不正确：支持 38.71.115.X、38.71.115.0/24 或完整 IPv4"
        octets = [int(x) for x in match.groups()]
    if any(o > 255 for o in octets):
        return None, "IP 各段应在 0-255 之间"
    return "%d.%d.%d.0/24" % (octets[0], octets[1], octets[2]), None


def _parse_tags(value):
    """把 records.json 的值统一成字符串数组（容错：字符串 / 数组 / {tags:[...]}）。"""
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, list):
        items = value
    elif isinstance(value, dict):
        inner = value.get("tags")
        items = inner if isinstance(inner, list) else ([inner] if inner else [])
    else:
        items = []
    tags = []
    for item in items:
        if not isinstance(item, str):
            continue
        tag = item.strip()
        if not tag:
            continue
        if len(tag) > 40:       # 防止页面被超长标签撑破
            tag = tag[:40]
        if tag not in tags:
            tags.append(tag)
        if len(tags) >= 20:
            break
    return tags


def load_records(force=False):
    """读取 records.json；mtime/size 变化时重新加载。解析失败保留上一次成功结果。"""
    try:
        stat = os.stat(RECORDS_PATH)
        sig = (stat.st_mtime_ns, stat.st_size)
    except OSError:
        sig = None

    with _records_lock:
        state = _records_state
        if sig is None:
            if state["sig"] is not None:
                state.update(sig=None, map={}, error="records.json 不存在",
                             loaded_at=time.time(), count=0)
            return state["map"]
        if sig == state["sig"]:
            return state["map"]

        try:
            # utf-8-sig：容忍用 Windows 编辑器保存时带 BOM 的 records.json
            with open(RECORDS_PATH, "r", encoding="utf-8-sig") as fh:
                raw = json.load(fh)
            if not isinstance(raw, dict):
                raise ValueError("根节点必须是 JSON 对象：{\"a.b.c.0/24\": [\"标签\"]}")
            mapping = {}
            for key, value in raw.items():
                segment, err = parse_query(str(key))
                if err:
                    log("records: 忽略无效网段键 %r（%s）" % (key, err))
                    continue
                tags = _parse_tags(value)
                if tags:
                    mapping[segment] = tags
        except Exception as exc:  # noqa: BLE001 —— 坏文件不能影响页面/API
            state.update(sig=sig, error="解析失败：%r" % (exc,), loaded_at=time.time())
            log("records: %s，保留上一次成功加载的 %d 条记录"
                % (state["error"], len(state["map"])))
            return state["map"]

        state.update(sig=sig, map=mapping, error="", loaded_at=time.time(),
                     count=len(mapping))
        log("records: 已加载 %d 条网段记录（%s）" % (len(mapping), RECORDS_PATH))
        return mapping


def records_lookup(value):
    """供 /api/lookup 使用：返回 JSON 可序列化的结果字典。"""
    segment, err = parse_query(value)
    if err:
        return {"ok": False, "error": "invalid_input", "message": err}
    tags = list(load_records().get(segment) or [])
    return {
        "ok": True,
        "matched": bool(tags),
        "segment": segment,
        "tags": tags,
    }


# --------------------------------------------------------------------------
# cn.zone（中国国内 IPv4 CIDR 列表）：按 mtime/size 缓存，原子更新后自动生效
# --------------------------------------------------------------------------
_cn_lock = threading.Lock()
_cn_cache = {"sig": None, "body": b""}


def read_cn_zone():
    """返回 cn.zone 内容 bytes；不存在/为空/过大返回 None。"""
    try:
        stat = os.stat(CN_ZONE_PATH)
    except OSError:
        return None
    if stat.st_size <= 0 or stat.st_size > MAX_CN_ZONE_BYTES:
        return None
    sig = (stat.st_mtime_ns, stat.st_size)
    with _cn_lock:
        if _cn_cache["sig"] == sig and _cn_cache["body"]:
            return _cn_cache["body"]
    try:
        with open(CN_ZONE_PATH, "rb") as fh:
            body = fh.read()
    except OSError:
        return None
    if not body.strip():
        return None
    with _cn_lock:
        _cn_cache.update(sig=sig, body=body)
    return body


# --------------------------------------------------------------------------
# 工具函数
# --------------------------------------------------------------------------
def log(msg):
    sys.stdout.write("[%s] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    sys.stdout.flush()


def normalize_ip(value):
    """把 X-Forwarded-For / ::ffff:1.2.3.4 / [v6] 等归一化；非法返回 None。"""
    if not value:
        return None
    value = value.strip().strip('"')
    if ":" in value and value.count(":") > 1 and not value.startswith("["):
        pass  # 可能是纯 IPv6
    if value.startswith("["):
        value = value[1:value.find("]")] if "]" in value else value[1:]
    elif value.count(":") == 1 and "." in value and value.rsplit(":", 1)[1].isdigit():
        # host:port（仅 IPv4 形式）
        value = value.rsplit(":", 1)[0]
    if value.lower().startswith("::ffff:") and "." in value:
        value = value[7:]
    try:
        addr = ipaddress.ip_address(value)
        return str(addr)
    except ValueError:
        return None


def client_info(headers, remote_addr):
    """返回 (ip, source, cf_colo)。优先 Cloudflare 真实客户端 IP。"""
    cf_ip = normalize_ip(headers.get("CF-Connecting-IP"))
    if cf_ip:
        source = "cloudflare"
    else:
        true_ip = normalize_ip(headers.get("True-Client-IP"))
        if true_ip:
            cf_ip, source = true_ip, "cloudflare"
        else:
            xff = headers.get("X-Forwarded-For")
            if xff:
                for part in xff.split(","):
                    cand = normalize_ip(part)
                    if cand:
                        cf_ip, source = cand, "proxy"
                        break
            if not cf_ip:
                x_real = normalize_ip(headers.get("X-Real-IP"))
                if x_real:
                    cf_ip, source = x_real, "proxy"
                else:
                    cf_ip, source = normalize_ip(remote_addr) or remote_addr, "direct"
    cf_colo = ""
    cf_ray = headers.get("CF-Ray") or ""
    if "-" in cf_ray:
        tail = cf_ray.rsplit("-", 1)[1].strip().upper()
        if re.fullmatch(r"[A-Z]{3}", tail):
            cf_colo = tail
    return cf_ip, source, cf_colo


def ip_version(ip):
    try:
        return "IPv6" if ipaddress.ip_address(ip).version == 6 else "IPv4"
    except ValueError:
        return ""


# --------------------------------------------------------------------------
# 页面缓存
# --------------------------------------------------------------------------
_page_lock = threading.Lock()
_page_cache = {"mtime": -1.0, "body": b""}


def read_index():
    path = os.path.join(WWW_DIR, "index.html")
    try:
        mtime = os.path.getmtime(path)
        with _page_lock:
            if _page_cache["mtime"] == mtime and _page_cache["body"]:
                return _page_cache["body"]
        with open(path, "rb") as fh:
            body = fh.read()
        with _page_lock:
            _page_cache.update(mtime=mtime, body=body)
        return body
    except OSError:
        return None


_CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "*",
    "Access-Control-Max-Age": "86400",
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
    "X-Content-Type-Options": "nosniff",
}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ipcheck"
    sys_version = ""
    timeout = 15

    # ---- 基础输出 -------------------------------------------------------
    def _send(self, status, body=b"", content_type="application/json; charset=utf-8",
              extra=None, head_only=False):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in _CORS_HEADERS.items():
            self.send_header(key, value)
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        if not head_only and body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _json(self, payload, status=200, head_only=False):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", head_only=head_only)

    # ---- 公共接口 -------------------------------------------------------
    def do_OPTIONS(self):
        self._send(204)

    def do_HEAD(self):
        self._handle(head_only=True)

    def do_GET(self):
        self._handle(head_only=False)

    def _handle(self, head_only=False):
        started = time.time()
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        try:
            host = (self.headers.get("Host") or "").split(":")[0].strip().lower()
        except Exception:  # noqa: BLE001
            host = ""

        try:
            if path.startswith("/.well-known/acme-challenge/"):
                self._serve_acme(path, head_only)
            elif not self._host_allowed(host):
                self._json({"ok": False, "error": "unknown_host",
                            "message": "此服务仅用于 ipcheck.xiguanet.net"},
                           status=404, head_only=head_only)
            elif path in ("/", "/index.html"):
                self._serve_page(head_only)
            elif path == "/api/ip":
                self._serve_api(head_only)
            elif path == "/api/lookup":
                self._serve_lookup(parsed, head_only)
            elif path == "/api/health":
                self._serve_health(head_only)
            elif path == "/cn.zone":
                self._serve_cn_zone(head_only)
            elif path == "/robots.txt":
                self._send(200, b"User-agent: *\nDisallow: /\n", "text/plain; charset=utf-8",
                           head_only=head_only)
            elif path == "/favicon.ico":
                self._send(204, b"", "image/x-icon", head_only=head_only)
            else:
                self._json({"ok": False, "error": "not_found"}, status=404,
                           head_only=head_only)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001
            log("ERROR %s %s: %r" % (self.command, self.path, exc))
            try:
                self._json({"ok": False, "error": "internal_error"}, status=500)
            except Exception:  # noqa: BLE001
                pass
        finally:
            client, _source, _colo = client_info(self.headers, self.client_address[0])
            log("%s %s %s %.0fms" % (client, self.command, self.path,
                                     (time.time() - started) * 1000))

    # ---- 具体路由 -------------------------------------------------------
    @staticmethod
    def _host_allowed(host):
        if not host:
            return True
        if host in ALLOWED_HOSTS or host == "localhost":
            return True
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _serve_page(self, head_only):
        body = read_index()
        if body is None:
            self._send(500, b"index.html missing".encode(), "text/plain; charset=utf-8")
            return
        self._send(200, body, "text/html; charset=utf-8", extra={
            "Content-Security-Policy": (
                "default-src 'self'; img-src 'self' data:; "
                "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"
            ),
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
        }, head_only=head_only)

    def _serve_api(self, head_only):
        ip, source, cf_colo = client_info(self.headers, self.client_address[0])
        geo = geo_lookup(ip) if ip else _empty_geo()
        payload = {
            "ok": True,
            "ip": ip or "",
            "version": ip_version(ip) if ip else "",
            "country": geo["country"],
            "country_code": geo["country_code"],
            "region": geo["region"],
            "city": geo["city"],
            "isp": geo["isp"],
            "asn": geo["asn"],
            "org": geo["org"],
            "timezone": geo["timezone"],
            "cf_colo": cf_colo,
            "source": source,
        }
        self._json(payload, head_only=head_only)

    def _serve_lookup(self, parsed, head_only):
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        value = ""
        for key in ("ip", "cidr", "q"):
            values = params.get(key)
            if values and values[0].strip():
                value = values[0]
                break
        result = records_lookup(value)
        self._json(result, status=200 if result.get("ok") else 400,
                   head_only=head_only)

    def _serve_health(self, head_only):
        records = load_records()
        cn_zone = read_cn_zone()
        with _records_lock:
            records_error = _records_state["error"]
            records_loaded_at = _records_state["loaded_at"]
        self._json({
            "ok": True,
            "uptime": int(time.time() - _state["started"]),
            "geo_ok": _state["geo_ok"],
            "geo_fail": _state["geo_fail"],
            "records": len(records),
            "records_error": records_error,
            "records_loaded_at": int(records_loaded_at),
            "cn_zone_ok": cn_zone is not None,
            "cn_zone_bytes": len(cn_zone or b""),
        }, head_only=head_only)

    def _serve_cn_zone(self, head_only):
        body = read_cn_zone()
        if body is None:
            self._send(503, "cn.zone 尚未生成或暂时不可用，请稍后重试\n".encode("utf-8"),
                       "text/plain; charset=utf-8", head_only=head_only)
            return
        self._send(200, body, "text/plain; charset=utf-8", extra={
            "Content-Disposition": 'inline; filename="cn.zone"',
        }, head_only=head_only)

    def _serve_acme(self, path, head_only):
        token = path.rsplit("/", 1)[-1]
        if not re.fullmatch(r"[A-Za-z0-9_\-]+", token or ""):
            self._send(404, b"not found", "text/plain; charset=utf-8", head_only=head_only)
            return
        challenge = os.path.join(ACME_DIR, ".well-known", "acme-challenge", token)
        try:
            with open(challenge, "rb") as fh:
                body = fh.read(8192)
        except OSError:
            self._send(404, b"not found", "text/plain; charset=utf-8", head_only=head_only)
            return
        self._send(200, body, "text/plain; charset=utf-8", head_only=head_only)

    # ---- 日志 -----------------------------------------------------------
    def log_message(self, fmt, *args):  # 屏蔽 BaseHTTPRequestHandler 默认日志
        pass

    def log_error(self, fmt, *args):
        pass


class ThreadingHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


def build_http(port):
    return ThreadingHTTPServer(("0.0.0.0", port), Handler)


class TLSThreadingHTTPServer(ThreadingHTTPServer):
    """HTTPS server that performs the TLS handshake in the worker thread.

    Wrapping the *listening* socket (as the previous code did) makes accept()
    perform the TLS handshake in the single accept thread.  One client that
    connects and never sends a ClientHello is then enough to stall the whole
    HTTPS listener: the accept queue fills up and Cloudflare reports 522,
    while HTTP on :80 keeps working.  Keeping the listening socket plain TCP
    and doing the handshake per worker with a timeout avoids that head-of-line
    blocking.
    """

    def __init__(self, addr, handler, ssl_ctx):
        self.ssl_ctx = ssl_ctx
        super().__init__(addr, handler)

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(10)
            tls_request = self.ssl_ctx.wrap_socket(request, server_side=True)
            tls_request.settimeout(20)
        except Exception:
            try:
                request.close()
            except Exception:
                pass
            return
        try:
            super().process_request_thread(tls_request, client_address)
        finally:
            try:
                tls_request.close()
            except Exception:
                pass


def build_https(port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(TLS_CERT, TLS_KEY)
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except NotImplementedError:
        pass
    return TLSThreadingHTTPServer(("0.0.0.0", port), Handler, ctx)


def main():
    # 启动时预热一次记录库，便于 journal 里看到加载结果（坏文件不影响启动）
    try:
        load_records(force=True)
    except Exception:  # noqa: BLE001
        pass

    servers = []
    try:
        servers.append(("http", build_http(HTTP_PORT), HTTP_PORT))
    except OSError as exc:
        log("FATAL cannot bind :%d -> %r" % (HTTP_PORT, exc))
        return 1
    if os.path.exists(TLS_CERT) and os.path.exists(TLS_KEY):
        try:
            servers.append(("https", build_https(HTTPS_PORT), HTTPS_PORT))
        except Exception as exc:  # noqa: BLE001
            log("WARN cannot start https :%d -> %r" % (HTTPS_PORT, exc))
    else:
        log("WARN TLS cert missing (%s), only HTTP enabled" % TLS_CERT)

    threads = []
    for name, srv, port in servers:
        t = threading.Thread(target=srv.serve_forever, name=name, daemon=True)
        t.start()
        threads.append(t)
        log("listening %s on 0.0.0.0:%d" % (name, port))

    stop = threading.Event()

    def _shutdown(signum, _frame):  # noqa: ANN001
        log("signal %s, shutting down" % signum)
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _shutdown)
        except (ValueError, OSError):
            pass
    try:
        while not stop.is_set():
            stop.wait(1)
    finally:
        for _name, srv, _port in servers:
            try:
                srv.shutdown()
            except Exception:  # noqa: BLE001
                pass
        log("bye")
    return 0


if __name__ == "__main__":
    sys.exit(main())
