# egress_pool.py  —  v2 (Probe)
import asyncio
import ipaddress
import json
import os
import re
import secrets
import socket
import time
from datetime import datetime
from urllib.parse import quote, unquote, urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request

from main import (
    DATA_DIR,
    LINKS,
    LINKS_LOCK,
    logger,
    log_activity,
    require_auth,
    safe_int,
    save_state,
    get_session_info,
    SESSION_COOKIE,
    NODE_API_TOKEN_MARK,
)

ROUTES_FILE = DATA_DIR / "nexora_routes.json"
ROUTES_LOCK = asyncio.Lock()
ROUTES: dict = {}


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.environ.get(name, default))))
    except (TypeError, ValueError):
        return default


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


GEOIP_TIMEOUT = 6.0
TCP_PING_TIMEOUT = 5.0
PROBE_TIMEOUT = 10.0

# هدف‌های تست (از داخل تونل). همه قابل تغییرند (برای تست/محیط‌های خاص).
LATENCY_TARGET = ("cp.cloudflare.com", 80)           # پینگ = handshake مسیر + اتصال مسیر→Cloudflare
TLS_TARGET = ("www.cloudflare.com", 443)             # بررسی رهگیری TLS با تایید گواهی
SPEED_TARGET = ("speed.cloudflare.com", 443, "/__down?bytes=1500000")
PROBE_ENDPOINTS = [                                   # (host, port, path, kind) — HTTP ساده
    ("ip-api.com", 80, "/json/?fields=status,message,country,countryCode,regionName,city,isp,org,as,hosting,route,mobile,query", "ipapi"),
    ("ipinfo.io", 80, "/json", "ipinfo"),
]

MAX_ROUTES = 300
FALLBACK_DIRECT = _env_flag("OUTBOUND_FALLBACK_DIRECT")

# ── egress policy: dest port allowlist, public-only targets, optional chain (dormant when unset) ──
ALLOWED_PORTS = {int(x) for x in (os.environ.get("ALLOWED_PORTS") or "443,80,8443,2053,2083,2087,2096,8080").split(",") if x.strip().isdigit()}
ALLOW_PRIVATE_EGRESS = _env_flag("ALLOW_PRIVATE_EGRESS")


def _env_chain():
    """EGRESS_CHAIN=socks5://user:pass@host:port (or http://host:port)."""
    raw = os.environ.get("EGRESS_CHAIN", "").strip()
    if not raw:
        return None
    try:
        u = urlparse(raw if "://" in raw else "socks5://" + raw)
        host = u.hostname
        if not host:
            return None
        scheme = _norm_scheme(u.scheme)
        return {"name": "env-chain", "scheme": scheme, "host": host,
                "port": int(u.port or (1080 if scheme.startswith("socks") else 8080)),
                "username": unquote(u.username or ""), "password": unquote(u.password or "")}
    except Exception:
        return None


async def _screen_target(address: str, port: int):
    """(reason, dial_host). reason None = allowed; dial_host is the resolved IP when we looked it up."""
    if port not in ALLOWED_PORTS:
        return f"port {port} not in egress allowlist", address
    if ALLOW_PRIVATE_EGRESS:
        return None, address
    ips = None
    try:
        ips = [ipaddress.ip_address(address)]
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(address, port, type=socket.SOCK_STREAM)
            seen = []
            for *_x, sa in infos:
                try:
                    ip = ipaddress.ip_address(str(sa[0]).split("%")[0])
                    if ip not in seen:
                        seen.append(ip)
                except ValueError:
                    pass
            ips = seen
        except OSError:
            return None, address   # unresolvable: the dial itself will fail
    for ip in ips:
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            return f"target {ip} is not public", address
    # Prefer IPv4: Railway containers usually have no IPv6 route, so dialing an
    # AAAA first hangs until timeout (IPv6-heavy sites like YouTube stall).
    v4 = [ip for ip in ips if ip.version == 4]
    return None, (str((v4 or ips)[0]) if ips else address)

# circuit-breaker روی relay
BREAKER_THRESHOLD = 3
BREAKER_COOLDOWN = 20.0
_BREAKER: dict = {}


def _now_iso() -> str:
    return datetime.now().isoformat()


def _flag_from_country_code(cc: str) -> str:
    cc = (cc or "").strip().upper()
    if len(cc) != 2 or not cc.isalpha():
        return "🏳️"
    base = 0x1F1E6
    return "".join(chr(base + (ord(c) - ord("A"))) for c in cc)


# ══════════════════════════════════════════════════════════════════════════════
# استور
# ══════════════════════════════════════════════════════════════════════════════

def _load_sync():
    try:
        if ROUTES_FILE.exists():
            data = json.loads(ROUTES_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                ROUTES.clear()
                ROUTES.update(data)
    except Exception as exc:
        logger.warning(f"route store load failed: {exc}")


def _save_sync():
    ROUTES_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = ROUTES_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(ROUTES, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(ROUTES_FILE)


def load_routes():
    _load_sync()


async def save_routes():
    async with ROUTES_LOCK:
        await asyncio.to_thread(_save_sync)


load_routes()


def _public(p: dict) -> dict:
    """نسخه‌ی امن برای API/پنل: پسورد هیچ‌وقت به مرورگر برنمی‌گرده."""
    d = dict(p)
    d["has_auth"] = bool(d.get("username"))
    d.pop("password", None)
    d.setdefault("scheme", "socks5")
    return d


def list_routes() -> list:
    return sorted(ROUTES.values(), key=lambda p: p.get("created_at", ""))


def get_route(route_id: str):
    return ROUTES.get(route_id)


def route_summary(route_id: str) -> dict | None:
    """خلاصه‌ی کوتاه برای نمایش روی کارت اینباند (نام/کشور/پرچم)."""
    p = ROUTES.get(route_id or "")
    if not p:
        return None
    return {
        "id": p.get("id"),
        "name": p.get("name", ""),
        "country": p.get("country", ""),
        "country_code": (p.get("country_code") or "").lower(),
        "flag": p.get("flag", ""),
        "ping_ms": p.get("ping_ms"),
        "test_ok": bool(p.get("test_ok")),
        "scheme": p.get("scheme", "socks5"),
        "score": p.get("score"),
        "grade": p.get("grade", ""),
    }


def route_usage_counts() -> dict:
    counts: dict = {}
    for link in LINKS.values():
        pid = link.get("outbound_route_id") or ""
        if pid:
            counts[pid] = counts.get(pid, 0) + 1
    return counts


# فیلدهای نتیجه‌ی تست که روی رکورد ذخیره می‌شن (و با تغییر آدرس ریست می‌شن)
_TEST_DEFAULTS = {
    "ping_ms": None, "tcp_ms": None, "exit_ip": "", "country": "", "country_code": "",
    "flag": "", "tested_at": None, "test_ok": False, "test_message": "",
    "score": None, "grade": "", "jitter": None, "loss": None, "tls_state": "",
    "speed_mbps": None, "city": "", "isp": "", "asn": "", "hosting": None,
}


def _build_record(pid: str, data: dict, existing: dict) -> dict:
    host = str(data.get("host") or existing.get("host") or "").strip()[:255]
    port = max(1, min(65535, int(data.get("port") or existing.get("port") or 1080)))
    scheme = _norm_scheme(data.get("scheme") or existing.get("scheme") or "socks5")
    changed = bool(existing) and (
        host != existing.get("host") or port != existing.get("port")
        or scheme != existing.get("scheme", "socks5")
    )
    record = {
        "id": pid,
        "name": str(data.get("name") or existing.get("name") or "مسیر جدید").strip()[:80],
        "host": host,
        "port": port,
        "scheme": scheme,
        "username": str(data.get("username") if data.get("username") is not None else existing.get("username", "") or "").strip()[:120],
        "password": str(data.get("password") if data.get("password") is not None else existing.get("password", "") or "").strip()[:200],
        "created_at": existing.get("created_at") or _now_iso(),
    }
    for k, dv in _TEST_DEFAULTS.items():
        record[k] = dv if changed else existing.get(k, dv)
    return record


async def upsert_route(route_id: str | None, data: dict) -> dict:
    pid = route_id or secrets.token_urlsafe(8)
    record = _build_record(pid, data, ROUTES.get(pid, {}))
    ROUTES[pid] = record
    await save_routes()
    return record


async def delete_route(route_id: str) -> int:
    """مسیر رو حذف می‌کنه و از همه‌ی کانفیگ‌هایی که ازش استفاده می‌کردن جدا می‌کنه
    (برمی‌گردن به مستقیم). تعداد کانفیگ‌های تغییرکرده رو برمی‌گردونه."""
    ROUTES.pop(route_id, None)
    _BREAKER.pop(route_id, None)
    await save_routes()
    changed = 0
    async with LINKS_LOCK:
        for link in LINKS.values():
            if link.get("outbound_route_id") == route_id:
                link["outbound_route_id"] = ""
                changed += 1
    if changed:
        await save_state()
    return changed


# ══════════════════════════════════════════════════════════════════════════════
# پارس ورودی
# ══════════════════════════════════════════════════════════════════════════════
_SCHEME_ALIASES = {
    "socks5": "socks5", "socks5h": "socks5", "socks": "socks5",
    "socks4": "socks4", "socks4a": "socks4",
    "http": "http",
}
_DEFAULT_PORTS = {"socks5": 1080, "socks4": 1080, "http": 8080, "auto": 1080}
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\.\-]{0,251}[A-Za-z0-9])?$")


def _norm_scheme(s, default: str = "socks5") -> str:
    s = str(s or "").strip().lower().rstrip(":/")
    return _SCHEME_ALIASES.get(s, default)


def _valid_host(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_HOST_RE.match(host)) and ".." not in host


def parse_candidate(line: str, default_scheme: str = "socks5") -> dict | None:
    """یک خط ورودی → {scheme, host, port, username, password}.
    فرمت‌ها: host | host:port | host:port:user:pass | user:pass@host:port |
             scheme://[user:pass@]host:port | [ipv6]:port
    scheme یکی از socks5/socks5h/socks4/socks4a/http؛ پیش‌فرض همون default_scheme
    (می‌تونه «auto» باشه). متن بعد از فاصله (مثل کد کشور) نادیده گرفته می‌شه."""
    line = (line or "").strip()
    if not line or line.startswith(("#", "//", ";")):
        return None
    token = line.split()[0].strip(",;\"'")
    if not token:
        return None
    scheme = default_scheme if default_scheme == "auto" else _norm_scheme(default_scheme)
    m = re.match(r"^([A-Za-z0-9]+)://(.*)$", token)
    if m:
        sc = m.group(1).lower()
        if sc not in _SCHEME_ALIASES:
            return None
        scheme, rest = _SCHEME_ALIASES[sc], m.group(2)
    else:
        rest = token
    rest = rest.split("/", 1)[0]
    username = password = ""
    if "@" in rest:
        cred, _, rest = rest.rpartition("@")
        username, _, password = cred.partition(":")
        username, password = unquote(username), unquote(password)
    host, port = "", None
    if rest.startswith("["):
        end = rest.find("]")
        if end < 0:
            return None
        host, tail = rest[1:end], rest[end + 1:]
        if tail.startswith(":"):
            port = tail[1:]
        elif tail:
            return None
    else:
        parts = rest.split(":")
        if len(parts) == 1:
            host = parts[0]
        elif len(parts) == 2:
            host, port = parts
        elif len(parts) == 4 and not username:
            host, port, username, password = parts
        else:
            return None
    if port in (None, ""):
        port = _DEFAULT_PORTS.get(scheme, 1080)
    elif str(port).strip().isdigit():
        port = int(port)
    else:
        return None
    host = host.strip()
    if not (1 <= port <= 65535) or not _valid_host(host):
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if "." not in host:      # «junk»، «ss» و کلمه‌های ساده آدرس مسیر نیستند
            return None
    return {"scheme": scheme, "host": host, "port": port,
            "username": username.strip(), "password": password.strip()}


def parse_route_line(line: str):
    """سازگاری با نسخه‌ی قبل: (host, port, username, password) یا None."""
    c = parse_candidate(line, "socks5")
    return (c["host"], c["port"], c["username"], c["password"]) if c else None


def _parse_host_input(host: str, port, username: str, password: str):
    """کاربرها معمولاً کل آدرس رو پیست می‌کنن؛ (host, port, username, password, scheme|'')."""
    raw = (host or "").strip()
    c = parse_candidate(raw, "socks5") if raw else None
    scheme = ""
    if c:
        has_scheme = "://" in raw
        scheme = c["scheme"] if has_scheme else ""
        host = c["host"]
        if ":" in raw.split("://", 1)[-1].rpartition("@")[2] or has_scheme or raw.count(":") in (1, 3):
            port = c["port"]
        username = c["username"] or username
        password = c["password"] or password
    return host, port, username, password, scheme


def _ip_not_public(ip) -> bool:
    return (not ip.is_global) or ip.is_multicast


async def _host_is_blocked(host: str) -> bool:
    """جلوگیری از SSRF: آدرس‌های لوکال/خصوصی/link-local تست نمی‌شن."""
    if _env_flag("ALLOW_PRIVATE_EGRESS"):
        return False
    try:
        return _ip_not_public(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), 4.0)
    except Exception:
        return False   # حل نشد → خودش به‌عنوان «مرده» گزارش می‌شه
    for info in infos:
        try:
            if _ip_not_public(ipaddress.ip_address(info[4][0].split("%")[0])):
                return True
        except ValueError:
            continue
    return False


# ══════════════════════════════════════════════════════════════════════════════
# موتور تست
# ══════════════════════════════════════════════════════════════════════════════

def _make_socks_route(route: dict):
    """نکته: Route.from_url(url, username=..., password=...) در python-socks خطای
    «multiple values for argument 'username'» می‌ده؛ پس مستقیم با create می‌سازیم.
    rdns=True یعنی DNS مقصد روی خود مسیر resolve بشه (نه روی سرور پنل).
    نوع مسیر از فیلد scheme می‌آد (socks5 | socks4 | http)."""
    from python_socks import RouteType
    from python_socks.async_.asyncio import Route

    ptype = {"socks5": RouteType.GW5, "socks4": RouteType.GW4, "http": RouteType.HTTP}[
        _norm_scheme(route.get("scheme") or "socks5")
    ]
    return Route.create(
        route_type=ptype,
        host=route["host"],
        port=int(route["port"]),
        username=(route.get("username") or None),
        password=(route.get("password") or None),
        rdns=True,
    )


async def _tunnel(c: dict, host: str, port: int, timeout: float):
    px = _make_socks_route(c)
    return await asyncio.wait_for(px.connect(dest_host=host, dest_port=port, timeout=timeout), timeout=timeout + 1.0)


def _close_sock(sock):
    try:
        sock.close()
    except Exception:
        pass


async def _tcp_ping(host: str, port: int, timeout: float = TCP_PING_TIMEOUT):
    started = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True, round((time.perf_counter() - started) * 1000, 1), ""
    except asyncio.TimeoutError:
        return False, None, "Timeout: مسیر در زمان تعیین‌شده پاسخ نداد."
    except Exception as exc:
        return False, None, f"اتصال ناموفق: {type(exc).__name__}: {str(exc)[:180]}"


_STATUS_TEXT = {
    "dead": "مسیر در دسترس نیست (اتصال رد شد)",
    "timeout": "زمان اتصال تمام شد",
    "auth": "احراز هویت ناموفق (نام کاربری/رمز را چک کن)",
    "handshake": "پروتکل اشتباه است یا مسیر اتصال به مقصد را نپذیرفت",
    "error": "خطای نامشخص",
}


def _classify(exc: BaseException) -> str:
    """نوع خطای تونل: dead | timeout | auth | handshake | error"""
    try:
        from python_socks import RouteConnectionError, RouteError, RouteTimeoutError
    except Exception:  # pragma: no cover
        RouteConnectionError = RouteError = RouteTimeoutError = ()  # type: ignore
    txt = str(exc).lower()
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)) or (RouteTimeoutError and isinstance(exc, RouteTimeoutError)):
        return "timeout"
    if "auth" in txt or "password" in txt or "407" in txt or "credential" in txt:
        return "auth"
    if RouteConnectionError and isinstance(exc, RouteConnectionError):
        return "dead"
    if RouteError and isinstance(exc, RouteError):
        return "handshake"
    if isinstance(exc, OSError):
        return "dead"
    return "error"


def _is_route_down(exc: BaseException) -> bool:
    """فقط خطاهایی که تقصیر خود مسیر‌اند (نه مقصدِ خراب) به breaker شمرده می‌شن."""
    return _classify(exc) in ("dead", "auth")


def _json_from_body(body: bytes):
    text = body.decode("utf-8", errors="ignore")
    a, b = text.find("{"), text.rfind("}")
    if a == -1 or b <= a:
        return None
    try:
        return json.loads(text[a:b + 1])
    except ValueError:
        return None


async def _http_get(sock, host: str, path: str, timeout: float, limit: int = 16384):
    """GET ساده روی سوکتِ تونل. (status_code, body_bytes) برمی‌گردونه."""
    try:
        reader, writer = await asyncio.open_connection(sock=sock)
    except Exception:
        _close_sock(sock)
        raise
    buf = b""
    try:
        writer.write(
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n"
            f"Accept: application/json\r\nConnection: close\r\n\r\n".encode()
        )
        await writer.drain()

        async def _read():
            nonlocal buf
            while len(buf) < limit:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                buf += chunk

        try:
            await asyncio.wait_for(_read(), timeout)
        except asyncio.TimeoutError:
            pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
    head, _, body = buf.partition(b"\r\n\r\n")
    m = re.match(rb"HTTP/\d\.\d\s+(\d{3})", head)
    return (int(m.group(1)) if m else 0), body


def _normalize_geo(kind: str, data) -> dict | None:
    if not isinstance(data, dict):
        return None
    if kind == "ipapi":
        if data.get("status") != "success":
            return None
        return {
            "exit_ip": data.get("query", "") or "", "country": data.get("country", "") or "",
            "country_code": data.get("countryCode", "") or "", "city": data.get("city", "") or "",
            "isp": data.get("isp", "") or data.get("org", "") or "",
            "asn": (data.get("as", "") or "").split(" ")[0],
            "hosting": bool(data.get("hosting")) if "hosting" in data else None,
        }
    if kind == "ipinfo":
        if not data.get("ip"):
            return None
        org = str(data.get("org", "") or "")
        asn, _, name = org.partition(" ")
        return {
            "exit_ip": data.get("ip", ""), "country": data.get("country", "") or "",
            "country_code": data.get("country", "") or "", "city": data.get("city", "") or "",
            "isp": name or org, "asn": asn if asn.upper().startswith("AS") else "", "hosting": None,
        }
    return None


def _score(r: dict) -> int:
    """امتیاز ۰..۱۰۰: تاخیر ۳۵ | پایداری(loss+jitter) ۲۵ | TLS ۱۵ | جغرافیا ۱۰ | سرعت ۱۵"""
    if not r.get("ok"):
        return 0
    avg = r.get("ping_ms") or 9999
    lat = 35 if avg <= 120 else 30 if avg <= 250 else 22 if avg <= 500 else 12 if avg <= 900 else 4
    loss = (r.get("loss") or 0) / 100.0
    jit = r.get("jitter") or 0
    stab = max(0.0, 25 * (1 - loss * 1.5) - min(10.0, jit / 40.0))
    tls = {"clean": 15, "": 8, None: 8, "blocked": 3, "intercepted": 0}.get(r.get("tls_state"), 8)
    geo = 10 if r.get("country_code") else 3
    mbps = r.get("speed_mbps")
    spd = 8 if mbps is None else min(15.0, mbps * 1.5)
    total = lat + stab + tls + geo + spd
    if r.get("tls_state") == "intercepted":
        total = min(total, 25)
    return int(max(0, min(100, round(total))))


def _grade(score: int, ok: bool) -> str:
    if not ok:
        return "F"
    return "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 50 else "D"


def _blank_result(c: dict) -> dict:
    return {
        "key": f"{c['scheme']}://{c['host']}:{c['port']}",
        "scheme": c["scheme"], "host": c["host"], "port": c["port"],
        "username": c.get("username", ""), "password": c.get("password", ""),
        "ok": False, "status": "error", "message": "",
        "tcp_ms": None, "ping_ms": None, "ping_min": None, "jitter": None, "loss": None,
        "tls_state": "", "speed_mbps": None,
        "exit_ip": "", "country": "", "country_code": "", "flag": "", "city": "", "isp": "", "asn": "",
        "hosting": None, "geo_source": "", "score": 0, "grade": "F", "tested_at": _now_iso(),
    }


async def probe_candidate(
    c: dict, *, samples: int = 3, check_tls: bool = False, check_speed: bool = False,
    tcp_timeout: float = TCP_PING_TIMEOUT, probe_timeout: float = PROBE_TIMEOUT,
) -> dict:
    """تست ساده یک مسیر (پینگ/پایداری)."""
    r = _blank_result(c)
    samples = max(1, min(5, int(samples)))

    tcp_ok, tcp_ms, tcp_msg = await _tcp_ping(c["host"], c["port"], tcp_timeout)
    r["tcp_ms"] = tcp_ms
    if not tcp_ok:
        r.update(status="dead", message=tcp_msg or _STATUS_TEXT["dead"])
        return r

    schemes = ["socks5", "http", "socks4"] if c["scheme"] == "auto" else [c["scheme"]]
    working, lat, kinds = None, [], []
    for sc in schemes:
        cc = {**c, "scheme": sc}
        t0 = time.perf_counter()
        try:
            sock = await _tunnel(cc, LATENCY_TARGET[0], LATENCY_TARGET[1], probe_timeout)
            lat.append((time.perf_counter() - t0) * 1000)
            _close_sock(sock)
            working = cc
            break
        except Exception as exc:
            kinds.append(_classify(exc))
    if not working:
        kind = "auth" if "auth" in kinds else "handshake" if "handshake" in kinds else (kinds[0] if kinds else "error")
        r.update(status=kind, message=_STATUS_TEXT.get(kind, _STATUS_TEXT["error"]))
        return r
    r["scheme"] = working["scheme"]
    r["key"] = f"{r['scheme']}://{r['host']}:{r['port']}"

    fails = 0
    for _ in range(samples - 1):
        await asyncio.sleep(0.04)
        t0 = time.perf_counter()
        try:
            sock = await _tunnel(working, LATENCY_TARGET[0], LATENCY_TARGET[1], probe_timeout)
            lat.append((time.perf_counter() - t0) * 1000)
            _close_sock(sock)
        except Exception:
            fails += 1
    r["ping_ms"] = round(sum(lat) / len(lat), 1)
    r["ping_min"] = round(min(lat), 1)
    r["jitter"] = round(sum(abs(a - b) for a, b in zip(lat, lat[1:])) / (len(lat) - 1), 1) if len(lat) > 1 else 0.0
    r["loss"] = round(fails / samples * 100, 1)

    r["ok"] = True
    r["status"] = "ok"
    r["score"] = _score(r)
    r["grade"] = _grade(r["score"], True)
    r["message"] = f"{r['scheme'].upper()} سالم · {round(r['ping_ms'])}ms"
    return r


async def _geo_lookup_host(host: str) -> dict | None:
    """پشتیبان: اگه از داخل تونل کشور معلوم نشد، کشور «آدرس ورودی» مسیر رو می‌گیریم."""
    async with httpx.AsyncClient(timeout=GEOIP_TIMEOUT) as client:
        try:
            r = await client.get(f"http://ip-api.com/json/{host}?fields=status,country,countryCode,query")
            j = r.json()
            if j.get("status") == "success":
                return j
        except Exception as exc:
            logger.warning(f"geoip(ip-api) failed for {host}: {exc}")
        try:
            r = await client.get(f"https://ipwho.is/{host}")
            j = r.json()
            if j.get("success"):
                return {"country": j.get("country", ""), "countryCode": j.get("country_code", ""), "query": j.get("ip", "")}
        except Exception as exc:
            logger.warning(f"geoip(ipwho) failed for {host}: {exc}")
    return None


def _apply_result(record: dict, r: dict) -> dict:
    """نتیجه‌ی تست رو روی رکورد ذخیره‌شده می‌نشونه."""
    ok = bool(r.get("ok"))
    rs = r.get("scheme")
    record.update({
        "scheme": rs if rs in ("socks5", "socks4", "http") else (record.get("scheme") or "socks5"),
        "ping_ms": r.get("ping_ms") if ok else None,
        "tcp_ms": r.get("tcp_ms"),
        "exit_ip": r.get("exit_ip", "") or "",
        "country": r.get("country") or record.get("country", ""),
        "country_code": r.get("country_code") or record.get("country_code", ""),
        "flag": r.get("flag") or record.get("flag", ""),
        "city": r.get("city", "") or "",
        "isp": r.get("isp", "") or "",
        "asn": r.get("asn", "") or "",
        "hosting": r.get("hosting"),
        "score": r.get("score") if ok else 0,
        "grade": r.get("grade", "F") if ok else "F",
        "jitter": r.get("jitter"),
        "loss": r.get("loss"),
        "tls_state": r.get("tls_state", ""),
        "speed_mbps": r.get("speed_mbps"),
        "tested_at": r.get("tested_at") or _now_iso(),
        "test_ok": ok,
        "test_message": r.get("message", ""),
    })
    return record


async def test_route(route_id: str, *, samples: int = 3) -> dict:
    """تست یک مسیر ذخیره‌شده؛ نتیجه در استور ذخیره می‌شه."""
    route = ROUTES.get(route_id)
    if not route:
        raise ValueError("مسیر پیدا نشد")
    cand = {
        "scheme": _norm_scheme(route.get("scheme") or "socks5"), "host": route["host"], "port": int(route["port"]),
        "username": route.get("username", ""), "password": route.get("password", ""),
    }
    r = await probe_candidate(cand, samples=samples, tcp_timeout=TCP_PING_TIMEOUT, probe_timeout=PROBE_TIMEOUT)
    if r["ok"] and not r["country_code"]:
        geo = await _geo_lookup_host(route["host"])
        if geo:
            r["country"] = geo.get("country", "") or ""
            r["country_code"] = geo.get("countryCode", "") or ""
            r["flag"] = _flag_from_country_code(r["country_code"]) if r["country_code"] else ""
            r["message"] += " (کشور از روی آدرس مسیر حدس زده شد)"
            r["score"] = _score(r)
            r["grade"] = _grade(r["score"], True)
    _apply_result(route, r)
    if r["ok"]:
        _BREAKER.pop(route_id, None)
    ROUTES[route_id] = route
    await save_routes()
    shown = f"{r['ping_ms']}ms" if r["ok"] else "قطع"
    log_activity("network", f"تست مسیر «{route['name']}» — {'موفق' if r['ok'] else 'ناموفق'} ({shown})", "ok" if r["ok"] else "warn")
    return route


# ══════════════════════════════════════════════════════════════════════════════
# اتصال واقعی relay ها (همان API قبلی)
# ══════════════════════════════════════════════════════════════════════════════

async def _connect_via_socks(route: dict, address: str, port: int):
    """یک اتصال TCP از طریق مسیر به مقصد باز می‌کنه و reader/writer استاندارد
    asyncio برمی‌گردونه — دقیقاً همون شکلی که asyncio.open_connection برمی‌گردوند."""
    px = _make_socks_route(route)
    sock = await px.connect(dest_host=address, dest_port=port)
    return await asyncio.open_connection(sock=sock)


async def open_target_connection(link: dict | None, address: str, port: int, timeout: float = 10.0):
    """جایگزین asyncio.open_connection برای همه‌ی relayها.
    Egress policy first: dest port allowlist + public-only targets (loopback/LAN refused unless
    ALLOW_EGRESS toggles say otherwise), then per-link route (outbound_route_id), then EGRESS_CHAIN,
    else direct. Circuit-breaker: a failing route is skipped for a cooldown."""
    reason, dial = await _screen_target(address, port)
    if reason:
        logger.warning(f"egress refused {address}:{port} ({reason})")
        raise ConnectionError(f"egress refused: {reason}")

    route_id = (link or {}).get("outbound_route_id") or ""
    route = ROUTES.get(route_id) if route_id else None
    if route_id and (not route or not route.get("host")):
        logger.warning(f"outbound route id={route_id} not found; using direct")
        route = None
    if not route:
        chain = _env_chain()
        if chain is None:
            return await asyncio.wait_for(asyncio.open_connection(dial, port), timeout=timeout)
        route, route_id = chain, "__env_chain__"

    st = _BREAKER.get(route_id)
    if st and st[1] > time.monotonic():
        if FALLBACK_DIRECT:
            return await asyncio.wait_for(asyncio.open_connection(dial, port), timeout=timeout)
        raise ConnectionError(f"outbound route «{route.get('name')}» temporarily unavailable (circuit open)")
    try:
        conn = await asyncio.wait_for(_connect_via_socks(route, address, port), timeout=timeout)
        _BREAKER.pop(route_id, None)
        return conn
    except Exception as exc:
        if _is_route_down(exc):
            cnt = (st[0] if st else 0) + 1
            _BREAKER[route_id] = [cnt, time.monotonic() + BREAKER_COOLDOWN if cnt >= BREAKER_THRESHOLD else 0.0]
        if FALLBACK_DIRECT:
            logger.warning(f"outbound route «{route.get('name')}» failed ({exc!r}); falling back to direct")
            return await asyncio.wait_for(asyncio.open_connection(dial, port), timeout=timeout)
        raise ConnectionError(f"outbound route «{route.get('name')}» failed: {type(exc).__name__}: {exc}") from exc


# ══════════════════════════════════════════════════════════════════════════════
router = APIRouter()


async def require_owner(request: Request, token=Depends(require_auth)):
    if token == NODE_API_TOKEN_MARK:   # پنل اصلی که با توکن نود این پنل را مدیریت می‌کند
        return token
    info = await get_session_info(request.cookies.get(SESSION_COOKIE))
    if not info or info.get("admin_id") != "owner":
        raise HTTPException(status_code=403, detail="فقط مالک پنل می‌تواند مسیر‌ها را مدیریت کند.")
    return token


async def _json_body(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="ورودی معتبر نیست")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="ورودی معتبر نیست")
    return body


@router.get("/api/routes")
async def api_list_routes(_=Depends(require_auth)):
    counts = route_usage_counts()
    out = []
    for p in list_routes():
        d = _public(p)
        d["in_use"] = counts.get(p["id"], 0)
        st = _BREAKER.get(p["id"])
        d["breaker_open"] = bool(st and st[1] > time.monotonic())
        out.append(d)
    return {"ok": True, "routes": out, "fallback_direct": FALLBACK_DIRECT}


@router.post("/api/routes")
async def api_upsert_route(request: Request, _=Depends(require_owner)):
    body = await _json_body(request)
    host, port, username, password, scheme = _parse_host_input(
        str(body.get("host") or ""), body.get("port", 1080),
        str(body.get("username") or ""), str(body.get("password") or ""),
    )
    if not host:
        raise HTTPException(status_code=400, detail="آدرس (Host) مسیر را وارد کنید.")
    route_id = str(body.get("id") or "").strip() or None
    if route_id and route_id not in ROUTES:
        raise HTTPException(status_code=404, detail="مسیر پیدا نشد")
    if not route_id and len(ROUTES) >= MAX_ROUTES:
        raise HTTPException(status_code=400, detail=f"حداکثر {MAX_ROUTES} مسیر مجاز است")
    scheme = _norm_scheme(body.get("scheme") or scheme or (ROUTES.get(route_id or "", {}).get("scheme")) or "socks5")
    record = await upsert_route(route_id, {
        "name": body.get("name"), "host": host, "scheme": scheme,
        "port": safe_int(port, minimum=1, maximum=65535),
        "username": username, "password": password,
    })
    log_activity("network", f"مسیر «{record['name']}» ذخیره شد", "ok")
    return {"ok": True, "route": _public(record)}


@router.delete("/api/routes/{route_id}")
async def api_delete_route(route_id: str, _=Depends(require_owner)):
    if route_id not in ROUTES:
        raise HTTPException(status_code=404, detail="مسیر پیدا نشد")
    name = ROUTES[route_id].get("name", route_id)
    detached = await delete_route(route_id)
    log_activity("network", f"مسیر «{name}» حذف شد ({detached} کانفیگ به مستقیم برگشت)", "warn")
    return {"ok": True, "detached": detached}


_LAST_TEST: dict = {}


@router.post("/api/routes/{route_id}/test")
async def api_test_route(route_id: str, _=Depends(require_owner)):
    if route_id not in ROUTES:
        raise HTTPException(status_code=404, detail="مسیر پیدا نشد")
    now = time.monotonic()
    if now - _LAST_TEST.get(route_id, 0.0) < 5.0:
        raise HTTPException(status_code=429, detail="هر ۵ ثانیه یک‌بار تست کن")
    _LAST_TEST[route_id] = now
    try:
        result = await test_route(route_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return {"ok": True, "route": _public(result)}


# ---------- اسکنر زنده (Job) ----------

@router.post("/api/routes/bulk")
async def api_bulk_add_routes(request: Request, _=Depends(require_owner)):
    """چند مسیر رو یک‌جا ذخیره می‌کنه (نتیجه‌ی تست همراه آیتم کش می‌شه)."""
    body = await _json_body(request)
    items = body.get("items")
    if not isinstance(items, list) or not items:
        raise HTTPException(status_code=400, detail="حداقل یک مسیر انتخاب کن")
    if len(items) > 50:
        raise HTTPException(status_code=400, detail="حداکثر ۵۰ مورد در هر بار")
    if len(ROUTES) >= MAX_ROUTES:
        raise HTTPException(status_code=400, detail=f"حداکثر {MAX_ROUTES} مسیر مجاز است")
    existing = {(p["host"], p["port"]) for p in ROUTES.values()}
    added, skipped = [], 0
    for it in items:
        if not isinstance(it, dict) or len(ROUTES) >= MAX_ROUTES:
            continue
        host = str(it.get("host") or "").strip()
        try:
            port = max(1, min(65535, int(it.get("port") or 1080)))
        except (TypeError, ValueError):
            continue
        if not host or (host, port) in existing:
            skipped += 1
            continue
        pid = secrets.token_urlsafe(8)
        rec = _build_record(pid, {
            "name": str(it.get("name") or it.get("country") or host)[:80], "host": host, "port": port,
            "scheme": it.get("scheme") or "socks5",
            "username": it.get("username", ""), "password": it.get("password", ""),
        }, {})
        if it.get("ok"):
            _apply_result(rec, {**it, "ok": True, "tested_at": _now_iso(), "message": str(it.get("message") or "از اسکن")})
        ROUTES[pid] = rec
        existing.add((host, port))
        added.append(pid)
    if added:
        await save_routes()
        msg = f"{len(added)} مسیر از اسکن اضافه شد" + (f" ({skipped} مورد تکراری رد شد)" if skipped else "")
        log_activity("network", msg, "ok")
    return {"ok": True, "added": len(added), "skipped": skipped, "routes": [_public(ROUTES[i]) for i in added]}
