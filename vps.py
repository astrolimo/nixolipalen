# vps.py — v22
#  ۱) ثبت چند سرور (VPS) توسط کاربر: نام، IP/دامنه، SNI ریلیتی، حالت پورت (تکی / چندپورتی)
#  ۲) اسکن پورت: نشان می‌دهد کدام پورت‌های سرور از بیرون «باز»، «آزاد و قابل‌استفاده» یا «مسدود» است
#  ۳) تست اتصال سرور ثبت‌شده (آیا Xray بعد از نصب بالا آمده؟)
# ساخت اینباند با سرور در extras.create_all_protocols (فیلد server_id) انجام می‌شود.
import asyncio
import ipaddress
import os
import json
import re
import secrets
import ssl
import socket
import time
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request

import egress_pool as op
from main import logger
import extras as ex

router = APIRouter()

MAX_SERVERS = 30
PORT_CHECK_TIMEOUT = 1.6
ALLOW_PRIVATE = os.environ.get("VPS_ALLOW_PRIVATE_SCAN", "").strip() in ("1", "true", "yes")

# پورت‌های رایج (وب، پنل‌ها، پورت‌های مجاز کلودفلر، مسیر و ...)
COMMON_PORTS = [
    21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1080, 1194, 2052, 2053, 2082, 2083, 2086, 2087,
    2095, 2096, 3128, 3306, 3389, 4443, 5432, 5900, 6379, 7443, 8000, 8008, 8080, 8081, 8082, 8088, 8443,
    8444, 8445, 8880, 8888, 9000, 9090, 9443, 10000, 10443, 20000, 20443, 30000, 40000, 50000, 51820,
]
# ترتیب ترجیح برای Reality / پورت‌هایی که معمولاً کمتر مسدود می‌شوند
PREFERRED = [443, 8443, 2053, 2083, 2087, 2096, 9443, 4443, 2053, 8080, 8880, 2052, 2082, 2086, 2095, 7443, 10443, 8444, 8445]
SERVICES = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 465: "SMTPS",
    587: "SMTP", 993: "IMAPS", 995: "POP3S", 1080: "T-1080", 1194: "T-1194", 3128: "T-3128", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    51820: "WireGuard (UDP)",
}


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _valid_host(h: str) -> bool:
    h = (h or "").strip()
    if not re.match(r"^[A-Za-z0-9.:-]{3,253}$", h) or ".." in h:
        return False
    return True


async def _resolve(host: str) -> str:
    """نام را به IP تبدیل می‌کند و آدرس‌های داخلی/لوپ‌بک را رد می‌کند (جلوگیری از سوءاستفاده‌ی SSRF)."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except Exception:
        raise HTTPException(status_code=400, detail="آدرس سرور پیدا نشد (IP یا دامنه را بررسی کن)")
    ips = []
    for fam, _t, _p, _c, sa in infos:
        ips.append(sa[0])
    if not ips:
        raise HTTPException(status_code=400, detail="آدرس سرور پیدا نشد")
    ips.sort(key=lambda x: (":" in x, x))     # IPv4 اول
    ip = ips[0]
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        raise HTTPException(status_code=400, detail="آدرس نامعتبر")
    if not ALLOW_PRIVATE and not addr.is_global:
        raise HTTPException(status_code=400, detail="فقط سرورهای عمومی (IP قابل‌دسترس از اینترنت) قابل اسکن‌اند؛ آدرس داخلی/لوکال مجاز نیست")
    return ip


async def _probe_port(ip: str, port: int, timeout: float = PORT_CHECK_TIMEOUT) -> str:
    """open = سرویسی گوش می‌دهد · closed = به سرور می‌رسد ولی چیزی گوش نمی‌دهد (آزاد و قابل‌استفاده)
    · filtered = بدون پاسخ (فایروال/بلاک)"""
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        try:
            w.close()
            await w.wait_closed()
        except Exception:
            pass
        return "open"
    except asyncio.TimeoutError:
        return "filtered"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "filtered"
    except Exception:
        return "filtered"


async def scan_ports(ip: str, ports: list) -> dict:
    sem = asyncio.Semaphore(SCAN_CONCURRENCY)
    res = {}

    async def one(p):
        async with sem:
            res[p] = await _probe_port(ip, p)

    t0 = time.time()
    await asyncio.gather(*[one(p) for p in ports])
    return {"states": res, "seconds": round(time.time() - t0, 1)}


@router.get("/api/vps")
async def api_vps_list(request: Request, _=Depends(op.require_auth)):
    import main as M
    base = M.get_web_base(M.get_host(request))
    out = []
    for sv in ex.xs_servers():
        v = ex.xs_public_view(sv)
        v["install_cmd"] = f"bash <(curl -fsSL {base}/xs/{sv['token']}/install.sh)"
        out.append(v)
    return {"ok": True, "servers": out, "common_ports": COMMON_PORTS, "preferred": PREFERRED[:8]}


def _clean_name(n, host):
    n = re.sub(r"[\r\n\t<>]", " ", str(n or "")).strip()[:40]
    return n or host


@router.post("/api/vps")
async def api_vps_create(request: Request, _=Depends(op.require_auth)):
    import main as M
    body = await request.json()
    host = str(body.get("host") or "").strip().lower()
    if not _valid_host(host):
        raise HTTPException(status_code=400, detail="آدرس سرور (IP یا دامنه) را درست وارد کن")
    servers = ex.xs_servers()
    if len(servers) >= MAX_SERVERS:
        raise HTTPException(status_code=400, detail=f"حداکثر {MAX_SERVERS} سرور")
    if any(s.get("host") == host for s in servers):
        raise HTTPException(status_code=400, detail="این سرور قبلاً ثبت شده")
    mode = "single" if str(body.get("mode") or "").lower() == "single" else "multi"
    ports = ex.xs_normalize_ports(mode, body.get("ports") or {})
    sni = str(body.get("sni") or "www.microsoft.com").strip()
    if not re.match(r"^[A-Za-z0-9.-]{3,253}$", sni):
        raise HTTPException(status_code=400, detail="SNI نامعتبر است")
    sv = {
        "id": secrets.token_hex(4), "name": _clean_name(body.get("name"), host), "host": host, "sni": sni,
        "mode": mode, "ports": ports, "reality": ex._reality_keys(), "wg": ex._wg_keys(), "wg_next": 2,
        "token": secrets.token_urlsafe(24), "created_at": _now(),
    }
    if mode == "single":
        hint = body.get("snis_hint") if isinstance(body.get("snis_hint"), list) else []
        sv["snis"] = ex.xs_default_snis(sni, [str(x) for x in hint][:12])
    servers.append(sv)
    await M.save_state()
    M.log_activity("vps", f"سرور جدید اضافه شد: {sv['name']}", "ok")
    base = M.get_web_base(M.get_host(request))
    v = ex.xs_public_view(sv)
    v["install_cmd"] = f"bash <(curl -fsSL {base}/xs/{sv['token']}/install.sh)"
    return {"ok": True, "server": v}


@router.put("/api/vps/{sid}")
async def api_vps_update(sid: str, request: Request, _=Depends(op.require_owner)):
    import main as M
    sv = ex.xs_find_server(sid)
    if not sv:
        raise HTTPException(status_code=404, detail="سرور پیدا نشد")
    body = await request.json()
    locked = ex.xs_server_link_count(sid) > 0
    if "name" in body:
        sv["name"] = _clean_name(body.get("name"), sv["host"])
    wants_change = any(k in body for k in ("host", "sni", "mode", "ports"))
    if wants_change:
        if locked:
            raise HTTPException(status_code=400, detail="این سرور کانفیگ فعال دارد؛ آدرس/پورت/SNI فقط قبل از اولین ساخت قابل تغییر است (اول اشتراک‌های این سرور را حذف کن)")
        if "host" in body:
            h = str(body["host"]).strip().lower()
            if not _valid_host(h):
                raise HTTPException(status_code=400, detail="آدرس سرور نامعتبر است")
            if any(s.get("host") == h and s is not sv for s in ex.xs_servers()):
                raise HTTPException(status_code=400, detail="این آدرس برای سرور دیگری ثبت شده")
            sv["host"] = h
        if "sni" in body:
            sni = str(body["sni"]).strip()
            if not re.match(r"^[A-Za-z0-9.-]{3,253}$", sni):
                raise HTTPException(status_code=400, detail="SNI نامعتبر است")
            sv["sni"] = sni
        if "mode" in body:
            sv["mode"] = "single" if str(body["mode"]).lower() == "single" else "multi"
        if "ports" in body or "mode" in body:
            sv["ports"] = ex.xs_normalize_ports(sv["mode"], body.get("ports") or sv.get("ports") or {})
        if sv["mode"] == "single" and ("sni" in body or "mode" in body or "snis_hint" in body):
            hint = body.get("snis_hint") if isinstance(body.get("snis_hint"), list) else []
            sv["snis"] = ex.xs_default_snis(sv.get("sni"), [str(x) for x in hint][:12])
    await M.save_state()
    return {"ok": True, "server": ex.xs_public_view(sv)}


@router.delete("/api/vps/{sid}")
async def api_vps_delete(sid: str, request: Request, _=Depends(op.require_owner)):
    import main as M
    sv = ex.xs_find_server(sid)
    if not sv:
        raise HTTPException(status_code=404, detail="سرور پیدا نشد")
    n = ex.xs_server_link_count(sid)
    if n:
        raise HTTPException(status_code=400, detail=f"{n} کانفیگ به این سرور وصل است؛ اول آن‌ها را حذف کن")
    ex.xs_servers().remove(sv)
    await M.save_state()
    M.log_activity("vps", f"سرور حذف شد: {sv.get('name')}", "ok")
    return {"ok": True}


@router.post("/api/vps/{sid}/check")
async def api_vps_check(sid: str, request: Request, _=Depends(op.require_auth)):
    """هر پورت TCP تنظیم‌شده‌ی سرور را می‌سنجد: open = Xray بالاست، closed = نصب نشده/بالا نیامده، filtered = فایروال."""
    import main as M
    sv = ex.xs_find_server(sid)
    if not sv:
        raise HTTPException(status_code=404, detail="سرور پیدا نشد")
    ip = await _resolve(sv["host"])
    out = {}
    seen = {}
    for kind in ex.xs_kinds(sv):
        port = sv["ports"][kind]
        if port not in seen:
            t0 = time.time()
            st = await _probe_port(ip, port, 3.0)
            seen[port] = {"port": port, "state": st, "ms": round((time.time() - t0) * 1000) if st == "open" else None}
        out[kind] = seen[port]
    running = all(v["state"] == "open" for v in out.values())
    sv["last_check"] = {"at": _now(), "running": running}
    await M.save_state()
    nlinks = ex.xs_server_link_count(sid)
    if not running and nlinks == 0:
        msg = ("هنوز هیچ کانفیگی با این سرور ساخته نشده؛ تا اولین کانفیگ نسازی، Xray روی هیچ پورتی گوش نمی‌دهد (طبیعی است). "
               "از «ساخت سریع ← با سرور» یکی بساز و ۱ دقیقه بعد دوباره تست کن.")
    elif running:
        msg = "✅ Xray روی سرور بالاست و پورت‌ها از بیرون باز هستند."
    elif nlinks and any(v["state"] == "closed" for v in out.values()):
        msg = "سرور در دسترس است ولی Xray روی پورت‌ها گوش نمی‌دهد. روی VPS اجرا کن: /usr/local/bin/vw-sync; cat /var/log/vw-sync.log; journalctl -u xray -n 20 --no-pager — علت دقیق همان‌جا نوشته می‌شود."
    else:
        msg = "پورت‌ها از بیرون بسته‌اند (فایروال VPS یا دیتاسنتر). پورت‌ها را در فایروال باز کن یا با «اسکن پورت» پورت دیگری انتخاب کن."
    return {"ok": True, "ports": out, "running": running, "message": msg}
