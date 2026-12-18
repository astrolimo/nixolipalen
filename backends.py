"""backends.py — panel side of the panel↔backend contract.

Store: DATA_DIR/nexora_backends.json
  {<id>: {id, name, control_url, backend_id, public_host, public_port, tls,
          created_at, last_push_at, last_usage_at, last_error}}

Push : POST {control_url}/{backend_id}/api/state   {"version","links"}
Usage: POST {panel}/api/backend/{backend_id}/usage {"usage": {uuid: bytes}}
Auth is the backend_id secret in the path — nothing else.
A link goes to the backend named by link["backend_id"], else to the oldest one.
"""
import asyncio
import hashlib
import json
import os
import secrets
import time
from datetime import datetime
from pathlib import Path

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()
TICK = 3.0
HEARTBEAT = 60.0
NETERR_BACKOFF = 10.0

BACKENDS: dict = {}
_PUSHED: dict = {}      # id -> last ok push epoch
_VERSION: dict = {}     # id -> last ok snapshot version
_ERR_AT: dict = {}      # id -> last network error epoch
_DIRTY = False
_TASK = None
_CLIENT = None
_LOADED = False

POLICY_FIELDS = ("active", "limit_bytes", "expires_at", "ip_limit", "speed_limit_bytes", "connection_limit")


def _file() -> Path:
    import main
    return main.DATA_DIR / "nexora_backends.json"


def load():
    global _LOADED
    _LOADED = True
    p = _file()
    if p.exists():
        try:
            BACKENDS.update(json.loads(p.read_text(encoding="utf-8")).get("backends") or {})
        except Exception:
            pass


def _save():
    p = _file()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"backends": BACKENDS}, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, p)


def _client() -> httpx.AsyncClient:
    global _CLIENT
    if _CLIENT is None:
        _CLIENT = httpx.AsyncClient(timeout=8.0)
    return _CLIENT


def rows_for_uid(uuid: str):
    """Backend row serving this link: link['backend_id'], else the oldest row."""
    import main
    link = main.LINKS.get(uuid) or {}
    bid = str(link.get("backend_id") or "").strip()
    if bid and bid in BACKENDS:
        return BACKENDS[bid]
    if BACKENDS:
        return min(BACKENDS.values(), key=lambda r: r.get("created_at") or "")
    return None


def snapshot(row: dict) -> dict:
    import main
    links = {}
    for uid, l in list(main.LINKS.items()):
        r = rows_for_uid(uid)
        if not r or r["id"] != row["id"]:
            continue
        links[uid] = {k: l.get(k) for k in POLICY_FIELDS}
    version = hashlib.sha256(json.dumps(links, sort_keys=True).encode()).hexdigest()[:16]
    return {"version": version, "links": links}


async def push_all():
    global _DIRTY
    now = time.time()
    for bid, row in list(BACKENDS.items()):
        snap = snapshot(row)
        changed = _VERSION.get(bid) != snap["version"]
        stale = now - _PUSHED.get(bid, 0) >= HEARTBEAT
        if not changed and not stale:
            continue
        if now - _ERR_AT.get(bid, 0) < NETERR_BACKOFF:
            continue
        url = row["control_url"].rstrip("/") + f"/{row['backend_id']}/api/state"
        try:
            r = await _client().post(url, json=snap)
            if r.status_code != 200:
                raise RuntimeError(f"http {r.status_code}")
            _VERSION[bid] = snap["version"]
            _PUSHED[bid] = now
            row["last_push_at"] = datetime.now().isoformat(timespec="seconds")
            row["last_error"] = None
            _save()
        except Exception as exc:
            row["last_error"] = str(exc)[:200]
            _ERR_AT[bid] = now
    if _DIRTY:
        _DIRTY = False
        import main
        try:
            await main.save_state()
        except Exception:
            pass


async def _loop():
    while True:
        try:
            await push_all()
        except Exception:
            pass
        await asyncio.sleep(TICK)


def start():
    global _TASK
    if _TASK is None:
        _TASK = asyncio.create_task(_loop())


def apply_usage(key: str, usage: dict):
    """Apply a backend's byte deltas. Returns (row_id, bytes) or None if key is unknown."""
    global _DIRTY
    import main
    row = next(
        (r for r in BACKENDS.values() if r.get("backend_id") and secrets.compare_digest(str(key), str(r["backend_id"]))),
        None,
    )
    if row is None:
        return None
    applied = 0
    for uid, n in (usage or {}).items():
        try:
            n = int(n)
        except Exception:
            continue
        link = main.LINKS.get(str(uid))
        if link is None or n <= 0:
            continue
        link["used_bytes"] = int(link.get("used_bytes") or 0) + n
        applied += n
    row["last_usage_at"] = datetime.now().isoformat(timespec="seconds")
    _DIRTY = True
    return row["id"], applied


# ---------------------------------------------------------------- routes

@router.post("/api/backend/{key}/usage")
async def backend_usage(key: str, request: Request):
    raw = await request.body()
    if len(raw) > 2_000_000:
        return PlainTextResponse("Not Found", status_code=404)
    try:
        body = json.loads(raw)
    except Exception:
        return PlainTextResponse("Not Found", status_code=404)
    if not any(r.get("backend_id") and secrets.compare_digest(key, r["backend_id"]) for r in BACKENDS.values()):
        return PlainTextResponse("Not Found", status_code=404)
    res = apply_usage(key, body.get("usage") if isinstance(body, dict) else None)
    if res is None:
        return PlainTextResponse("Not Found", status_code=404)
    return {"ok": True, "bytes": res[1]}


async def _owner(request: Request):
    import main
    return await main.require_owner(request)


def _clean_row(row: dict) -> dict:
    out = {k: v for k, v in row.items() if k != "backend_id"}
    bid = str(row.get("backend_id") or "")
    out["backend_id_tail"] = bid[-6:]
    return out


@router.get("/api/backends")
async def list_backends(_=Depends(_owner)):
    return {"backends": [_clean_row(r) for r in BACKENDS.values()]}


@router.post("/api/backends")
async def add_backend(request: Request, _=Depends(_owner)):
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError
    except Exception:
        raise HTTPException(status_code=400, detail="invalid body")
    name = str(body.get("name") or "").strip()[:60] or "backend"
    control_url = str(body.get("control_url") or "").strip().rstrip("/")
    backend_id = str(body.get("backend_id") or "").strip()
    public_host = str(body.get("public_host") or "").strip()
    try:
        public_port = int(body.get("public_port") or 443)
    except Exception:
        raise HTTPException(status_code=400, detail="invalid public_port")
    tls = body.get("tls", True)
    if not (control_url.startswith("http://") or control_url.startswith("https://")):
        raise HTTPException(status_code=400, detail="control_url must be http(s)://…")
    if not (32 <= len(backend_id) <= 128 and all(c in "0123456789abcdefABCDEF" for c in backend_id)):
        raise HTTPException(status_code=400, detail="backend_id must be 32-128 hex chars")
    if not public_host or any(c.isspace() or c in "/@" for c in public_host):
        raise HTTPException(status_code=400, detail="invalid public_host")
    if not (1 <= public_port <= 65535):
        raise HTTPException(status_code=400, detail="invalid public_port")
    if any(secrets.compare_digest(backend_id, str(r.get("backend_id") or "")) for r in BACKENDS.values()):
        raise HTTPException(status_code=409, detail="backend_id already registered")
    bid = secrets.token_hex(6)
    BACKENDS[bid] = {
        "id": bid, "name": name, "control_url": control_url, "backend_id": backend_id,
        "public_host": public_host, "public_port": public_port, "tls": bool(tls),
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "last_push_at": None, "last_usage_at": None, "last_error": None,
    }
    _save()
    return {"ok": True, "backend": _clean_row(BACKENDS[bid])}


@router.delete("/api/backends/{bid}")
async def delete_backend(bid: str, _=Depends(_owner)):
    if bid not in BACKENDS:
        raise HTTPException(status_code=404, detail="not found")
    BACKENDS.pop(bid, None)
    _PUSHED.pop(bid, None)
    _VERSION.pop(bid, None)
    for link in _iter_links():
        if link.get("backend_id") == bid:
            link.pop("backend_id", None)
    _save()
    return {"ok": True}


def _iter_links():
    import main
    return list(main.LINKS.values())


@router.post("/api/backends/{bid}/test")
async def test_backend(bid: str, _=Depends(_owner)):
    row = BACKENDS.get(bid)
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    url = row["control_url"].rstrip("/") + f"/{row['backend_id']}/api/ping"
    try:
        r = await _client().get(url)
        ok = r.status_code == 200 and r.json().get("ok") is True
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}
    return {"ok": ok, "status": r.status_code}


@router.post("/api/backends/{bid}/links")
async def assign_links(bid: str, request: Request, _=Depends(_owner)):
    if bid not in BACKENDS:
        raise HTTPException(status_code=404, detail="not found")
    try:
        body = await request.json()
        uuids = [str(u) for u in (body.get("uuids") or [])]
        unassign = bool(body.get("unassign"))
    except Exception:
        raise HTTPException(status_code=400, detail="invalid body")
    import main
    n = 0
    for uid in uuids:
        link = main.LINKS.get(uid)
        if link is None:
            continue
        if unassign:
            link.pop("backend_id", None)
        else:
            link["backend_id"] = bid
        n += 1
    if n:
        asyncio.create_task(main.save_state())
    return {"ok": True, "updated": n}
