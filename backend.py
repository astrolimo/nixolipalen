# backend.py — relay-only role (ROLE=backend).
# Serves: /ws/{uuid}, /xhttp-siz10/*, and the id-gated control API under /{BACKEND_ID}/api/*.
# Everything else: "hello" at /, plain 404. No docs, no CORS, no JSON envelopes.
#
# Contract (panel is the source of truth; this process keeps a snapshot):
#   in : POST   /{id}/api/state            {"version", "links": {uuid: {active, limit_bytes, expires_at,
#                                            ip_limit, speed_limit_bytes, connection_limit}}}
#   in : DELETE /{id}/api/state/{uuid}
#   out: POST   {PANEL_URL}/api/backend/{id}/usage  {"usage": {uuid: bytes}}   every 15 s
# Snapshot lives in DATA_DIR/backend_state.json and is enforced when the panel is unreachable.
import asyncio
import hmac
import json
import os
import time
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

BACKEND_ID = os.environ.get("BACKEND_ID", "").strip()
PANEL_URL = os.environ.get("PANEL_URL", "").strip().rstrip("/")
USAGE_INTERVAL = 15.0
MAX_BODY = 2_000_000
FALLBACK_DOMAIN = os.environ.get("FALLBACK_DOMAIN", "").strip().rstrip("/")
_HOP_BY_HOP = {"host", "connection", "keep-alive", "transfer-encoding", "upgrade",
               "proxy-authorization", "te", "trailer", "content-length", "content-encoding"}
POLICY_FIELDS = ("active", "limit_bytes", "expires_at", "ip_limit", "speed_limit_bytes", "connection_limit")

REPORTED: dict = {}     # uuid -> used_bytes already accepted by the panel


def _file():
    import main
    return main.DATA_DIR / "backend_state.json"


def _persist():
    import main
    p = _file()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"links": dict(main.LINKS), "reported": REPORTED}), encoding="utf-8")
    os.replace(tmp, p)


def _restore():
    import main
    p = _file()
    if not p.exists():
        return
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return
    main.LINKS.clear()
    main.LINKS.update(data.get("links") or {})
    REPORTED.update({str(k): int(v) for k, v in (data.get("reported") or {}).items()})


def apply_state(links: dict):
    """Replace the policy set in place (main.LINKS identity is kept: stream_* hold a ref)."""
    import main
    for uid in [u for u in main.LINKS if u not in links]:
        main.LINKS.pop(uid, None)
        REPORTED.pop(uid, None)
    for uid, cfg in links.items():
        cfg = cfg if isinstance(cfg, dict) else {}
        cur = main.LINKS.get(uid) or {}
        entry = {k: cfg.get(k) for k in POLICY_FIELDS}
        entry["active"] = True if entry["active"] is None else bool(entry["active"])
        entry["used_bytes"] = int(cur.get("used_bytes") or 0)   # local counter wins while we relay
        main.LINKS[uid] = entry
    _persist()


def delete_link(uid: str) -> bool:
    import main
    if uid not in main.LINKS:
        return False
    main.LINKS.pop(uid, None)
    REPORTED.pop(uid, None)
    _persist()
    return True


async def _usage_loop():
    if not PANEL_URL or not BACKEND_ID:
        return
    client = httpx.AsyncClient(timeout=10.0)
    try:
        while True:
            try:
                import main
                sent = {}
                for uid, link in list(main.LINKS.items()):
                    cur = int(link.get("used_bytes") or 0)
                    if cur > int(REPORTED.get(uid, 0)):
                        sent[uid] = cur
                if sent:
                    body = {"usage": {u: c - int(REPORTED.get(u, 0)) for u, c in sent.items()}}
                    r = await client.post(f"{PANEL_URL}/api/backend/{BACKEND_ID}/usage", json=body)
                    if r.status_code == 200:
                        REPORTED.update(sent)
                        _persist()
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            await asyncio.sleep(USAGE_INTERVAL)
    finally:
        await client.aclose()


@asynccontextmanager
async def lifespan(_app):
    _restore()
    task = asyncio.create_task(_usage_loop())
    yield
    task.cancel()


app = FastAPI(title="", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.router.redirect_slashes = False


def _id_ok(given: str) -> bool:
    return bool(BACKEND_ID) and hmac.compare_digest(given or "", BACKEND_ID)


@app.exception_handler(StarletteHTTPException)
async def _plain_http_error(request: Request, exc: StarletteHTTPException):
    text = "Not Found" if exc.status_code in (404, 405) else "Error"
    return PlainTextResponse(text, status_code=exc.status_code)


@app.exception_handler(Exception)
async def _plain_error(request: Request, exc: Exception):
    return PlainTextResponse("Error", status_code=500)


@app.get("/", include_in_schema=False)
async def root(request: Request):
    return PlainTextResponse("hello")


@app.get("/{backend_id}/api/ping", include_in_schema=False)
async def api_ping(backend_id: str):
    if not _id_ok(backend_id):
        return PlainTextResponse("Not Found", status_code=404)
    return {"ok": True}


@app.post("/{backend_id}/api/state", include_in_schema=False)
async def api_state(backend_id: str, request: Request):
    if not _id_ok(backend_id):
        return PlainTextResponse("Not Found", status_code=404)
    raw = await request.body()
    if len(raw) > MAX_BODY:
        return PlainTextResponse("Error", status_code=413)
    try:
        body = json.loads(raw)
        links = body["links"]
        if not isinstance(links, dict):
            raise ValueError
    except Exception:
        return PlainTextResponse("Error", status_code=400)
    apply_state({str(k): v for k, v in links.items()})
    return {"ok": True, "version": body.get("version")}


@app.delete("/{backend_id}/api/state/{uuid}", include_in_schema=False)
async def api_state_delete(backend_id: str, uuid: str):
    if not _id_ok(backend_id):
        return PlainTextResponse("Not Found", status_code=404)
    delete_link(uuid)
    return {"ok": True}


# --- relay (main first: stream_* import names from it at module level) ---
import main  # noqa: E402,F401
import stream_ws  # noqa: E402
import stream_xhttp  # noqa: E402

app.add_api_websocket_route("/ws/{uuid}", stream_ws.websocket_tunnel)
app.include_router(stream_xhttp.router)


# --- fallback reverse-proxy (FALLBACK_DOMAIN, off by default) ---
@app.api_route("/{full_path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"], include_in_schema=False)
async def fallback_proxy(full_path: str, request: Request):
    if not FALLBACK_DOMAIN:
        return PlainTextResponse("Not Found", status_code=404)
    url = f"{FALLBACK_DOMAIN}/{full_path}"
    if request.url.query:
        url += "?" + request.url.query
    headers = {k: v for k, v in request.headers.items() if k.lower() not in _HOP_BY_HOP}
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as cl:
            r = await cl.request(request.method, url, headers=headers, content=await request.body())
    except Exception:
        return PlainTextResponse("Error", status_code=502)
    out = {k: v for k, v in r.headers.items() if k.lower() not in _HOP_BY_HOP}
    return Response(content=r.content, status_code=r.status_code, headers=out)
