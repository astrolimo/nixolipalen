"""tools/test_roles.py — run before every deploy:  python tools/test_roles.py

Checks both roles in-process (fast, no network) plus one real uvicorn boot of the
backend role (headers, no server banner). Exit code 1 on any failure.
Extend the CASES lists as phases land (Phase 2: state push/usage; Phase 3: caps).
"""
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
DATA = tempfile.mkdtemp(prefix="nexora_test_")
os.environ.update(DATA_DIR=DATA, KEEPALIVE_ENABLED="0", BACKEND_ID="a" * 64)
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))
    if not ok:
        fails.append(name)


# ---------- backend role, in process ----------
os.environ["ROLE"] = "backend"
from fastapi.testclient import TestClient  # noqa: E402

import backend  # noqa: E402

with TestClient(backend.app) as c:
    r = c.get("/")
    check("backend / is hello", r.status_code == 200 and r.text == "hello", r.text)
    check("backend / has no CORS", "access-control-allow-origin" not in r.headers)
    for path, method in [("/nope", "get"), ("/nope", "post"), ("/docs", "get"),
                         ("/openapi.json", "get"), ("/login", "get"), ("/api/login", "get")]:
        r = getattr(c, method)(path)
        check(f"backend {method.upper()} {path} -> 404 plain",
              r.status_code == 404 and r.text == "Not Found", f"{r.status_code} {r.text[:30]}")
    check("backend control ping", c.get("/" + "a" * 64 + "/api/ping").json() == {"ok": True})
    check("backend control wrong id", c.get("/" + "b" * 64 + "/api/ping").status_code == 404)
    try:
        with c.websocket_connect("/ws/00000000-0000-0000-0000-000000000000") as ws:
            msg = ws.receive()
        check("backend ws rejects unknown uuid",
              msg.get("type") == "websocket.close" and msg.get("code") == 1008, str(msg))
    except Exception as exc:  # noqa: BLE001
        check("backend ws rejects unknown uuid", False, repr(exc))
    check("backend route count small", len(backend.app.routes) <= 9, str(len(backend.app.routes)))

    # ---- Phase 2: state push / disable / quota / delete (in-process) ----
    import main as _m
    uid = "11111111-2222-3333-4444-555555555555"
    pol = {"active": True, "limit_bytes": 1000, "expires_at": None, "ip_limit": 0,
           "speed_limit_bytes": 0, "connection_limit": 0}
    r = c.post("/" + "a" * 64 + "/api/state", json={"version": "v1", "links": {uid: pol}})
    check("state push accepted", r.status_code == 200 and r.json().get("ok"), r.text[:60])
    check("state applied in place", _m.LINKS.get(uid, {}).get("active") is True
          and _m.is_link_allowed(_m.LINKS.get(uid)))
    c.post("/" + "a" * 64 + "/api/state", json={"version": "v2", "links": {uid: {**pol, "active": False}}})
    check("disable enforced", not _m.is_link_allowed(_m.LINKS.get(uid)))
    c.post("/" + "a" * 64 + "/api/state", json={"version": "v3", "links": {uid: {**pol, "limit_bytes": 10}}})
    check("push keeps local used_bytes", _m.LINKS[uid].get("used_bytes") == 0)
    _m.LINKS[uid]["used_bytes"] = 11
    check("quota enforced", not _m.is_link_allowed(_m.LINKS[uid]))
    r = c.delete("/" + "a" * 64 + "/api/state/" + uid)
    check("state delete removes link", r.status_code == 200 and uid not in _m.LINKS)
    r = c.post("/" + "b" * 64 + "/api/state", json={"version": "v4", "links": {uid: pol}})
    check("state push wrong id -> 404", r.status_code == 404 and r.text == "Not Found", r.text[:40])
    r = c.post("/" + "a" * 64 + "/api/state", content=b"not json")
    check("state bad body -> 400 plain", r.status_code == 400 and r.text == "Error", r.text[:40])

# ---------- panel role, in process ----------
os.environ["ROLE"] = "panel"
from fastapi.testclient import TestClient as TC2  # noqa: E402

import main  # noqa: E402
import app as entry  # noqa: E402

check("panel entry is main.app", entry.app is main.app)
with TC2(entry.app) as c:
    for path, code in [("/health", 200), ("/login", 200), ("/dashboard", 307)]:
        r = c.get(path, follow_redirects=False)
        check(f"panel {path} -> {code}", r.status_code == code, str(r.status_code))

# ---------- live uvicorn, backend role ----------
s = socket.socket()
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()
env = dict(os.environ, ROLE="backend", PORT=str(port), DATA_DIR=DATA + "_live")
proc = subprocess.Popen([sys.executable, "app.py"], cwd=ROOT, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
try:
    for _ in range(60):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1)
            break
        except Exception:  # noqa: BLE001
            time.sleep(0.25)
    def get(path):
        try:
            r = urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3)
            return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()
    st, h, body = get("/")
    check("live backend hello", st == 200 and body == b"hello", f"{st} {body[:20]}")
    check("live backend hides server header", "server" not in {k.lower() for k in h}, str(list(h)))
    st, h, body = get("/nope")
    check("live backend 404 plain", st == 404 and body == b"Not Found", f"{st} {body[:20]}")
finally:
    proc.terminate()
    try:
        proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()

print(f"\n{len(fails)} failed" if fails else "\nall green")
sys.exit(1 if fails else 0)
