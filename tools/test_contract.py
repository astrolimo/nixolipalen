"""tools/test_contract.py — Phase 2 e2e:  python tools/test_contract.py

Spawns a real panel (ROLE=panel) and a real backend (ROLE=backend) on two
localhost ports, then checks the whole contract over the wire:
  login -> register backend -> create link -> panel pushes snapshot ->
  /sub/{uuid} points at backend host:port -> VLESS bytes flow WS -> echo
  -> backend reports usage -> panel link used_bytes grows -> disable removes.
Exit 1 on any failure. No Railway, no external network.
"""
import asyncio
import base64
import http.cookiejar
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ID = "ab" * 32
ADMIN = ("phase2admin", "Phase2-Test-Pass-9f3c")
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Api:
    def __init__(self, base):
        self.base = base
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method, path, body=None, headers=None, opener=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            r = (opener or self.op).open(req, timeout=15)
            raw = r.read()
            return r.status, raw
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def j(self, method, path, body=None, **kw):
        st, raw = self.call(method, path, body, **kw)
        try:
            return st, json.loads(raw)
        except Exception:
            return st, raw.decode(errors="replace")[:200]


def wait(fn, timeout=25, step=0.3):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception as exc:  # noqa: BLE001
            last = exc
        time.sleep(step)
    return last if isinstance(last, bool) and last else None


def main():
    pp, bp = free_port(), free_port()
    dp, db = tempfile.mkdtemp(prefix="nx_panel_"), tempfile.mkdtemp(prefix="nx_back_")

    # local echo target the tunnel relays to; it must be in the egress allowlist
    echo_srv = socket.socket()
    echo_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo_srv.bind(("127.0.0.1", 0))
    echo_port = echo_srv.getsockname()[1]
    echo_srv.listen(8)
    base_env = {k: v for k, v in os.environ.items() if not k.startswith("VW_") and k not in ("ROLE", "BACKEND_ID", "PANEL_URL")}
    egress_env = {"ALLOW_PRIVATE_EGRESS": "1", "ALLOWED_PORTS": f"443,80,{echo_port}"}
    penv = dict(base_env, ROLE="panel", PORT=str(pp), DATA_DIR=dp, KEEPALIVE_ENABLED="0", **egress_env,
                ADMIN_USERNAME=ADMIN[0], ADMIN_PASSWORD=ADMIN[1],
                SECRET_KEY="phase2-test-secret-key", PUBLIC_BASE_URL=f"http://127.0.0.1:{pp}")
    benv = dict(base_env, ROLE="backend", PORT=str(bp), DATA_DIR=db, BACKEND_ID=ID, **egress_env,
                PANEL_URL=f"http://127.0.0.1:{pp}")
    logs = []
    procs = []
    for env in (penv, benv):
        p = subprocess.Popen([sys.executable, "app.py"], cwd=ROOT, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        procs.append(p)
    try:
        api = Api(f"http://127.0.0.1:{pp}")
        plain = urllib.request.build_opener()

        def ready_panel():
            return plain.open(f"http://127.0.0.1:{pp}/health", timeout=2).status == 200
        def ready_back():
            r = plain.open(f"http://127.0.0.1:{bp}/", timeout=2)
            return r.status == 200 and r.read() == b"hello"
        check("panel boots", bool(wait(ready_panel, 40)))
        check("backend boots", bool(wait(ready_back, 40)))

        st, body = api.j("POST", "/api/login", {"username": ADMIN[0], "password": ADMIN[1]})
        check("admin login", st == 200, f"{st} {body}")

        st, body = api.j("POST", "/api/backends", {
            "name": "local", "control_url": f"http://127.0.0.1:{bp}", "backend_id": ID,
            "public_host": "127.0.0.1", "public_port": bp, "tls": False})
        check("register backend", st == 200 and body.get("ok"), f"{st} {body}")
        st, body = api.j("POST", "/api/backends", {
            "name": "bad", "control_url": "ftp://x", "backend_id": "zz", "public_host": "x", "public_port": 1})
        check("register rejects junk", st in (400, 422), str(st))
        knock = Api(f"http://127.0.0.1:{pp}")
        st, _ = knock.call("POST", "/api/backends", {"name": "x", "control_url": "http://x", "backend_id": ID,
                                                    "public_host": "h", "public_port": 443})
        check("register requires login", st in (401, 403), str(st))
        st, body = api.j("POST", "/api/backends", {
            "name": "dup", "control_url": "http://127.0.0.1:9", "backend_id": ID,
            "public_host": "h", "public_port": 443})
        check("duplicate backend_id refused", st == 409, f"{st} {body}")

        st, body = api.j("POST", "/api/links", {"label": "phase2", "limit_value": 1, "limit_unit": "GB"})
        uid = next((body.get(k) for k in ("uuid", "uid", "id") if isinstance(body, dict) and body.get(k)), None)
        if uid is None and isinstance(body, dict):
            for v in body.values():
                if isinstance(v, dict) and v.get("uuid"):
                    uid = v["uuid"]
                    break
        check("create link", st == 200 and bool(uid), f"{st} {body}")
        if not uid:
            return
        print("   uuid:", uid)

        snap_file = os.path.join(db, "backend_state.json")
        def pushed():
            if not os.path.exists(snap_file):
                return False
            data = json.load(open(snap_file, encoding="utf-8"))
            return uid in (data.get("links") or {})
        check("panel pushes snapshot to backend", bool(wait(pushed, 20)), snap_file)
        data = json.load(open(snap_file, encoding="utf-8"))
        if uid in data.get("links", {}):
            l = data["links"][uid]
            check("snapshot has policy fields", l.get("active") is True and l.get("limit_bytes") == 1 << 30
                  and "expires_at" in l, str(l))

        st, raw = api.call("GET", f"/sub/{uid}", headers={"User-Agent": "v2rayN/6.42"})
        txt = ""
        if st == 200:
            try:
                txt = base64.b64decode(raw).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                txt = raw.decode("utf-8", "replace")
        check("sub points at backend host:port", st == 200 and f"@127.0.0.1:{bp}" in txt, f"{st} {txt[:120]}")

        # ---- real bytes: WS tunnel to the local echo server ----
        def echo():
            while True:
                try:
                    c, _ = echo_srv.accept()
                except Exception:  # noqa: BLE001
                    return
                threading.Thread(target=_echo_conn, args=(c,), daemon=True).start()

        def _echo_conn(c):
            try:
                with c:
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(d)
            except Exception:  # noqa: BLE001
                pass
        threading.Thread(target=echo, daemon=True).start()

        import websockets  # noqa: PLC0415

        payload = b"ping-through-the-tunnel-" * 64
        hdr = b"\x00" + bytes.fromhex(uid.replace("-", "")) + b"\x00" + b"\x01" + echo_port.to_bytes(2, "big") \
            + b"\x01" + socket.inet_aton("127.0.0.1") + payload

        async def through():
            async with websockets.connect(f"ws://127.0.0.1:{bp}/ws/{uid}", open_timeout=10) as ws:
                await ws.send(hdr)
                got = await asyncio.wait_for(ws.recv(), timeout=10)
                return got
        try:
            got = asyncio.run(through())
            check("vless over ws relays bytes", got.endswith(payload), repr(got[:24]))
        except Exception as exc:  # noqa: BLE001
            check("vless over ws relays bytes", False, repr(exc))

        sent_total = len(hdr)

        def used_in_panel():
            st_, b = api.j("GET", "/api/links")
            items = b.get("links") if isinstance(b, dict) else b
            for it in items or []:
                if it.get("uuid") == uid:
                    return int(it.get("used_bytes") or 0) >= sent_total
            return False
        check("usage reported back to panel (<=25s)", bool(wait(used_in_panel, 28)), f"expected >= {sent_total}")

        # ---- disable -> snapshot flips -> backend refuses ----
        st, body = api.j("PATCH", f"/api/links/{uid}", {"active": False})
        check("panel disables link", st == 200, f"{st} {body}")

        def snap_active():
            try:
                d = json.load(open(snap_file, encoding="utf-8"))
                return d["links"][uid]["active"] is False
            except Exception:  # noqa: BLE001
                return False
        check("disable pushed to backend (<=20s)", bool(wait(snap_active, 20)), "snapshot still active")

        async def refused():
            try:
                async with websockets.connect(f"ws://127.0.0.1:{bp}/ws/{uid}", open_timeout=10) as ws:
                    await ws.send(hdr)
                    m = await asyncio.wait_for(ws.recv(), timeout=8)
                    return ("data", m)
            except websockets.exceptions.ConnectionClosed as e:
                return ("closed", e.rcvd.code if e.rcvd else None)
        res = asyncio.run(refused())
        check("backend refuses disabled link (1008)", res[0] == "closed" and res[1] == 1008, str(res))
        st, _ = api.call("GET", f"/sub/{uid}", headers={"User-Agent": "v2rayN/6.42"})
        check("panel sub 404 for disabled link", st == 404, str(st))

        # ---- panel dies -> backend keeps serving from its own snapshot ----
        st, body = api.j("PATCH", f"/api/links/{uid}", {"active": True})
        check("panel re-enables link", st == 200, f"{st} {body}")
        check("re-enable pushed", bool(wait(lambda: json.load(open(snap_file, encoding="utf-8"))["links"][uid]["active"] is True, 20)))
        procs[0].terminate()
        procs[0].wait(timeout=15)
        try:
            got2 = asyncio.run(through())
            check("backend relays with panel down", got2.endswith(payload), repr(got2[:24]))
        except Exception as exc:  # noqa: BLE001
            check("backend relays with panel down", False, repr(exc))

        # ---- wrong id is a plain 404 everywhere on the backend ----
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{bp}/{'cd' * 32}/api/ping", timeout=5)
            check("backend wrong id -> 404", False, "got 200")
        except urllib.error.HTTPError as e:
            check("backend wrong id -> 404", e.code == 404 and e.read() == b"Not Found", str(e.code))
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                logs.append(p.communicate(timeout=10)[0])
            except Exception:  # noqa: BLE001
                p.kill()
    if fails:
        print("\n--- panel/backend logs (tail) ---")
        for lg in logs:
            print(lg[-1500:])
        print(f"\n{len(fails)} failed: {fails}")
        sys.exit(1)
    print("\nall green")


if __name__ == "__main__":
    main()
