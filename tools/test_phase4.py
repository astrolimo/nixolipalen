"""tools/test_phase4.py — Phase 4 checks:  python tools/test_phase4.py

1) /sub/{uuid} Xray JSON output: default is still the URI list; ?format=json parses;
   ?frag=1 carries the BPB finalmask fragment block; routing has the Iran bypass and
   the QUIC block; non-ws protocols get a 400.
2) backend fallback reverse-proxy: off -> plain 404; FALLBACK_DOMAIN -> forwards
   method/path/query/body to the origin and relays its response.
"""
import base64
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ.update({
    "DATA_DIR": tempfile.mkdtemp(prefix="nx_p4_"),
    "KEEPALIVE_ENABLED": "0",
    "ROLE": "panel",
    "BACKEND_ID": "ab" * 32,
})
for k in ("VW_FORCE_PORT", "VW_TLS", "FALLBACK_DOMAIN", "EGRESS_CHAIN"):
    os.environ.pop(k, None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import backend  # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))
    if not ok:
        fails.append(name)


UID = "12345678-1234-4321-8765-1234567890ab"
main.LINKS[UID] = {
    "uuid": UID, "label": "p4", "protocol": "vless-ws", "active": True,
    "limit_bytes": 0, "used_bytes": 0, "expires_at": None, "ip_limit": 0,
    "speed_limit_bytes": 0, "connection_limit": 0, "port": 443,
    "config_count": 1, "clean_ips": [], "fragment": "off",
}
UA = {"User-Agent": "v2rayN/6.42"}

with TestClient(main.app) as c:
    os.environ["VW_TLS"] = "1"
    r = c.get(f"/sub/{UID}", headers=UA)
    check("default sub is URI list", r.status_code == 200 and base64.b64decode(r.text).startswith(b"vless://"),
          r.text[:80])

    r = c.get(f"/sub/{UID}?format=json", headers=UA)
    cfg = json.loads(base64.b64decode(r.text))
    proxy = cfg["outbounds"][0]
    check("json sub parses", r.status_code == 200 and proxy["protocol"] == "vless", proxy.get("protocol"))
    v = proxy["settings"]["vnext"][0]
    check("json points at link", v["address"] == "testserver" and v["port"] == 443
          and v["users"][0]["id"] == UID, str(v)[:120])
    check("json ws path", proxy["streamSettings"]["wsSettings"]["path"] == f"/ws/{UID}")
    check("json tls on when VW_TLS=1", proxy["streamSettings"]["security"] == "tls"
          and proxy["streamSettings"]["tlsSettings"]["serverName"] == "testserver")
    check("fragment off by default", "finalmask" not in proxy["streamSettings"])

    rules = cfg["routing"]["rules"]
    check("routing bypasses Iran", any(x.get("domain") == ["geosite:category-ir", "domain:ir"]
                                       and x.get("outboundTag") == "direct" for x in rules))
    check("routing blocks QUIC", any(x.get("network") == "udp" and str(x.get("port")) == "443"
                                     and x.get("outboundTag") == "block" for x in rules))
    check("routing defaults to proxy", rules[-1].get("outboundTag") == "proxy")

    r = c.get(f"/sub/{UID}?frag=1", headers=UA)
    cfg = json.loads(base64.b64decode(r.text))
    fm = cfg["outbounds"][0]["streamSettings"].get("finalmask")
    check("frag=1 has finalmask block", fm == {"tcp": [{"type": "fragment", "settings": {
        "packets": "tlshello", "length": "100-200", "delay": "1-1", "maxSplit": "2-3"}}]}, str(fm))

    os.environ["VW_TLS"] = "0"
    r = c.get(f"/sub/{UID}?frag=1", headers=UA)
    cfg = json.loads(base64.b64decode(r.text))
    check("tls off when VW_TLS=0", cfg["outbounds"][0]["streamSettings"]["security"] == "none"
          and "tlsSettings" not in cfg["outbounds"][0]["streamSettings"])

    main.LINKS[UID]["protocol"] = "vless-tcp"
    r = c.get(f"/sub/{UID}?frag=1", headers=UA)
    check("ws-only json: vless-tcp -> 400", r.status_code == 400, str(r.status_code))
    main.LINKS[UID]["protocol"] = "vless-ws"

# ---------------- backend fallback proxy ----------------
seen = {}


class Origin(BaseHTTPRequestHandler):
    def _go(self):
        n = int(self.headers.get("content-length") or 0)
        seen.update(method=self.command, path=self.path, body=self.rfile.read(n).decode())
        out = json.dumps({"ok": True, "origin": "site", "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.send_header("X-Origin", "yes")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    do_GET = do_POST = do_HEAD = _go

    def log_message(self, *a):
        pass


srv = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
threading.Thread(target=srv.serve_forever, daemon=True).start()
origin = f"http://127.0.0.1:{srv.server_address[1]}"

with TestClient(backend.app) as bc:
    backend.FALLBACK_DOMAIN = ""
    r = bc.get("/some/page")
    check("fallback off -> plain 404", r.status_code == 404 and r.text == "Not Found", r.text[:40])

    backend.FALLBACK_DOMAIN = origin
    r = bc.get("/some/page?q=1")
    check("fallback GET relayed", r.status_code == 200 and r.json()["path"] == "/some/page?q=1"
          and r.headers.get("x-origin") == "yes", f"{r.status_code} {r.text[:80]}")
    r = bc.post("/submit", content=b"hello=1", headers={"Content-Type": "application/x-www-form-urlencoded"})
    check("fallback POST body forwarded", r.status_code == 200 and seen.get("body") == "hello=1"
          and seen.get("method") == "POST", str(seen))

    r = bc.get("/")
    check("root still hello with fallback on", r.status_code == 200 and r.text == "hello", r.text[:30])
    r = bc.get("/" + "cd" * 32 + "/api/ping")
    check("control path still gated with fallback on", r.status_code == 404 and r.text == "Not Found")
    r = bc.get("/" + "ab" * 32 + "/api/ping")
    check("control path still works with fallback on", r.status_code == 200 and r.json() == {"ok": True})
    backend.FALLBACK_DOMAIN = ""
srv.shutdown()

if fails:
    print(f"\n{len(fails)} failed: {fails}")
    sys.exit(1)
print("\nall green")
