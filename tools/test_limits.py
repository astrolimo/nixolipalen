"""tools/test_limits.py — Phase 3 in-process checks:  python tools/test_limits.py

Session caps (limits.admit) and the egress policy (port allowlist, public-only
targets, EGRESS_CHAIN parsing). No sockets are dialled.
"""
import asyncio
import os
import sys
import tempfile
import types

os.environ.update({
    "DATA_DIR": tempfile.mkdtemp(prefix="nx_limits_"),
    "KEEPALIVE_ENABLED": "0",
    "MAX_PER_LINK": "2", "MAX_PER_IP": "3", "MAX_SESSIONS": "5",
})
os.environ.pop("ALLOW_PRIVATE_EGRESS", None)
os.environ.pop("EGRESS_CHAIN", None)
os.environ.pop("ALLOWED_PORTS", None)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import main  # noqa: E402
import limits  # noqa: E402
import egress_pool  # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def conns(**kw):
    main.connections.clear()
    main.connections.update(kw)


# ---- session caps ----
conns(**{f"c{i}": {"uuid": f"u{i}", "ip": f"10.0.0.{i}"} for i in range(5)})
check("total session cap", limits.admit("new", "9.9.9.9") == "session cap", str(limits.admit("new", "9.9.9.9")))

conns(a={"uuid": "u1", "ip": "1.2.3.4"}, b={"uuid": "u1", "ip": "5.6.7.8"})
check("per-link cap", limits.admit("u1", "9.9.9.9") == "link cap", str(limits.admit("u1", "9.9.9.9")))
check("other link passes", limits.admit("u2", "1.2.3.4") is None, str(limits.admit("u2", "1.2.3.4")))

conns(a={"uuid": "u1", "ip": "1.2.3.4"}, b={"uuid": "u2", "ip": "1.2.3.4"}, c={"uuid": "u3", "ip": "1.2.3.4"})
check("per-ip cap", limits.admit("u9", "1.2.3.4") == "ip cap", str(limits.admit("u9", "1.2.3.4")))
main.connections.clear()

# ---- port allowlist ----
default_ports = {"443", "80", "8443", "2053", "2083", "2087", "2096", "8080"}
check("allowlist defaults", egress_pool.ALLOWED_PORTS == {int(x) for x in default_ports},
      str(sorted(egress_pool.ALLOWED_PORTS)))


async def catch(address, port):
    try:
        await egress_pool.open_target_connection(None, address, port, timeout=2.0)
        return "connected"
    except ConnectionError as exc:
        return str(exc)


got = asyncio.run(catch("1.1.1.1", 25))
check("port 25 refused", "allowlist" in got, got)
for bad in (23, 445, 3389, 3306, 6379, 6543):
    got = asyncio.run(catch("1.1.1.1", bad))
    check(f"port {bad} refused", "allowlist" in got, got)

# ---- public-only targets ----
for target in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "fc00::1"):
    got = asyncio.run(catch(target, 443))
    check(f"private target {target} refused", "not public" in got, got)

reason, dial = asyncio.run(egress_pool._screen_target("1.1.1.1", 443))
check("public target allowed", reason is None and dial == "1.1.1.1", f"{reason} {dial}")

reason, _ = asyncio.run(egress_pool._screen_target("localhost", 443))
check("localhost resolves to loopback -> refused", reason is not None and "not public" in reason, str(reason))

# ---- EGRESS_CHAIN parsing (dormant) ----
check("no chain by default", egress_pool._env_chain() is None)
os.environ["EGRESS_CHAIN"] = "socks5://user:p%40ss@10.0.0.9:1080"
ch = egress_pool._env_chain()
check("chain socks5 parsed", ch and ch["scheme"] == "socks5" and ch["host"] == "10.0.0.9"
      and ch["port"] == 1080 and ch["username"] == "user" and ch["password"] == "p@ss", str(ch))
os.environ["EGRESS_CHAIN"] = "http://proxy.local:8081"
ch = egress_pool._env_chain()
check("chain http parsed", ch and ch["scheme"] == "http" and ch["host"] == "proxy.local"
      and ch["port"] == 8081, str(ch))
os.environ.pop("EGRESS_CHAIN")

if fails:
    print(f"\n{len(fails)} failed: {fails}")
    sys.exit(1)
print("\nall green")
