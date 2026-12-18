"""limits.py — session caps shared by both roles (panel and backend).

Counts live sessions from main.connections (the same dict the relays register into).
The check-then-insert gap in the callers is one event-loop tick: a burst of
simultaneous dials can overshoot by a few. ponytail: fine for abuse damping, not billing.
"""
import os


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name) or default)
    except Exception:
        return default


MAX_PER_LINK = _int("MAX_PER_LINK", 3)
MAX_PER_IP = _int("MAX_PER_IP", 5)
MAX_SESSIONS = _int("MAX_SESSIONS", 200)


def admit(uuid: str, ip: str):
    """None to admit, else a short refusal reason."""
    import main
    cons = main.connections
    if len(cons) >= MAX_SESSIONS:
        return "session cap"
    if sum(1 for c in cons.values() if c.get("uuid") == uuid) >= MAX_PER_LINK:
        return "link cap"
    if ip and sum(1 for c in cons.values() if c.get("ip") == ip) >= MAX_PER_IP:
        return "ip cap"
    return None
