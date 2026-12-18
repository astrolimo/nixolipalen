#!/usr/bin/env python3
"""deploy.py - one-command deploy of Nexora (panel + relay backend + check).

    python deploy.py                 # everything (idempotent; resumes where it stopped)
    python deploy.py panel           # panel only
    python deploy.py backend         # backend only (does the panel first if needed)
    python deploy.py link            # print / verify subscription URLs for existing links
    python deploy.py status          # show deployment state
    python deploy.py --proxy http://127.0.0.1:10808 ...

It installs the Railway CLI if missing, runs `railway login` if you are not
signed in, finds a working proxy if the Railway API is blocked directly from
this machine, creates the projects, sets every variable from deploy.<role>.env,
uploads this folder, generates the domains, waits until each service passes
its health checks, registers the backend in the panel, and prints your
subscription URL.  Secrets are never printed.
"""
import argparse
import base64
import http.cookiejar
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
STATE_PATH = os.path.join(ROOT, ".deploy_state.json")
BACKEND_DIR = os.path.join(ROOT, ".deploy", "backend")
SECRET_PREFIXES = ("ADMIN_PASSWORD", "SECRET_KEY", "BACKEND_ID", "DATABASE_URL")
PROXY_CANDIDATES = (None, "http://127.0.0.1:10808", "http://127.0.0.1:10809", "http://127.0.0.1:7890")


def log(msg):
    print("==> " + msg, flush=True)


class DeployError(RuntimeError):
    pass


def load_state():
    try:
        return json.load(open(STATE_PATH, encoding="utf-8"))
    except Exception:
        return {}


def save_state(st):
    json.dump(st, open(STATE_PATH, "w", encoding="utf-8"), indent=2)


# ---------------------------------------------------------------- env files
def read_env(path):
    items = []
    for raw in open(path, encoding="utf-8").read().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        items.append((k.strip(), v.strip().strip('"')))
    return items


def _set_line(text, key, value):
    pat = re.compile(r"^" + re.escape(key) + r"=.*$", re.M)
    if pat.search(text):
        return pat.sub(lambda m: f"{key}={value}", text, count=1)
    return text.rstrip("\n") + f"\n{key}={value}\n"


def _is_placeholder(v):
    return (not v) or "PUT-" in v or "<" in v or "<" not in v and v.strip() in ("NONE", "changeme")


def ensure_env_file(role, state, allow_pending=False):
    path = os.path.join(ROOT, f"deploy.{role}.env")
    example = path + ".example"
    if not os.path.exists(path):
        shutil.copyfile(example, path)
        log(f"created {os.path.basename(path)} from the example")
    text = open(path, encoding="utf-8").read()
    vals = dict(read_env(path))
    changed = False

    def put(k, v):
        nonlocal text, changed
        text = _set_line(text, k, v)
        vals[k] = v
        changed = True

    if role == "panel":
        if _is_placeholder(vals.get("ADMIN_USERNAME", "")):
            put("ADMIN_USERNAME", "NexoraAdmin")
        if _is_placeholder(vals.get("ADMIN_PASSWORD", "")):
            put("ADMIN_PASSWORD", secrets.token_urlsafe(18))
        if _is_placeholder(vals.get("SECRET_KEY", "")):
            put("SECRET_KEY", secrets.token_hex(32))
    else:
        if _is_placeholder(vals.get("BACKEND_ID", "")):
            put("BACKEND_ID", secrets.token_hex(32))
        if _is_placeholder(vals.get("PANEL_URL", "")):
            if state.get("panel_url"):
                put("PANEL_URL", state["panel_url"])
            elif not allow_pending:
                raise DeployError("backend needs the panel URL: run `python deploy.py panel` first, "
                                  "or pass --panel-url https://your-panel")

    if not str(vals.get("DATABASE_URL", "")).startswith("postgres"):
        uri = neon_connection_string()
        if uri:
            put("DATABASE_URL", uri)
        else:
            log("warning: no DATABASE_URL - running without Postgres "
                "(links/backends are lost whenever the host redeploys).")
            put("DATABASE_URL", "")

    if changed:
        open(path, "w", encoding="utf-8").write(text)
    # validate: no placeholder may survive except comments
    skip = ("PUBLIC_BASE_URL", "FALLBACK_DOMAIN") + (("PANEL_URL",) if allow_pending else ())
    bad = [k for k, v in read_env(path) if _is_placeholder(v) and k not in skip]
    if bad:
        raise DeployError("still placeholders in " + os.path.basename(path) + ": " + ", ".join(bad))
    return read_env(path)


def neon_connection_string():
    exe = shutil.which("neon")
    if not exe:
        return None
    try:
        p = subprocess.run(_exe_argv(["neon", "connection-string"]), cwd=ROOT,
                           capture_output=True, text=True, timeout=60)
    except Exception:
        return None
    for tok in (p.stdout or "").split():
        if tok.startswith("postgres"):
            return tok
    return None


# ---------------------------------------------------------------- processes
def _real_exe(shim):
    if argv0_key(shim) == "railway":
        cand = os.path.join(os.path.dirname(shim), "node_modules", "@railway", "cli", "bin", "railway.exe")
        if os.path.exists(cand):
            return cand
    return None


def argv0_key(shim):
    return os.path.splitext(os.path.basename(shim))[0].lower()


def _exe_argv(argv):
    exe = shutil.which(argv[0]) or argv[0]
    if os.name == "nt" and exe.lower().endswith((".cmd", ".bat")):
        # cmd.exe would re-parse values like DATABASE_URL=…?sslmode=require&… and split at &
        real = _real_exe(exe)
        if real:
            return [real, *argv[1:]]
        return [os.environ.get("COMSPEC", "cmd.exe"), "/c", exe, *argv[1:]]
    return [exe, *argv[1:]]


def _redact(text, secrets_list):
    for s in secrets_list:
        if s and len(s) >= 6:
            text = text.replace(s, "<secret>")
    return text


NET_MARKERS = ("Failed to fetch", "tls handshake", "error sending request", "os error 10054", "os error 10061", "Failed to upload code with status code 500")


def run(argv, env_extra=None, cwd=ROOT, timeout=180, check=True, capture=True, secrets_list=(), retries=0):
    env = os.environ.copy()
    env["NO_COLOR"] = "1"
    env.update(env_extra or {})
    p = None
    for attempt in range(retries + 1):
        try:
            p = subprocess.run(_exe_argv(argv), cwd=cwd, env=env, capture_output=capture,
                               text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise DeployError(f"{argv[0]} timed out after {timeout}s")
        out = ((p.stdout or "") + (p.stderr or ""))
        if p.returncode == 0 or not any(m in out for m in NET_MARKERS):
            break
        if attempt < retries:
            time.sleep(min(2 + attempt * 2, 8))
    if check and p.returncode != 0:
        out = _redact(((p.stdout or "") + (p.stderr or "")).strip(), secrets_list)
        shown = " ".join(a for a in argv if not a.startswith(tuple(s + "=" for s in SECRET_PREFIXES)))
        raise DeployError(f"`{shown}` failed (rc={p.returncode}):\n{out[-1200:]}")
    return p


# ---------------------------------------------------------------- railway setup
def renv(state, proxy="__state__"):
    env = {}
    p = state.get("proxy", "") if proxy == "__state__" else proxy
    if p:
        env["HTTPS_PROXY"] = p
        env["HTTP_PROXY"] = p
    return env


def ensure_railway_cli():
    if shutil.which("railway"):
        return
    log("Installing the Railway CLI (npm i -g @railway/cli) ...")
    run(["npm", "i", "-g", "@railway/cli"], timeout=420, capture=False)


def ensure_railway_login(state):
    env = renv(state)
    out = ""
    for _ in range(4):
        p = run(["railway", "whoami"], env_extra=env, check=False, timeout=45, retries=1)
        out = (p.stdout or "") + (p.stderr or "")
        if "Logged in" in out:
            log(out.strip().splitlines()[0])
            return
        if not any(m in out for m in NET_MARKERS):
            break
        time.sleep(2)
    if any(m in out for m in NET_MARKERS):
        raise DeployError("Railway API is not reachable right now, so the account cannot be checked:\n" + out.strip()[-400:])
    log("Railway sign-in needed: your browser will open (or a link will be printed).")
    subprocess.call(_exe_argv(["railway", "login"]), cwd=ROOT,
                    env={**os.environ, **env, "NO_COLOR": "1"})
    p = run(["railway", "whoami"], env_extra=env, check=False, timeout=45, retries=2)
    if "Logged in" not in ((p.stdout or "") + (p.stderr or "")):
        raise DeployError("railway login did not complete")


def _railway_api_ok(env):
    p = run(["railway", "list"], env_extra=env, check=False, timeout=45)
    out = (p.stdout or "") + (p.stderr or "")
    return p.returncode == 0 and "Failed to fetch" not in out, out


def detect_proxy(state, forced):
    if forced:
        state["proxy"] = forced
        save_state(state)
    cur = state.get("proxy", "")
    tries = [cur] if cur else []
    tries += [c for c in PROXY_CANDIDATES if c != cur]
    last = ""
    for attempt in range(3):
        for cand in tries:
            env = {"HTTPS_PROXY": cand, "HTTP_PROXY": cand} if cand else {}
            ok, out = _railway_api_ok(env)
            if ok:
                state["proxy"] = cand or ""
                save_state(state)
                log("Railway API reachable" + (f" via proxy {cand}" if cand else " directly"))
                return env
            last = out.strip()[-300:]
        time.sleep(2)
    raise DeployError(
        "Cannot reach the Railway API (backboard.railway.com).\n"
        "If you use v2rayN/clash on this PC, start it (mixed port 10808) and pass:\n"
        "    python deploy.py --proxy http://127.0.0.1:10808\n"
        "Last error: " + last)


def is_linked(dirpath, env):
    p = run(["railway", "status"], cwd=dirpath, env_extra=env, check=False, timeout=60, retries=6)
    out = (p.stdout or "") + (p.stderr or "")
    if "No linked project" in out:
        return False
    if any(m in out for m in NET_MARKERS):
        raise DeployError("Railway API was unreachable while checking the project link - start your proxy/node and rerun")
    if p.returncode != 0 or "Project:" not in out:
        log(f"{os.path.basename(dirpath)}: linked project is not readable by this account - unlinking it")
        run(["railway", "unlink", "-y"], cwd=dirpath, env_extra=env, check=False, timeout=60)
        return False
    return True


def _railway_cfg():
    try:
        return json.load(open(os.path.expanduser("~/.railway/config.json"), encoding="utf-8"))
    except Exception:
        return {}


def linked_project_id(dirpath):
    ent = (_railway_cfg().get("projects") or {}).get(os.path.abspath(dirpath)) or {}
    return ent.get("project", "")


def account_email(env):
    p = run(["railway", "whoami"], env_extra=env, check=False, timeout=45, retries=1)
    m = re.search(r"[\w.+-]+@[\w.-]+\.\w+", (p.stdout or "") + (p.stderr or ""))
    return m.group(0) if m else ""


def sync_account(state, env):
    email = account_email(env)
    old = state.get("account", "")
    if email and old and email != old:
        log(f"Railway account changed ({old} -> {email}): unlinking old projects and forgetting old URLs")
        for d in (ROOT, BACKEND_DIR):
            if os.path.isdir(d):
                run(["railway", "unlink", "-y"], cwd=d, env_extra=env, check=False, timeout=60)
        for k in ("panel_url", "backend_url", "backend_row", "panel_project", "backend_project"):
            state.pop(k, None)
    if email:
        state["account"] = email
        save_state(state)


def ensure_project(dirpath, name, env, secrets_list=()):
    os.makedirs(dirpath, exist_ok=True)
    if is_linked(dirpath, env):
        log(f"{name}: project already linked")
        return
    log(f"Creating Railway project '{name}' ...")
    p = run(["railway", "init", "--name", name, "--json"], cwd=dirpath, env_extra=env,
            timeout=120, secrets_list=secrets_list, retries=3)
    log(f"created project '{name}'")


def railway_token():
    cfg = json.load(open(os.path.expanduser("~/.railway/config.json"), encoding="utf-8"))
    u = cfg.get("user") or {}
    tok = u.get("accessToken") or u.get("token")
    if not tok:
        raise DeployError("no Railway token in ~/.railway/config.json - run `railway login`")
    return tok


def gql(state, query, variables=None):
    proxy = state.get("proxy", "")
    if proxy.startswith("socks"):
        raise DeployError("the GraphQL helper needs an http:// proxy URL")
    data = json.dumps({"query": query, "variables": variables or {}}).encode()
    req = urllib.request.Request("https://backboard.railway.com/graphql/v2", data=data, headers={
        "Authorization": "Bearer " + railway_token(), "Content-Type": "application/json",
        "User-Agent": "railway-cli/5"})
    op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy})) if proxy \
        else urllib.request.build_opener()
    last = ""
    for _ in range(6):
        try:
            r = op.open(req, timeout=25)
            j = json.loads(r.read().decode("utf-8", "replace"))
            if j.get("errors"):
                raise DeployError("Railway API error: " + json.dumps(j["errors"])[:400])
            return j["data"]
        except DeployError:
            raise
        except Exception as e:
            last = f"{type(e).__name__}: {e}"
            time.sleep(2)
    raise DeployError("Railway GraphQL failed: " + last[:300])


def ensure_service(dirpath, name, env, state):
    """A fresh project has no service; variables/domains need one. Create + link it.
    Returns {"name": ..., "url": auto domain or ""}."""
    def _list():
        p = run(["railway", "service", "list", "--json"], cwd=dirpath, env_extra=env, check=False,
                timeout=60, retries=2)
        try:
            return json.loads((p.stdout or "").strip() or "[]")
        except Exception:
            return None
    arr = _list()
    if arr is None:
        raise DeployError("cannot list services: " + "check `railway status` in " + dirpath)
    if not arr:
        p = run(["railway", "status", "--json"], cwd=dirpath, env_extra=env, check=False, timeout=60, retries=2)
        try:
            info = json.loads((p.stdout or "").strip())
            pid = info["id"]
            envs = [e["node"] for e in info["environments"]["edges"]]
            enode = next((e for e in envs if e.get("name") == "production"), envs[0])
            eid = enode["id"]
        except Exception:
            ent = (_railway_cfg().get("projects") or {}).get(os.path.abspath(dirpath)) or {}
            pid, eid = ent.get("project", ""), ent.get("environment", "")
            if not (pid and eid):
                raise DeployError("cannot read project ids from `railway status --json`: " +
                                  ((p.stdout or "") + (p.stderr or "")).strip()[-300:])
        log(f"Creating service '{name}' in the project ...")
        gql(state, "mutation($input: ServiceCreateInput!){ serviceCreate(input:$input){ id name } }",
            {"input": {"projectId": pid, "environmentId": eid, "name": name}})
        arr = _list() or []
    if not arr:
        raise DeployError("service was not created in " + dirpath)
    svc = arr[0]
    if not svc.get("isLinked"):
        run(["railway", "service", "link", svc["name"]], cwd=dirpath, env_extra=env, check=False,
            timeout=60, retries=2)
    log(f"service: {svc['name']}" + (" (linked)" if svc.get("isLinked") else ""))
    return {"name": svc["name"], "url": svc.get("url") or ""}


def ensure_domain(dirpath, env, service="", secrets_list=()):
    args = ["railway", "domain"] + (["-s", service] if service else [])
    p = run(args, cwd=dirpath, env_extra=env, timeout=120, secrets_list=secrets_list, check=False, retries=3)
    out = (p.stdout or "") + (p.stderr or "")
    m = re.search(r"([A-Za-z0-9][A-Za-z0-9.-]*\.up\.railway\.app)", out)
    if not m:
        raise DeployError("could not read/generate a Railway domain:\n" + _redact(out.strip(), secrets_list)[-800:])
    return "https://" + m.group(1)


def push_vars(dirpath, items, env, service="", secrets_list=()):
    log("setting " + ", ".join(k for k, _ in items))
    args = ["railway", "variable", "set"] + (["-s", service] if service else []) + [f"{k}={v}" for k, v in items]
    p = run(args, cwd=dirpath, env_extra=env, timeout=180, check=False, secrets_list=secrets_list, retries=2)
    if p.returncode != 0:
        out = _redact(((p.stdout or "") + (p.stderr or "")).strip(), secrets_list)
        raise DeployError("setting variables failed:\n" + out[-1000:])


def upload(dirpath, env, source=None, service="", secrets_list=()):
    log("uploading code (railway up) ...")
    args = ["railway", "up", "--detach", "-y"] + (["-s", service] if service else []) + ([source] if source else [])
    p = run(args, cwd=dirpath, env_extra=env, timeout=300, check=False, secrets_list=secrets_list, retries=2)
    if p.returncode == 0:
        return
    out = _redact(((p.stdout or "") + (p.stderr or "")).strip(), secrets_list)
    if source:
        # fallback: copy the source into the linked dir (minus secrets) and upload from there
        log("direct upload failed, copying code next to the link instead ...")
        for name in os.listdir(source):
            if name in (".deploy", ".neon", ".git", ".gitignore") or name.startswith("deploy."):
                continue
            s = os.path.join(source, name)
            d = os.path.join(dirpath, name)
            if os.path.isdir(s):
                shutil.rmtree(d, ignore_errors=True)
                shutil.copytree(s, d)
            else:
                shutil.copy2(s, d)
        p = run(["railway", "up", "--detach", "-y"] + (["-s", service] if service else []), cwd=dirpath, env_extra=env, timeout=300,
                check=False, secrets_list=secrets_list, retries=2)
        if p.returncode == 0:
            return
        out = _redact(((p.stdout or "") + (p.stderr or "")).strip(), secrets_list)
    if "limited this workspace" in out:
        raise DeployError("Railway refused the upload because it limited this workspace "
                          "(\"unusual activity\"). This is a Railway account/workspace restriction, not a script error.\n"
                          "Options: use another Railway account/workspace (railway logout; railway login; python deploy.py), "
                          "or deploy on a different host.\n---\n" + out[-600:])
    raise DeployError("railway up failed:\n" + out[-1000:])


# ---------------------------------------------------------------- http helpers
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(proxy, jar=None, follow=False):
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    if not follow:
        handlers.append(_NoRedirect())
    if jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(jar))
    return urllib.request.build_opener(*handlers)


def http(method, url, proxy="", data=None, headers=None, jar=None, timeout=25):
    body = None
    hdrs = dict(headers or {})
    if data is not None:
        body = json.dumps(data).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    op = _opener(proxy, jar=jar)
    try:
        r = op.open(req, timeout=timeout)
        return r.status, r.read().decode("utf-8", "replace"), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), e.headers
    except Exception as e:
        return 0, f"{type(e).__name__}: {e}", {}


def verify_panel(base, proxy):
    code, _, _ = http("GET", base + "/health", proxy)
    if code != 200:
        return False, f"/health -> {code}"
    code, _, _ = http("GET", base + "/login", proxy)
    if code != 200:
        return False, f"/login -> {code}"
    code, _, _ = http("GET", base + "/dashboard", proxy)
    if code not in (302, 307):
        return False, f"/dashboard -> {code}"
    code, _, _ = http("GET", base + "/api/backends", proxy)
    if code != 401:
        return False, f"/api/backends (no cookie) -> {code}"
    return True, "ok"


def verify_backend(base, proxy):
    code, body, hdrs = http("GET", base + "/", proxy)
    if code != 200 or body.strip() != "hello":
        return False, f"/ -> {code} {body[:40]!r}"
    if any(k.lower() == "server" for k in getattr(hdrs, "keys", lambda: [])()):
        return False, "Server header leaked"
    code, _, _ = http("GET", base + "/docs", proxy)
    if code != 404:
        return False, f"/docs -> {code}"
    code, _, _ = http("GET", base + "/" + "cd" * 32 + "/api/ping", proxy)
    if code != 404:
        return False, f"wrong backend id -> {code}"
    return True, "ok"


def wait_live(base, proxy, checker, timeout=300):
    start = time.time()
    last = ""
    while time.time() - start < timeout:
        ok, detail = checker(base, proxy)
        if ok:
            return
        last = detail
        time.sleep(8)
    raise DeployError(f"{base} did not become healthy in {timeout}s (last: {last})")


# ---------------------------------------------------------------- steps
def do_panel(state, env):
    log("PART 1/2 - PANEL (web UI + subscriptions)")
    items = ensure_env_file("panel", state)
    vals = dict(items)
    ensure_railway_cli()
    env = env or detect_proxy(state, None)
    ensure_railway_login(state)
    sync_account(state, env)
    ensure_project(ROOT, vals.get("APP_NAME") or "nx-panel-01", env, [v for _, v in items])
    pid = linked_project_id(ROOT)
    if pid and state.get("panel_project") != pid:
        if state.get("panel_url"):
            log("panel URL belonged to a different Railway project - forgetting it")
        state["panel_project"] = pid
        state.pop("panel_url", None)
        save_state(state)
    svc = ensure_service(ROOT, "web", env, state)
    if not state.get("panel_url"):
        url = "https://" + svc["url"].split("://")[-1] if svc["url"] else ensure_domain(ROOT, env, svc["name"], [v for _, v in items])
        state["panel_url"] = url
        save_state(state)
    url = state["panel_url"]
    push = [(k, v) for k, v in items if k != "APP_NAME"]
    push.append(("PUBLIC_BASE_URL", url))
    push_vars(ROOT, push, env, svc["name"], [v for _, v in items])
    upload(ROOT, env, None, svc["name"], [v for _, v in items])
    log(f"waiting for {url} to come up ...")
    wait_live(url, state.get("proxy", ""), verify_panel)
    log(f"panel is LIVE: {url}")
    log(f"login: {vals.get('ADMIN_USERNAME')} / password in deploy.panel.env (ADMIN_PASSWORD)")
    return url


def do_backend(state, env):
    log("PART 2/2 - BACKEND (relay the proxy configs connect to)")
    if not state.get("panel_url"):
        do_panel(state, env)
    items = ensure_env_file("backend", state)
    vals = dict(items)
    ensure_railway_cli()
    env = env or detect_proxy(state, None)
    ensure_railway_login(state)
    sync_account(state, env)
    ensure_project(BACKEND_DIR, vals.get("APP_NAME") or "nx-relay-01", env, [v for _, v in items])
    pid = linked_project_id(BACKEND_DIR)
    if pid and state.get("backend_project") != pid:
        if state.get("backend_url"):
            log("backend URL belonged to a different Railway project - forgetting it")
        state["backend_project"] = pid
        for k in ("backend_url", "backend_row"):
            state.pop(k, None)
        save_state(state)
    svc = ensure_service(BACKEND_DIR, "web", env, state)
    if not state.get("backend_url"):
        url = "https://" + svc["url"].split("://")[-1] if svc["url"] else ensure_domain(BACKEND_DIR, env, svc["name"], [v for _, v in items])
        state["backend_url"] = url
        save_state(state)
    url = state["backend_url"]
    push = [(k, v) for k, v in items if k != "APP_NAME"]
    push_vars(BACKEND_DIR, push, env, svc["name"], [v for _, v in items])
    upload(BACKEND_DIR, env, ROOT, svc["name"], [v for _, v in items])
    log(f"waiting for {url} to come up ...")
    wait_live(url, state.get("proxy", ""), verify_backend)
    log(f"backend is LIVE: {url}")
    register_backend(state, vals)
    return url


def register_backend(state, bvals):
    panel = state["panel_url"].rstrip("/")
    backend_host = urllib.parse.urlsplit(state["backend_url"]).netloc
    proxy = state.get("proxy", "")
    pvals = dict(read_env(os.path.join(ROOT, "deploy.panel.env")))
    jar = http.cookiejar.CookieJar()
    # login
    code, body, _ = http("POST", panel + "/api/login", proxy, jar=jar,
                         data={"username": pvals.get("ADMIN_USERNAME"), "password": pvals.get("ADMIN_PASSWORD")})
    if code != 200:
        raise DeployError(f"panel login failed ({code}) - check ADMIN_USERNAME/ADMIN_PASSWORD in deploy.panel.env")
    # already registered?
    code, body, _ = http("GET", panel + "/api/backends", proxy, jar=jar)
    rows = (json.loads(body).get("backends") or []) if code == 200 else []
    row = next((r for r in rows if r.get("backend_id") == bvals["BACKEND_ID"]), None)
    if row:
        log(f"backend already registered (row {row['id']})")
    else:
        payload = {"name": "relay-1", "control_url": state["backend_url"].rstrip("/"),
                   "backend_id": bvals["BACKEND_ID"], "public_host": backend_host,
                   "public_port": 443, "tls": True}
        code, body, _ = http("POST", panel + "/api/backends", proxy, jar=jar, data=payload)
        if code not in (200, 201):
            raise DeployError(f"registering backend failed ({code}): {body[:300]}")
        row = json.loads(body)["backend"]
        log(f"registered backend in panel (row {row['id']})")
    state["backend_row"] = row["id"]
    save_state(state)
    code, body, _ = http("POST", f"{panel}/api/backends/{row['id']}/test", proxy, jar=jar, data={})
    if code == 200 and json.loads(body).get("ok"):
        log("panel -> backend ping OK")
    else:
        log(f"warning: panel->backend test returned {code}: {body[:200]}")
    time.sleep(6)
    code, body, _ = http("GET", panel + "/api/backends", proxy, jar=jar)
    rows = (json.loads(body).get("backends") or []) if code == 200 else []
    row = next((r for r in rows if r.get("id") == state["backend_row"]), {})
    if row.get("last_push_at"):
        log("panel pushed its first snapshot to the backend")
    else:
        log(f"warning: no snapshot pushed yet (last_error={row.get('last_error')!r})")


def do_link(state):
    panel = (state.get("panel_url") or "").rstrip("/")
    if not panel:
        raise DeployError("nothing deployed yet - run `python deploy.py` first")
    proxy = state.get("proxy", "")
    pvals = dict(read_env(os.path.join(ROOT, "deploy.panel.env")))
    jar = http.cookiejar.CookieJar()
    code, body, _ = http("POST", panel + "/api/login", proxy, jar=jar,
                         data={"username": pvals.get("ADMIN_USERNAME"), "password": pvals.get("ADMIN_PASSWORD")})
    if code != 200:
        raise DeployError(f"panel login failed ({code})")
    code, body, _ = http("GET", panel + "/api/links", proxy, jar=jar)
    links = (json.loads(body).get("links") or []) if code == 200 else []
    if not links:
        log("no links yet - open the panel dashboard and create one (Sاخت سریع), then run: python deploy.py link")
        log(f"panel: {panel}")
        return
    be_host = urllib.parse.urlsplit(state.get("backend_url", "")).netloc
    for l in links[:3]:
        uid = l.get("uuid")
        sub = f"{panel}/sub/{uid}"
        code, body, _ = http("GET", sub, proxy, headers={"User-Agent": "v2rayN/6.42"})
        good = False
        if code == 200:
            try:
                uri = base64.b64decode(body.strip()).decode("utf-8", "replace")
                good = uri.startswith("vless://") and (not be_host or be_host in uri)
            except Exception:
                pass
        print(f"  {l.get('label') or uid}: {sub}  [{'OK' if good else 'CHECK: status ' + str(code)}]")
    log("copy one of the URLs above into v2rayN/v2rayNG as a subscription")


def do_init(state):
    for role in ("panel", "backend"):
        items = ensure_env_file(role, state, allow_pending=True)
        log(f"{role}: deploy.{role}.env ready ({len(items)} keys)")
    log("fill DATABASE_URL (or leave it empty) and run: python deploy.py")


def do_status(state):
    st = state
    print("account: ", st.get("account") or "(unknown - run a deploy step)")
    print("proxy:   ", st.get("proxy") or "direct")
    print("panel:   ", st.get("panel_url") or "(not deployed)")
    print("backend: ", st.get("backend_url") or "(not deployed)")
    if st.get("panel_url") and st.get("backend_url"):
        do_link(state)


def main():
    ap = argparse.ArgumentParser(description="One-command deploy for Nexora")
    ap.add_argument("action", nargs="?", default="all",
                    choices=["all", "panel", "backend", "link", "status", "init"])
    ap.add_argument("--proxy", default=None, help="HTTP proxy for the Railway API, e.g. http://127.0.0.1:10808")
    ap.add_argument("--panel-url", default=None, help="deploy the backend against an existing panel URL")
    a = ap.parse_args()
    state = load_state()
    if a.proxy:
        state["proxy"] = a.proxy
        save_state(state)
    if a.panel_url:
        state["panel_url"] = a.panel_url.rstrip("/")
        save_state(state)
    try:
        if a.action == "init":
            do_init(state)
            return
        if a.action == "status":
            do_status(state)
            return
        if a.action == "link":
            do_link(state)
            return
        if a.action in ("all", "panel"):
            do_panel(state, None)
        if a.action in ("all", "backend"):
            do_backend(state, None)
        if state.get("panel_url") and state.get("backend_url"):
            log("deployment complete")
            do_link(state)
    except DeployError as e:
        print("\nFAILED: " + str(e), file=sys.stderr)
        print("Fix the cause above and run the same command again - finished steps are skipped.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
