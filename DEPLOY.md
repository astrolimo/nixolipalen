# Deploying Nexora — the two-part, one-command way

`deploy.py` is the whole deployment. You run it, answer nothing, and it builds
both services on Railway for you. You never touch Railway's dashboard unless you
want to.

There are **two parts**, deployed as **two separate Railway projects**:

| Part | What it is | Command |
|---|---|---|
| 1. Panel | The web UI you log into, where links/subscriptions are created | `python deploy.py panel` |
| 2. Backend | The relay your proxy apps actually connect to (separate project, so a ban hits one, not both) | `python deploy.py backend` |

The backend registers itself in the panel at the end, so always deploy the panel
first (or just run `python deploy.py`, which does both in the right order).

```
proxy client ──► backend (relay)          panel ──► backend control API
                   ▲                        │
                   └──── configs pushed ────┘   subscription URL lives on the panel
```

---

## 1. What you need

- **Python 3.8+** — check with `python --version`.
- **Node.js / npm** — needed once, to install Railway's CLI. The script installs
  the CLI itself; you only need `npm` on the machine (`node --version`).
- A **Railway account** (free trial is fine). The script opens the browser for
  sign-in the first time.
- Optional but recommended: a **Postgres database** (Neon free tier) so links
  survive redeploys. Without it everything works, but a redeploy starts empty.
- If you are in Iran: a **working local proxy** (v2rayN/clash mixed port
  `10808`). Railway's API is blocked directly; the script finds the proxy by
  itself, or you pass it explicitly.

## 2. The files

| File | Purpose |
|---|---|
| `deploy.py` | the deployer |
| `deploy.panel.env.example` | template for the panel's settings |
| `deploy.backend.env.example` | template for the backend's settings |
| `deploy.panel.env`, `deploy.backend.env` | created from the templates on first run; **secret — never share** |
| `.deploy_state.json` | remembers what is deployed; delete it to start over |

## 3. First deploy

Open a terminal in the project folder.

**Windows — Git Bash** (recommended; `cd "/c/Users/<you>/nexora"`):

```bash
cd "/c/Users/Amir Ali/nexora"
python deploy.py init      # creates the two env files + generates secrets
python deploy.py panel     # part 1
python deploy.py backend   # part 2
```

**Windows — PowerShell / cmd** works the same, just use `cd C:\Users\Amir Ali\nexora`.

**macOS / Linux**:

```bash
cd ~/nexora
python3 deploy.py init
python3 deploy.py panel
python3 deploy.py backend
```

Or both parts in one go: `python deploy.py` (same thing as panel then backend).

### If Railway's API is blocked (Iran)

```bash
python deploy.py panel --proxy http://127.0.0.1:10808
```

The proxy is remembered in `.deploy_state.json`; later commands reuse it.
If your proxy node is dropping connections you will see `Failed to fetch` /
`os error 10054` — switch nodes in v2rayN and run the same command again.

### What you will see

```
==> PART 1/2 - PANEL (web UI + subscriptions)
==> Railway API reachable via proxy http://127.0.0.1:10808
==> Logged in as you@example.com
==> Creating Railway project 'nx-panel-01' ...
==> service: web
==> setting ROLE, ADMIN_USERNAME, ADMIN_PASSWORD, ...
==> uploading code (railway up) ...
==> waiting for https://....up.railway.app to come up ...
==> panel is LIVE: https://....up.railway.app
==> login: NexoraAdmin / password in deploy.panel.env (ADMIN_PASSWORD)
```

Note the two values it prints: the **panel URL** and the **login name**. The
password is not printed — open `deploy.panel.env` in a text editor and read the
`ADMIN_PASSWORD` line (keep that file private).

The backend step prints its own URL, then `registered backend in panel` and
`panel -> backend ping OK`. That means the two halves are talking.

Every step is safe to repeat: finished work is skipped, so if your connection
drops mid-way, run the same command again.

## 4. After the deploy

1. Open the panel URL, log in with `ADMIN_USERNAME` / `ADMIN_PASSWORD`.
2. Create a link in the dashboard.
3. Print / verify your subscription URL:

   ```bash
   python deploy.py link
   ```

   It prints lines like `name: https://panel/sub/<uuid>  [OK]`.
4. Import that URL in v2rayN / v2rayNG as a subscription.

## 5. Deploying the backend somewhere else / later

The backend only needs the panel's URL. On another machine or account:

```bash
python deploy.py backend --panel-url https://your-panel.up.railway.app
```

Give it the same `DATABASE_URL` if you want the backend to remember its state.

## 6. Sharing this with friends

Send them the project folder **without** `deploy.panel.env`, `deploy.backend.env`
and `.deploy_state.json` (those hold your secrets and your account's projects).
They then run:

```bash
python deploy.py init
python deploy.py
```

Each person's run generates fresh secrets and fresh backend IDs, and creates
projects in *their own* Railway account. Nothing in the deployer is tied to your
account — the only shared state is the files above, which you are not sending.

## 7. Changing Railway account ("churn")

```bash
railway logout
python deploy.py
```

The script notices the account changed, unlinks the old projects, forgets the old
URLs and deploys fresh. Keep the same `DATABASE_URL` to keep your links and
admin data.

## 8. Commands

| Command | Does |
|---|---|
| `python deploy.py` | panel + backend, end to end |
| `python deploy.py init` | create/fill the two env files and generate secrets, deploy nothing |
| `python deploy.py panel` | panel only |
| `python deploy.py backend` | backend only (runs the panel first if needed) |
| `python deploy.py link` | print + verify subscription URLs |
| `python deploy.py status` | what is deployed where |
| `--proxy http://127.0.0.1:10808` | use a proxy for Railway's API (saved) |
| `--panel-url https://…` | point a backend deploy at an existing panel |

## 9. When something fails

| Message | Meaning / fix |
|---|---|
| `Cannot reach the Railway API` | Railway is blocked or your proxy node is down. Start v2rayN, pass `--proxy http://127.0.0.1:10808`, retry. |
| `Failed to fetch` / `os error 10054` mid-run | Same thing — the proxy dropped one request. Rerun; finished steps are skipped. |
| `We limited this workspace after detecting unusual activity` | Railway's anti-abuse flagged the account/workspace. A script cannot lift it: use another Railway account, or another host. |
| `Railway sign-in needed` | A browser opens; finish the sign-in there. On a headless machine, use `railway login --browserless`. |
| `railway login did not complete` | The OAuth callback could not reach Railway (proxy). Fix the proxy and run again. |
| `panel login failed` | `ADMIN_USERNAME`/`ADMIN_PASSWORD` in `deploy.panel.env` don't match what the panel was deployed with. |
| `did not become healthy in 300s` | Open the Railway dashboard → the service's logs. Usually a missing `DATABASE_URL` or a build error. |
| `DATABASE_URL` empty warning | Running without Postgres: fine for testing, links reset on redeploy. |

## 10. Keep private

`deploy.panel.env`, `deploy.backend.env`, `.deploy_state.json` contain passwords,
the database URL and the backend ID. Do not paste them into chats, issues or
screenshots. `deploy.panel.env.example` and `deploy.backend.env.example` are safe
to share — they contain no real values.
