#!/usr/bin/env bash
# redeploy.sh — churn-ready deploy of the Nexora panel or relay backend (Phase 5).
#
#   ./redeploy.sh up     <panel|backend> [env-file] [app-dir]
#   ./redeploy.sh verify <url>           <panel|backend>
#   ./redeploy.sh logout                      # forget the current Railway login
#
# up:     railway init -> set every KEY=VALUE from env-file -> railway up --detach
#         -> generate domain -> wait until verify passes. Needs: railway CLI
#         (npm i -g @railway/cli) and either `railway login` or RAILWAY_API_TOKEN.
# verify: plain curl checks, safe against any deployment, needs no CLI.
# Defaults: env-file = deploy.<role>.env, app-dir = this directory.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

say() { printf '%s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*" >&2; exit 1; }

verify_panel() {
  local base="${1%/}" ok=0 code
  _v() {
    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 "$base$3" || echo 000)
    if [ "$code" = "$2" ]; then say "PASS $1 ($code)"; else say "FAIL $1 (want $2, got $code)"; ok=1; fi
  }
  _v "panel /health" 200 /health
  _v "panel /login" 200 /login
  _v "panel /dashboard redirects" 307 /dashboard
  _v "panel /api/backends needs login" 401 /api/backends
  return $ok
}

verify_backend() {
  local base="${1%/}" ok=0 body hdrs code
  body=$(curl -sk --max-time 15 "$base/" || true)
  if [ "$body" = "hello" ]; then say "PASS backend / == hello"; else say "FAIL backend / (got: ${body:0:40})"; ok=1; fi
  hdrs=$(curl -skD - -o /dev/null --max-time 15 "$base/" || true)
  if printf '%s' "$hdrs" | grep -qi '^server:'; then say "FAIL backend leaks a Server header"; ok=1; else say "PASS backend hides Server header"; fi
  code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 "$base/docs" || echo 000)
  if [ "$code" = "404" ]; then say "PASS backend /docs -> 404"; else say "FAIL backend /docs (got $code)"; ok=1; fi
  code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 "$base/cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd/api/ping" || echo 000)
  if [ "$code" = "404" ]; then say "PASS backend wrong id -> 404"; else say "FAIL backend wrong id (got $code)"; ok=1; fi
  return $ok
}

cmd_verify() {
  local url="${1:-}" role="${2:-}"
  [ -n "$url" ] || fail "verify needs a URL"
  case "$role" in
    panel) verify_panel "$url"; exit $? ;;
    backend) verify_backend "$url"; exit $? ;;
    *) fail "verify needs role panel|backend" ;;
  esac
}

cmd_up() {
  local role="${1:-}" envfile="${2:-}" appdir="${3:-$SCRIPT_DIR}"
  case "$role" in panel|backend) ;; *) fail "up needs role panel|backend" ;; esac
  envfile="${envfile:-deploy.$role.env}"
  [ -f "$envfile" ] || fail "env file not found: $envfile (copy deploy.$role.env.example)"
  command -v railway >/dev/null || fail "railway CLI missing: npm i -g @railway/cli"

  local keys=() vals=() line k v
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in ''|'#'*) continue ;; esac
    k="${line%%=*}"; v="${line#*=}"
    v="${v#\"}"; v="${v%\"}"
    [ -n "$k" ] || fail "bad env line: $line"
    keys+=("$k"); vals+=("$v")
  done < "$envfile"

  _get() { local i; for i in "${!keys[@]}"; do [ "${keys[$i]}" = "$1" ] && { printf '%s' "${vals[$i]}"; return 0; }; done; return 1; }
  _need() { _get "$1" >/dev/null || fail "env file missing $1"; }

  local name
  name=$(_get APP_NAME || true)
  [ -n "$name" ] || name="nx-${role}-$(date +%y%m%d-%H%M)"
  if [ "$role" = panel ]; then
    for req in ROLE ADMIN_USERNAME ADMIN_PASSWORD SECRET_KEY DATABASE_URL; do _need "$req"; done
    [ "$(_get ROLE)" = panel ] || fail "env file must say ROLE=panel"
  else
    for req in ROLE BACKEND_ID PANEL_URL DATABASE_URL; do _need "$req"; done
    [ "$(_get ROLE)" = backend ] || fail "env file must say ROLE=backend"
    case "$(_get BACKEND_ID)" in *[!0-9a-fA-F]*) fail "BACKEND_ID must be hex" ;; esac
    [ "${#name}" -ge 1 ] || true
    local bid; bid=$(_get BACKEND_ID); [ "${#bid}" -ge 32 ] || fail "BACKEND_ID must be 32+ hex chars"
  fi
  [ -n "${RAILWAY_API_TOKEN:-}${RAILWAY_TOKEN:-}" ] || say "note: no RAILWAY_API_TOKEN/RAILWAY_TOKEN set — using the logged-in CLI account"

  local i
  ( cd "$appdir" || fail "app dir not found: $appdir"
    [ -f Dockerfile ] || cp -f Dockerfile.txt Dockerfile
    railway init --name "$name" >/dev/null 2>&1 \
      || fail "railway init failed (directory already linked? run 'railway unlink' there, then retry)"
    for i in "${!keys[@]}"; do
      [ "${keys[$i]}" = APP_NAME ] && continue
      railway variable set "${keys[$i]}=${vals[$i]}" >/dev/null || fail "could not set ${keys[$i]}"
    done
    say "deploying $name ($role) ..."
    railway up --detach >/dev/null || fail "railway up failed"
    local dout domain
    dout=$(railway domain 2>&1 || true)
    domain=$(printf '%s' "$dout" | grep -oE '[A-Za-z0-9-]+\.up\.railway\.app' | head -1)
    [ -n "$domain" ] || fail "no domain from 'railway domain': $dout"
    say "domain: https://$domain"
    for i in 1 2 3 4 5 6 7 8 9 10 12 15; do
      sleep 10
      if bash "$SCRIPT_DIR/redeploy.sh" verify "https://$domain" "$role" >/tmp/nx_verify.out 2>&1; then
        cat /tmp/nx_verify.out
        say ""
        say "LIVE: https://$domain"
        if [ "$role" = backend ]; then
          say "next: register it in the panel (see deploy.md step 4) with"
          say "  public_host=$domain  public_port=443  control_url=https://$domain"
        else
          say "next: deploy a backend (ROLE=backend) whose PANEL_URL=https://$domain"
        fi
        exit 0
      fi
    done
    cat /tmp/nx_verify.out
    fail "deployment not healthy after wait — check 'railway logs'"
  )
}

case "${1:-}" in
  up) shift; cmd_up "$@" ;;
  verify) shift; cmd_verify "$@" ;;
  logout) command -v railway >/dev/null && railway logout || true ;;
  *) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
