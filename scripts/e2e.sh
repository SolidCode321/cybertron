#!/usr/bin/env bash
# End-to-end test of a running CyberTron console stack (make up / docker compose up).
#
#   scripts/e2e.sh [BASE_URL]        # default http://localhost  (env: CYBERTRON_URL, E2E_RUN_SECONDS)
#
# register -> login -> enrollment token -> install agent (temp venv) -> enroll ->
# synthetic flows for ~25 s -> assert flows + alerts visible to the owner, invisible to
# another tenant; agent downloads served. Needs: curl, python3, and uv (or python3 >= 3.10 venv).
set -euo pipefail

BASE="${1:-${CYBERTRON_URL:-http://localhost}}"
BASE="${BASE%/}"
API="$BASE/api/v1"
RUN_SECONDS="${E2E_RUN_SECONDS:-25}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/cybertron-e2e.XXXXXX")"
AGENT_PID=""

cleanup() {
  if [[ -n "$AGENT_PID" ]] && kill -0 "$AGENT_PID" 2>/dev/null; then
    kill "$AGENT_PID" 2>/dev/null || true
    wait "$AGENT_PID" 2>/dev/null || true
  fi
  rm -rf -- "$WORK"
}
trap cleanup EXIT

step() { printf '\n==> %s\n' "$*"; }
ok()   { printf '    ok: %s\n' "$*"; }
fail() { printf '\nE2E FAILED: %s\n' "$*" >&2; exit 1; }

# json_get <expr>: evaluate a python expression on the JSON document read from stdin (bound to `d`).
json_get() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }

# req <METHOD> <URL> [JSON_BODY] [BEARER] -> prints body; sets HTTP_STATUS
HTTP_STATUS=""
req() {
  local method="$1" url="$2" body="${3:-}" auth="${4:-}"
  local args=(-sS -o "$WORK/resp" -w '%{http_code}' -X "$method" "$url" -H 'Accept: application/json')
  [[ -n "$body" ]] && args+=(-H 'Content-Type: application/json' --data "$body")
  [[ -n "$auth" ]] && args+=(-H "Authorization: Bearer $auth")
  HTTP_STATUS="$(curl "${args[@]}")" || fail "curl $method $url failed (is the stack running at $BASE?)"
  # req often runs inside $(...); persist the status so the parent shell can check it
  printf '%s' "$HTTP_STATUS" > "$WORK/status"
  cat "$WORK/resp"
}

expect_status() { # <expected> <what>
  HTTP_STATUS="$(cat "$WORK/status" 2>/dev/null || true)"
  [[ "$HTTP_STATUS" == "$1" ]] || fail "$2: expected HTTP $1, got $HTTP_STATUS: $(head -c 400 "$WORK/resp")"
}

register_and_login() { # <email> <password> -> prints JWT
  local email="$1" pw="$2"
  req POST "$API/auth/register" "{\"email\":\"$email\",\"password\":\"$pw\"}" >/dev/null
  expect_status 201 "register $email"
  req POST "$API/auth/login" "{\"email\":\"$email\",\"password\":\"$pw\"}" > "$WORK/login.json"
  expect_status 200 "login $email"
  json_get 'd["access_token"]' < "$WORK/login.json"
}

# ---------------------------------------------------------------------------------------
step "health: $API/health"
req GET "$API/health" >/dev/null
expect_status 200 "health"
ok "console healthy"

step "agent downloads"
for path in /install.sh /downloads/cybertron-agent.tar.gz; do
  code="$(curl -sS -o /dev/null -w '%{http_code}' "$BASE$path")" || fail "GET $path failed"
  [[ "$code" == "200" ]] || fail "GET $path returned HTTP $code"
  ok "GET $path -> 200"
done

RAND="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
PASSWORD="e2e-$(python3 -c 'import secrets; print(secrets.token_urlsafe(12))')"
EMAIL_A="e2e-a-$RAND@example.com"
EMAIL_B="e2e-b-$RAND@example.com"

step "register + login user A ($EMAIL_A)"
JWT_A="$(register_and_login "$EMAIL_A" "$PASSWORD")"
req GET "$API/auth/me" "" "$JWT_A" > "$WORK/me.json"
expect_status 200 "auth/me"
ok "logged in as $(json_get 'd["email"]' < "$WORK/me.json")"

step "create enrollment token"
req POST "$API/agents/enrollment-tokens" "{}" "$JWT_A" > "$WORK/tok.json"
expect_status 201 "enrollment token"
ENROLL_TOKEN="$(json_get 'd["token"]' < "$WORK/tok.json")"
[[ "$ENROLL_TOKEN" == cte_* ]] || fail "enrollment token has unexpected format"
ok "token ${ENROLL_TOKEN:0:8}... install_command: $(json_get 'd["install_command"]' < "$WORK/tok.json" | cut -c1-80)..."

step "install agent into a temp venv"
VENV="$WORK/venv"
if command -v uv >/dev/null 2>&1; then
  uv venv -q --python 3.12 "$VENV"
  uv pip install -q --python "$VENV/bin/python" "$REPO_ROOT/agent"
else
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install -q "$REPO_ROOT/agent"
fi
AGENT="$VENV/bin/cybertron-agent"
"$AGENT" --version

step "enroll agent"
CONFIG="$WORK/agent.json"
"$AGENT" enroll --console "$BASE" --token "$ENROLL_TOKEN" --name "e2e-$RAND" --config "$CONFIG" \
  || fail "agent enroll failed"
# keep the retry buffer inside the temp dir instead of /var/lib/cybertron
python3 - "$CONFIG" "$WORK/buffer.db" <<'PY'
import json, sys
path, buf = sys.argv[1], sys.argv[2]
cfg = json.load(open(path))
cfg["buffer_path"] = buf
cfg["flush_interval_s"] = 2
json.dump(cfg, open(path, "w"), indent=2)
PY
ok "enrolled ($(json_get 'd["agent_id"]' < "$CONFIG"))"

step "enrollment token is single-use"
req POST "$API/agents/enroll" "{\"token\":\"$ENROLL_TOKEN\",\"name\":\"replay\"}" >/dev/null
expect_status 401 "re-using an enrollment token"
ok "replay rejected (401)"

step "run synthetic agent for ${RUN_SECONDS}s"
"$AGENT" run --synthetic --config "$CONFIG" > "$WORK/agent.log" 2>&1 &
AGENT_PID=$!
sleep "$RUN_SECONDS"
kill -0 "$AGENT_PID" 2>/dev/null || { cat "$WORK/agent.log" >&2; fail "agent exited early"; }
kill -INT "$AGENT_PID" 2>/dev/null || true
for _ in $(seq 1 20); do kill -0 "$AGENT_PID" 2>/dev/null || break; sleep 0.5; done
kill "$AGENT_PID" 2>/dev/null || true
wait "$AGENT_PID" 2>/dev/null || true
AGENT_PID=""
tail -n 5 "$WORK/agent.log" | sed 's/^/    agent| /'

step "user A sees flows and alerts (waiting for the worker)"
flows=0; alerts=0
for _ in $(seq 1 30); do
  flows="$(req GET "$API/flows?limit=500" "" "$JWT_A" | json_get 'len(d)')"
  expect_status 200 "GET /flows"
  alerts="$(req GET "$API/alerts?limit=100" "" "$JWT_A" | json_get 'len(d)')"
  expect_status 200 "GET /alerts"
  [[ "$flows" -gt 0 && "$alerts" -gt 0 ]] && break
  sleep 2
done
[[ "$flows" -gt 0 ]] || fail "user A has no flows after ingest (check: docker compose logs worker)"
[[ "$alerts" -gt 0 ]] || fail "user A has $flows flows but no alerts (synthetic port scans should alert)"
ok "flows=$flows alerts=$alerts"
req GET "$API/agents" "" "$JWT_A" > "$WORK/agents.json"
expect_status 200 "GET /agents"
AGENT_ID="$(json_get 'd[0]["id"]' < "$WORK/agents.json")"
ok "agents=$(json_get 'len(d)' < "$WORK/agents.json")"
req GET "$API/stats" "" "$JWT_A" > "$WORK/stats.json"
expect_status 200 "GET /stats"
ok "stats: $(cat "$WORK/stats.json")"

step "tenant isolation: user B ($EMAIL_B)"
JWT_B="$(register_and_login "$EMAIL_B" "$PASSWORD")"
b_flows="$(req GET "$API/flows?limit=500" "" "$JWT_B" | json_get 'len(d)')"
b_alerts="$(req GET "$API/alerts?limit=100" "" "$JWT_B" | json_get 'len(d)')"
b_agents="$(req GET "$API/agents" "" "$JWT_B" | json_get 'len(d)')"
[[ "$b_flows" == "0" ]] || fail "user B sees $b_flows flows of another tenant"
[[ "$b_alerts" == "0" ]] || fail "user B sees $b_alerts alerts of another tenant"
[[ "$b_agents" == "0" ]] || fail "user B sees $b_agents agents of another tenant"
req DELETE "$API/agents/$AGENT_ID" "" "$JWT_B" >/dev/null
expect_status 404 "user B deleting user A's agent"
ok "user B sees 0 flows / 0 alerts / 0 agents; cannot revoke A's agent (404)"

step "unauthenticated access is rejected"
req GET "$API/flows" >/dev/null
HTTP_STATUS="$(cat "$WORK/status")"
[[ "$HTTP_STATUS" == "401" || "$HTTP_STATUS" == "403" ]] || fail "GET /flows without auth returned $HTTP_STATUS"
ok "GET /flows without token -> $HTTP_STATUS"

printf '\nE2E PASSED against %s\n' "$BASE"
