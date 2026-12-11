#!/usr/bin/env bash
# End-to-end test of a running CyberTron console stack (make up / docker compose up).
#
#   scripts/e2e.sh [BASE_URL]        # default http://localhost  (env: CYBERTRON_URL, E2E_RUN_SECONDS)
#
# register -> login -> enrollment token -> install agent (temp venv) -> enroll ->
# synthetic flows for ~25 s -> assert flows + alerts visible to the owner, invisible to
# another tenant; agent downloads served; security: HttpOnly session cookie, CSRF header
# required for cookie auth, security headers, login rate limit (429).
# Needs: curl, python3, and uv (or python3 >= 3.10 venv). The console must allow registration
# (dev default ALLOW_REGISTRATION=true).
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

step "password policy (CT-04)"
req POST "$API/auth/register" "{\"email\":\"e2e-weak-$RAND@example.com\",\"password\":\"password123\"}" >/dev/null
expect_status 422 "register with a common password"
grep -q password_too_common "$WORK/resp" || fail "weak password: unexpected body $(cat "$WORK/resp")"
ok "common password rejected (422 password_too_common)"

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

step "ingest rejects poison values (CT-01)"
AGENT_KEY="$(json_get 'd["api_key"]' < "$CONFIG")"
NOW_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
FLOW_BASE="\"flow_end_ms\":$NOW_MS,\"src_ip\":\"10.0.0.1\",\"src_port\":1,\"dst_ip\":\"10.0.0.2\",\"dst_port\":2,\"protocol\":6,\"bidirectional_packets\":1,\"bidirectional_bytes\":1"
req POST "$API/ingest" "{\"flow_start_ms\":$NOW_MS,$FLOW_BASE,\"features\":{\"x\":NaN}}" "$AGENT_KEY" >/dev/null
expect_status 422 "ingest with a NaN feature"
req POST "$API/ingest" "{\"flow_start_ms\":1000000000000000000000000000000,$FLOW_BASE}" "$AGENT_KEY" >/dev/null
expect_status 422 "ingest with an overflowing timestamp"
ok "NaN feature and huge timestamp rejected (422)"

step "untrusted strings: NUL / bidi refused, device-reported names sanitised (CT2-01/02)"
req POST "$API/agents/enrollment-tokens" "{}" "$JWT_A" > "$WORK/tok2.json"
expect_status 201 "second enrollment token"
ET2="$(json_get 'd["token"]' < "$WORK/tok2.json")"
req POST "$API/agents/enroll" "{\"token\":\"$ET2\",\"name\":\"dev\\u0000x\"}" >/dev/null
expect_status 422 "enroll name with NUL"
req POST "$API/agents/enroll" "{\"token\":\"$ET2\",\"name\":\"CyberTron Server \\u202e\\u0007your-console\"}" >/dev/null
expect_status 422 "enroll name with a bidi override"
req POST "$API/agents/heartbeat" "{\"hostname\":\"h\\u0000e\",\"ips\":[\"10.0.0.5\"]}" "$AGENT_KEY" >/dev/null
expect_status 422 "heartbeat hostname with NUL"
req POST "$API/rules" "{\"action\":\"deny\",\"field\":\"dst_ip\",\"value\":\"9.9.9.9\",\"reason\":\"b\\u0000d\"}" "$JWT_A" >/dev/null
expect_status 422 "rule reason with NUL"
req POST "$API/ingest" "{\"flow_start_ms\":$NOW_MS,$FLOW_BASE,\"requested_server_name\":\"evil\\r\\nX\"}" "$AGENT_KEY" >/dev/null
expect_status 202 "ingest with a control character in the server name (sanitised, not dropped)"
ok "NUL -> 422 (enroll/heartbeat/rule), bidi name -> 422, odd SNI accepted after cleaning"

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

step "security headers"
curl -sS -D "$WORK/root.h" -o /dev/null "$BASE/" || fail "GET / failed"
for h in content-security-policy x-content-type-options referrer-policy permissions-policy; do
  grep -qi "^$h:" "$WORK/root.h" || fail "GET / is missing the $h header"
done
grep -qi "^content-security-policy:.*frame-ancestors 'none'" "$WORK/root.h" \
  || fail "CSP does not forbid framing"
ok "CSP, nosniff, Referrer-Policy, Permissions-Policy present"

step "cookie session + CSRF"
# __Host- prefix on an https console (CT2-04), plain name on a dev http console.
if [[ "$BASE" == https://* ]]; then CK="__Host-ct_session"; else CK="ct_session"; fi
curl -sS -D "$WORK/login.h" -o /dev/null -X POST "$API/auth/login" -H 'Content-Type: application/json' \
  --data "{\"email\":\"$EMAIL_A\",\"password\":\"$PASSWORD\"}" || fail "cookie login failed"
SET_COOKIE="$(grep -i "^set-cookie: $CK=" "$WORK/login.h" | tr -d '\r' || true)"
[[ -n "$SET_COOKIE" ]] || fail "login did not set the $CK cookie"
grep -qi 'httponly' <<<"$SET_COOKIE" || fail "$CK cookie is not HttpOnly: $SET_COOKIE"
grep -qi 'samesite=strict' <<<"$SET_COOKIE" || fail "$CK cookie is not SameSite=Strict"
SESSION="$(sed -E "s/^[^:]*: $CK=([^;]*).*/\1/" <<<"$SET_COOKIE")"
ok "login sets an HttpOnly, SameSite=Strict $CK cookie"
cookie_post() { # <path> [extra curl args...] -> prints HTTP status
  local path="$1"; shift
  curl -sS -o "$WORK/resp" -w '%{http_code}' -X POST "$API$path" -H "Cookie: $CK=$SESSION" \
    -H 'Content-Type: application/json' --data '{}' "$@"
}
code="$(cookie_post /agents/enrollment-tokens)"
[[ "$code" == "403" ]] || fail "cookie POST without CSRF header returned $code (expected 403)"
grep -q '"csrf"' "$WORK/resp" || fail "403 body is not {\"detail\":\"csrf\"}: $(cat "$WORK/resp")"
ok "cookie POST without X-CyberTron-CSRF -> 403 csrf"
code="$(cookie_post /auth/invites -H 'X-CyberTron-CSRF: 1')"
[[ "$code" == "201" ]] || fail "cookie POST with CSRF header returned $code (expected 201)"
ok "cookie POST with X-CyberTron-CSRF: 1 -> 201 (invite created)"
code="$(curl -sS -o /dev/null -w '%{http_code}' "$API/auth/me" -H "Cookie: $CK=$SESSION")"
[[ "$code" == "200" ]] || fail "GET /auth/me with the cookie returned $code"
curl -sS -D "$WORK/logout.h" -o /dev/null -X POST "$API/auth/logout" -H "Cookie: $CK=$SESSION" \
  -H 'X-CyberTron-CSRF: 1' || fail "logout failed"
grep -qi "^set-cookie: $CK=.*max-age=0" "$WORK/logout.h" || fail "logout did not clear the cookie"
ok "GET /auth/me with cookie -> 200; logout clears the cookie"

step "logout revokes the token server-side (CT2-03)"
code="$(curl -sS -o /dev/null -w '%{http_code}' "$API/auth/me" -H "Cookie: $CK=$SESSION")"
[[ "$code" == "401" ]] || fail "the logged-out session still works: GET /auth/me returned $code"
req GET "$API/auth/me" "" "$JWT_A" >/dev/null
expect_status 200 "another session of the same user after a single logout"
req POST "$API/auth/login" "{\"email\":\"$EMAIL_B\",\"password\":\"$PASSWORD\"}" > "$WORK/loginb2.json"
expect_status 200 "second login of user B"
JWT_B2="$(json_get 'd["access_token"]' < "$WORK/loginb2.json")"
req POST "$API/auth/logout-all" "" "$JWT_B2" >/dev/null
expect_status 204 "logout-all"
req GET "$API/auth/me" "" "$JWT_B2" >/dev/null
expect_status 401 "token after logout-all"
req GET "$API/auth/me" "" "$JWT_B" >/dev/null
expect_status 401 "user B's other session after logout-all"
ok "logged-out token -> 401, other session still 200; logout-all -> every session 401"

# Last: this trips the per-IP login limit for up to a minute.
step "login rate limit (11 rapid bad logins)"
BAD_EMAIL="e2e-rl-$RAND@example.com"
got429=0
for i in $(seq 1 11); do
  code="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$API/auth/login" \
    -H 'Content-Type: application/json' --data "{\"email\":\"$BAD_EMAIL\",\"password\":\"wrong-$i\"}")"
  if [[ "$code" == "429" ]]; then got429=$i; break; fi
  [[ "$code" == "401" ]] || fail "bad login #$i returned $code (expected 401 or 429)"
done
[[ "$got429" -gt 0 ]] || fail "11 bad logins never returned 429 (is Redis up?)"
ok "bad login #$got429 -> 429 rate_limited"

printf '\nE2E PASSED against %s\n' "$BASE"
