#!/usr/bin/env bash
# CyberTron adaptivity demo: same victim agent, same scenarios, before vs after CyberTron adapts.
#
#   benchmark/adaptivity_demo.sh [--console URL] [--email E --password P] [--out DIR]
#                                [--learn-seconds S] [--gap S] [--flush-wait S]
#                                [--keep-lab] [--no-build]
#
#   Phase A (before)  benign_web, beaconing, dns_tunnel, exfiltration, ssh_bruteforce, benign_web
#   Step 1 (feedback) as the user: promote phase A's exfiltration alert (traffic to the fake C2
#                     100.66.0.99) to a deny rule: POST /alerts/{id}/promote
#                     {action: deny, field: dst_ip, scope: all}  ("Always warn me about this computer")
#   Step 2 (learning) benign web + SSH traffic on the victim until >= 500 eligible flows, then one
#                     device-baseline cycle (app.baseline.run_baseline_cycle) run now instead of at
#                     the worker's next 15-min tick; wait > 60 s for the worker's baseline cache
#   Phase B (after)   the same scenarios again, same agent, fresh source IPs
#
# Output: benchmark/results/adaptivity-<ts>/ (before.csv, after.csv, ADAPTIVITY.md, charts).
# SAFETY: all attacks run inside the `cybertron-lab` Docker network (internal, no gateway) and
# only target the lab containers (10.77.0.0/16, pretend internet 100.66.0.0/24). Never change the targets to real hosts.
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$BENCH_DIR/.." && pwd)"
LAB_DIR="$BENCH_DIR/lab"

# shellcheck source=benchmark/lib.sh
source "$BENCH_DIR/lib.sh"

CONSOLE="http://localhost:8080"
AGENT_CONSOLE=""
OUT=""
KEEP_LAB=0
EMAIL=""
PASSWORD=""
GAP=35                     # quiet seconds between scenarios (nfstream idle timeout is 15 s)
FLUSH_WAIT=60              # seconds after a phase before alerts are looked up / scored
LEARN_SECONDS=300          # minimum benign learning traffic before the baseline cycle
BUILD=1
# Separate console user so the promoted deny rule never leaks into run_scenarios.sh results.
CRED_FILE="$LAB_DIR/.adaptivity-credentials"
# The demo promotes a rule on the C2's address, so its exfiltration also goes to the C2 itself
# (run_scenarios.sh uses a fresh per-run drop address instead; see lib.sh).
export EXFIL_TO_C2=1

# Scenario order per phase. "name:octet" -> source alias 10.77.<octet>.<100+index>; the second
# benign_web gets its own octet so each run keeps a unique source IP. Phase B adds 2 to the octet.
PHASE=(benign_web:1 beaconing:1 dns_tunnel:1 exfiltration:1 ssh_bruteforce:1 benign_web:2)

usage() { sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --console) CONSOLE="${2%/}"; shift 2 ;;
    --agent-console) AGENT_CONSOLE="${2%/}"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --password) PASSWORD="$2"; shift 2 ;;
    --learn-seconds) LEARN_SECONDS="$2"; shift 2 ;;
    --gap) GAP="$2"; shift 2 ;;
    --flush-wait) FLUSH_WAIT="$2"; shift 2 ;;
    --keep-lab) KEEP_LAB=1; shift ;;
    --no-build) BUILD=0; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
done
[[ "$GAP" =~ ^[0-9]+$ && "$FLUSH_WAIT" =~ ^[0-9]+$ && "$LEARN_SECONDS" =~ ^[0-9]+$ ]] ||
  die "--gap/--flush-wait/--learn-seconds must be integers"

if [[ -z "$AGENT_CONSOLE" ]]; then
  AGENT_CONSOLE="$(printf '%s' "$CONSOLE" | sed -E 's#://(localhost|127\.0\.0\.1)([:/]|$)#://host.docker.internal\2#')"
fi
[[ "$CONSOLE" =~ ://(localhost|127\.0\.0\.1)([:/]|$) ]] ||
  die "the demo triggers the baseline cycle inside the local deploy/ worker: use a localhost console"
API="$CONSOLE/api/v1"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${OUT:-$BENCH_DIR/results/adaptivity-$TS}"
mkdir -p "$OUT/phase_a" "$OUT/phase_b"
OUT="$(cd "$OUT" && pwd)"
export LAB_STATE_DIR="$LAB_DIR/.state"
LAB=(docker compose -f "$LAB_DIR/docker-compose.yml" -p cybertron-lab)
CONSOLE_DC=(docker compose -f "$REPO_ROOT/deploy/docker-compose.yml")
WORK="$(mktemp -d "${TMPDIR:-/tmp}/cybertron-adapt.XXXXXX")"
STEPS="$OUT/adaptivity_steps.json"   # evidence of the feedback + learning steps

cleanup() {
  local rc=$?
  if [[ $KEEP_LAB -eq 0 ]]; then
    log "tearing down the lab (use --keep-lab to keep it)"
    "${LAB[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  else
    log "lab kept running: docker compose -p cybertron-lab ps"
  fi
  rm -rf -- "$WORK"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# worker_py <mode> [args...]: run benchmark/adaptivity_baseline.py inside the console worker
worker_py() {
  "${CONSOLE_DC[@]}" exec -T worker python - "$AGENT_ID" "$@" <"$BENCH_DIR/adaptivity_baseline.py"
}

# baseline_view: this agent's `baseline` object from GET /agents (JSON)
baseline_view() {
  api GET /agents | python3 -c '
import json, sys
aid = sys.argv[1]
print(json.dumps(next((a.get("baseline") for a in json.load(sys.stdin) if a["id"] == aid), None)))' "$AGENT_ID"
}

# step_json <key> <json-value>: record evidence in $STEPS
step_json() {
  python3 - "$STEPS" "$1" "$2" <<'PY'
import json, os, sys
path, key, val = sys.argv[1], sys.argv[2], sys.argv[3]
d = json.load(open(path)) if os.path.exists(path) else {}
d[key] = json.loads(val)
json.dump(d, open(path, "w"), indent=2)
PY
}

# run_phase <attack_log> <octet-offset> <title>
run_phase() {
  local log_file="$1" off="$2" title="$3" n=0 item name octet
  echo "$ATTACK_LOG_HEADER" >"$log_file"
  for item in "${PHASE[@]}"; do
    n=$(( n + 1 ))
    name="${item%%:*}"; octet=$(( ${item##*:} + off ))
    run_scenario "$name" "$octet" "$log_file" "[$title $n/${#PHASE[@]}]"
    if (( n < ${#PHASE[@]} )); then sleep "$GAP"; fi
  done
}

# ---------------------------------------------------------------------- setup
preflight
[[ -n "$("${CONSOLE_DC[@]}" ps -q worker 2>/dev/null)" ]] || die "the deploy/ worker is not running (make up)"
log "adaptivity demo -> $OUT"
console_login
step_json meta "{\"console\":\"$CONSOLE\",\"user\":\"$EMAIL\",\"started\":\"$(now_utc)\"}"

# A clean "before": remove deny rules on the C2 left over from an earlier demo by this user.
api GET /rules | python3 -c '
import json, sys
for r in json.load(sys.stdin):
    if not r.get("global", r.get("is_global")) and r["field"] == "dst_ip" and r["value"] == sys.argv[1]:
        print(r["id"])' "$C2_IP" >"$WORK/stale_rules" || true
while read -r rid; do
  [[ -n "$rid" ]] || continue
  log "removing rule $rid (dst_ip=$C2_IP) left over from an earlier demo"
  api DELETE "/rules/$rid" >/dev/null
done <"$WORK/stale_rules"

lab_up_and_enroll
step_json meta "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["meta"]; d["agent_id"]=sys.argv[2]; print(json.dumps(d))' "$STEPS" "$AGENT_ID")"

# ---------------------------------------------------------------------- phase A
log "=== PHASE A (before) ==="
run_phase "$OUT/phase_a/attack_log.csv" 0 A
log "phase A done; waiting ${FLUSH_WAIT}s for flows/alerts to flush"
sleep "$FLUSH_WAIT"
step_json baseline_after_phase_a "$(baseline_view)"

# ---------------------------------------------------------------------- step 1: feedback
EXFIL_ALIAS="$(awk -F, '$1=="exfiltration" {print $6; exit}' "$OUT/phase_a/attack_log.csv")"
log "=== STEP 1 (user feedback): promote the exfiltration alert ($EXFIL_ALIAS -> $C2_IP) ==="
ALERT_ID=""
for _ in $(seq 1 24); do
  ALERT_ID="$(api GET '/alerts?limit=500' | python3 -c '
import json, sys
aid, src, c2 = sys.argv[1:4]
rows = [a for a in json.load(sys.stdin) if a["agent_id"] == aid and a["dst_ip"] == c2]
pick = [a for a in rows if a["src_ip"] == src] or rows   # prefer the exfiltration run itself
pick.sort(key=lambda a: a["created_at"])
print(pick[0]["id"] if pick else "")' "$AGENT_ID" "$EXFIL_ALIAS" "$C2_IP")"
  [[ -n "$ALERT_ID" ]] && break
  sleep 5
done
[[ -n "$ALERT_ID" ]] || die "phase A raised no alert for traffic to $C2_IP: nothing to give feedback on"
api GET '/alerts?limit=500' | python3 -c '
import json, sys
print(json.dumps(next(a for a in json.load(sys.stdin) if a["id"] == sys.argv[1])))' "$ALERT_ID" >"$WORK/alert.json"
step_json feedback_alert "$(cat "$WORK/alert.json")"
PROMOTE_BODY='{"action":"deny","field":"dst_ip","scope":"all"}'
api POST "/alerts/$ALERT_ID/promote" "$PROMOTE_BODY" >"$WORK/promote.json"
step_json feedback_promote "{\"request\":\"POST /api/v1/alerts/$ALERT_ID/promote\",\"body\":$PROMOTE_BODY,\"response\":$(cat "$WORK/promote.json")}"
log "  rule created: $(json_get '"{action} {field}={value} (source={source})".format(**d["rule"])' <"$WORK/promote.json")"

# ---------------------------------------------------------------------- step 2: learning
log "=== STEP 2 (learning): benign traffic for >= ${LEARN_SECONDS}s and until >= 500 eligible flows ==="
LEARN_START="$(now_utc)"
learn_t0=$SECONDS
rounds=0
while :; do
  rounds=$(( rounds + 1 ))
  # Normal household use from the client's own address (10.77.0.20, not a scored pair):
  # browsing the victim's web server and a few admin SSH logins, in parallel.
  lab_exec client "/lab/benign_web.sh $VICTIM_IP 60 & /lab/benign_ssh.sh $VICTIM_IP 4 $LAB_PASSWORD >/dev/null; wait" \
    >"$WORK/learn.out" 2>&1 || log "  (benign traffic exited non-zero; continuing)"
  sleep 20   # nfstream idle timeout (15 s) + shipping, so the round's flows are stored
  eligible="$(worker_py count | json_get 'd["eligible"]')"
  log "  learning round $rounds: $(tail -n1 "$WORK/learn.out"); eligible flows for this device: $eligible"
  (( SECONDS - learn_t0 >= LEARN_SECONDS && eligible >= 500 )) && break
  (( rounds < 30 )) || die "device still below 500 eligible flows after $rounds rounds"
done
log "  running the device-baseline cycle now (the worker would do the same within 15 min)"
worker_py train "$LEARN_START" >"$WORK/train.json"
step_json baseline_training "$(cat "$WORK/train.json")"
log "  $(cat "$WORK/train.json")"
step_json learning "{\"started\":\"$LEARN_START\",\"seconds\":$(( SECONDS - learn_t0 )),\"rounds\":$rounds}"
BASELINE="$(baseline_view)"
step_json baseline_after_training "$BASELINE"
[[ "$(printf '%s' "$BASELINE" | json_get 'd["status"]')" == "active" ]] ||
  die "GET /agents does not report baseline.status == active: $BASELINE"
log "  GET /agents -> baseline: $BASELINE"
log "  waiting 75s: the worker caches device baselines for up to 60 s (and rules for 30 s)"
sleep 75

# ---------------------------------------------------------------------- phase B
log "=== PHASE B (after) ==="
run_phase "$OUT/phase_b/attack_log.csv" 2 B
log "phase B done; waiting ${FLUSH_WAIT}s for flows/alerts to flush"
sleep "$FLUSH_WAIT"
step_json meta "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["meta"]; d["ended"]=sys.argv[2]; print(json.dumps(d))' "$STEPS" "$(now_utc)")"

# ---------------------------------------------------------------------- score + report
SOURCE="$(resolve_source auto)"
log "scoring both phases (flow source: $SOURCE)"
export BENCH_PASSWORD="$PASSWORD"
for ph in a b; do
  args=(--console "$CONSOLE" --email "$EMAIL" --agent-id "$AGENT_ID"
    --attack-log "$OUT/phase_$ph/attack_log.csv" --out "$OUT/phase_$ph")
  [[ "$SOURCE" == "db" ]] && args+=(--from-db)
  python3 "$BENCH_DIR/score.py" "${args[@]}" >/dev/null
done
cp "$OUT/phase_a/results.csv" "$OUT/before.csv"
cp "$OUT/phase_b/results.csv" "$OUT/after.csv"
py_charts "$BENCH_DIR/adaptivity_report.py" --out "$OUT"
"${LAB[@]}" logs --no-color victim 2>&1 | tail -n 200 >"$OUT/victim_agent.log" || true
log "done: $OUT/ADAPTIVITY.md"
