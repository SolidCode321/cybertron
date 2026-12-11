#!/usr/bin/env bash
# CyberTron scenario harness: run real attacks + benign traffic in an isolated Docker lab,
# log every attack window, then score the console's verdicts/alerts against that log.
#
#   benchmark/run_scenarios.sh [--console URL] [--set dev|test|benign|test_v2|benign_v2|all[,..]]
#                              [--scenarios a,b,c] [--repeat N] [--seed N] [--out DIR] [--keep-lab]
#                              [--email E --password P] [--gap S] [--flush-wait S]
#                              [--source auto|api|db] [--no-build] [--no-score] [--traffic-check]
#   --set picks variant sets (default all = benign + dev + test; test_v2/benign_v2 = blind held-out
#   set, only when named); --scenarios picks names instead. --no-score skips score.py (and the flush
#   wait); --traffic-check counts each run's packets on the victim NIC into traffic_check.jsonl.
#
# SAFETY: all attacks run inside the `cybertron-lab` Docker networks (internal, no gateway) and
# only ever target the lab containers (10.77.0.0/16, pretend internet 100.66.0.0/24). Never change the targets to real hosts.
# See benchmark/README.md.
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$BENCH_DIR/.." && pwd)"
LAB_DIR="$BENCH_DIR/lab"

# shellcheck source=benchmark/lib.sh
source "$BENCH_DIR/lib.sh"   # scenarios, lab IPs, api/lab helpers, scenario specs

CONSOLE="http://localhost:8080"
AGENT_CONSOLE=""           # console URL as seen from the victim container (derived if empty)
SCENARIOS=""
SETS="all"
REPEAT=1
OUT=""
KEEP_LAB=0
EMAIL=""
PASSWORD=""
GAP=35                     # quiet seconds between scenarios (nfstream idle timeout is 15 s)
FLUSH_WAIT=60              # seconds after the last scenario before scoring
SOURCE="auto"              # where score.py reads flows from
BUILD=1
SCORE=1
TRAFFIC_CHECK=0

usage() { sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --console) CONSOLE="${2%/}"; shift 2 ;;
    --agent-console) AGENT_CONSOLE="${2%/}"; shift 2 ;;
    --scenarios) SCENARIOS="$2"; shift 2 ;;
    --set) SETS="$2"; shift 2 ;;
    --seed) SEED="$2"; shift 2 ;;
    --repeat) REPEAT="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --keep-lab) KEEP_LAB=1; shift ;;
    --email) EMAIL="$2"; shift 2 ;;
    --password) PASSWORD="$2"; shift 2 ;;
    --gap) GAP="$2"; shift 2 ;;
    --flush-wait) FLUSH_WAIT="$2"; shift 2 ;;
    --source) SOURCE="$2"; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    --no-score) SCORE=0; shift ;;
    --traffic-check) TRAFFIC_CHECK=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
done

[[ "$REPEAT" =~ ^[1-9][0-9]?$ ]] || die "--repeat must be 1..99"
[[ "$SEED" =~ ^[0-9]{1,6}$ ]] || die "--seed must be an integer (0..999999)"
[[ "$GAP" =~ ^[0-9]+$ && "$FLUSH_WAIT" =~ ^[0-9]+$ ]] || die "--gap/--flush-wait must be integers"
case "$SOURCE" in auto | api | db) ;; *) die "--source must be auto, api or db" ;; esac

SELECTED=()
if [[ -n "$SCENARIOS" && "$SCENARIOS" != "all" ]]; then
  IFS=',' read -r -a SELECTED <<<"$SCENARIOS"
  check_scenarios "${SELECTED[@]}"
else
  [[ "$SCENARIOS" == "all" ]] && SETS=all
  IFS=',' read -r -a set_list <<<"$SETS"
  for st in "${set_list[@]}"; do
    case "$st" in
      all) SELECTED+=("${BENIGN_SCENARIOS[@]}" "${DEV_SCENARIOS[@]}" "${TEST_SCENARIOS[@]}") ;;
      benign) SELECTED+=("${BENIGN_SCENARIOS[@]}") ;;
      dev) SELECTED+=("${DEV_SCENARIOS[@]}") ;;
      test) SELECTED+=("${TEST_SCENARIOS[@]}") ;;
      test_v2) SELECTED+=("${TEST_V2_SCENARIOS[@]}") ;;
      benign_v2) SELECTED+=("${BENIGN_V2_SCENARIOS[@]}") ;;
      *) die "unknown set '$st' (dev, test, benign, test_v2, benign_v2, all)" ;;
    esac
  done
fi

if [[ -z "$AGENT_CONSOLE" ]]; then
  AGENT_CONSOLE="$(printf '%s' "$CONSOLE" | sed -E 's#://(localhost|127\.0\.0\.1)([:/]|$)#://host.docker.internal\2#')"
fi
API="$CONSOLE/api/v1"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${OUT:-$BENCH_DIR/results/$TS}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
ATTACK_LOG="$OUT/attack_log.csv"
TRAFFIC_LOG="$OUT/traffic_check.jsonl"   # used by lib.sh when TRAFFIC_CHECK=1
export TRAFFIC_CHECK TRAFFIC_LOG
export LAB_STATE_DIR="$LAB_DIR/.state"
LAB=(docker compose -f "$LAB_DIR/docker-compose.yml" -p cybertron-lab)
WORK="$(mktemp -d "${TMPDIR:-/tmp}/cybertron-bench.XXXXXX")"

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

# ------------------------------------------------------------------------------ preflight
preflight
# The pretend internet (100.66.0.0/16) is CGNAT space, which the console counts as local unless
# DETECT_LOCAL_NETWORKS says what "home" is. Without it the exfiltration detector never fires here.
if [[ "$CONSOLE" =~ ://(localhost|127\.0\.0\.1)([:/]|$) ]]; then
  local_nets="$(docker compose -f "$REPO_ROOT/deploy/docker-compose.yml" exec -T worker printenv DETECT_LOCAL_NETWORKS 2>/dev/null || true)"
  if [[ "$local_nets" != *10.77.* ]]; then
    log "WARNING: the console worker has DETECT_LOCAL_NETWORKS='${local_nets}'. Set DETECT_LOCAL_NETWORKS=10.77.0.0/16"
    log "         in deploy/.env and restart (docker compose -f deploy/docker-compose.yml up -d), or the lab's"
    log "         outside hosts (100.66.0.0/16) count as local and exfiltration scenarios cannot be detected."
  else
    log "console DETECT_LOCAL_NETWORKS=$local_nets"
  fi
fi
log "scenarios (${#SELECTED[@]}): ${SELECTED[*]} x$REPEAT, seed $SEED  ->  $OUT"

# ------------------------------------------------------------------------- console user + lab
console_login
lab_up_and_enroll

# --------------------------------------------------------------------------- scenarios
echo "$ATTACK_LOG_HEADER" >"$ATTACK_LOG"
RUN_T0=$SECONDS
total=$(( ${#SELECTED[@]} * REPEAT )); n=0
for r in $(seq 1 "$REPEAT"); do
  for name in "${SELECTED[@]}"; do
    n=$(( n + 1 ))
    run_scenario "$name" "$r" "$ATTACK_LOG" "[$n/$total]"
    if (( n < total )); then
      log "  quiet ${GAP}s"
      sleep "$GAP"
    fi
  done
done

if [[ $SCORE -eq 0 ]]; then
  log "all scenarios done in $(( (SECONDS - RUN_T0) / 60 )) min; --no-score: not scoring"
  "${LAB[@]}" logs --no-color victim >"$WORK/victim.log" 2>&1 || true
  tail -n 200 "$WORK/victim.log" >"$OUT/victim_agent.log" || true
  log "done: $ATTACK_LOG"
  [[ $TRAFFIC_CHECK -eq 1 ]] && log "traffic check: $TRAFFIC_LOG"
  exit 0
fi

log "all scenarios done in $(( (SECONDS - RUN_T0) / 60 )) min; waiting ${FLUSH_WAIT}s for flow export + scoring to flush"
sleep "$FLUSH_WAIT"

# ------------------------------------------------------------------------------ score
SOURCE="$(resolve_source "$SOURCE")"
log "scoring (flow source: $SOURCE)"
export BENCH_PASSWORD="$PASSWORD"   # passed via env, not argv
SCORE_ARGS=(--console "$CONSOLE" --email "$EMAIL" --agent-id "$AGENT_ID"
  --attack-log "$ATTACK_LOG" --out "$OUT")
[[ "$SOURCE" == "db" ]] && SCORE_ARGS+=(--from-db)
py_charts "$BENCH_DIR/score.py" "${SCORE_ARGS[@]}"
"${LAB[@]}" logs --no-color victim >"$WORK/victim.log" 2>&1 || true
tail -n 200 "$WORK/victim.log" >"$OUT/victim_agent.log" || true
log "done: $OUT/RESULTS.md"
