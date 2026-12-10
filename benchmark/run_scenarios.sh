#!/usr/bin/env bash
# CyberTron scenario harness: run real attacks + benign traffic in an isolated Docker lab,
# log every attack window, then score the console's verdicts/alerts against that log.
#
#   benchmark/run_scenarios.sh [--console URL] [--scenarios all|a,b,c] [--repeat N]
#                              [--out DIR] [--keep-lab] [--email E --password P]
#                              [--gap S] [--flush-wait S] [--source auto|api|db] [--no-build]
#
# SAFETY: all attacks run inside the `cybertron-lab` Docker network (internal, no gateway) and
# only ever target the lab containers (10.77.0.0/16). Never change the targets to real hosts.
# See benchmark/README.md.
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$BENCH_DIR/.." && pwd)"
LAB_DIR="$BENCH_DIR/lab"

# shellcheck source=benchmark/lib.sh
source "$BENCH_DIR/lib.sh"   # scenarios, lab IPs, api/lab helpers, scenario specs

CONSOLE="http://localhost:8080"
AGENT_CONSOLE=""           # console URL as seen from the victim container (derived if empty)
SCENARIOS="all"
REPEAT=1
OUT=""
KEEP_LAB=0
EMAIL=""
PASSWORD=""
GAP=35                     # quiet seconds between scenarios (nfstream idle timeout is 15 s)
FLUSH_WAIT=60              # seconds after the last scenario before scoring
SOURCE="auto"              # where score.py reads flows from
BUILD=1

usage() { sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --console) CONSOLE="${2%/}"; shift 2 ;;
    --agent-console) AGENT_CONSOLE="${2%/}"; shift 2 ;;
    --scenarios) SCENARIOS="$2"; shift 2 ;;
    --repeat) REPEAT="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --keep-lab) KEEP_LAB=1; shift ;;
    --email) EMAIL="$2"; shift 2 ;;
    --password) PASSWORD="$2"; shift 2 ;;
    --gap) GAP="$2"; shift 2 ;;
    --flush-wait) FLUSH_WAIT="$2"; shift 2 ;;
    --source) SOURCE="$2"; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
done

[[ "$REPEAT" =~ ^[1-9][0-9]?$ ]] || die "--repeat must be 1..99"
[[ "$GAP" =~ ^[0-9]+$ && "$FLUSH_WAIT" =~ ^[0-9]+$ ]] || die "--gap/--flush-wait must be integers"
case "$SOURCE" in auto | api | db) ;; *) die "--source must be auto, api or db" ;; esac

if [[ "$SCENARIOS" == "all" ]]; then
  SELECTED=("${ALL_SCENARIOS[@]}")
else
  IFS=',' read -r -a SELECTED <<<"$SCENARIOS"
  check_scenarios "${SELECTED[@]}"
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
log "scenarios: ${SELECTED[*]} x$REPEAT  ->  $OUT"

# ------------------------------------------------------------------------- console user + lab
console_login
lab_up_and_enroll

# --------------------------------------------------------------------------- scenarios
echo "scenario,label,start_utc,end_utc,attacker_ip,target_ip,command" >"$ATTACK_LOG"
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

log "all scenarios done; waiting ${FLUSH_WAIT}s for flow export + scoring to flush"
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
