#!/usr/bin/env bash
# Restore a CyberTron database dump made by deploy/backup.sh.
#
#   deploy/restore.sh <file.dump> [--yes] [--db NAME]
#
# Default: replaces the LIVE database (stops api + worker, restores, starts them again).
# --db NAME restores into a separate database instead (created if missing; the live one is
# untouched), e.g. to inspect or test a backup:  deploy/restore.sh x.dump --db cybertron_restore_test
# --yes skips the confirmation prompt.
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE=(docker compose --project-directory "$DEPLOY_DIR" -f "$DEPLOY_DIR/docker-compose.yml")

FILE=""
YES=0
DB=""

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes|-y) YES=1; shift ;;
    --db) DB="${2:?--db needs a value}"; shift 2 ;;
    --db=*) DB="${1#*=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "restore: unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)
      [[ -z "$FILE" ]] || { echo "restore: only one file may be given" >&2; exit 2; }
      FILE="$1"; shift ;;
  esac
done

[[ -n "$FILE" ]] || { usage >&2; exit 2; }
[[ -f "$FILE" ]] || { echo "restore: no such file: $FILE" >&2; exit 1; }
if [[ -n "$DB" && ! "$DB" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]; then
  echo "restore: --db must be a plain lowercase identifier (got '$DB')" >&2
  exit 2
fi

log() { printf '[cybertron-restore %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

pg() { # run a shell snippet inside the postgres container (sees POSTGRES_USER / POSTGRES_DB)
  "${COMPOSE[@]}" exec -T postgres sh -c "$1" < /dev/null  # never eat the prompt's stdin
}

# shellcheck disable=SC2016  # expanded inside the container
LIVE_DB="$(pg 'printf %s "$POSTGRES_DB"')"
TARGET_DB="${DB:-$LIVE_DB}"

if [[ "$YES" -ne 1 ]]; then
  if [[ "$TARGET_DB" == "$LIVE_DB" ]]; then
    echo "This REPLACES the live CyberTron database '$LIVE_DB' with $FILE."
    echo "Everything recorded since that backup will be lost. api and worker restart."
  else
    echo "This restores $FILE into the separate database '$TARGET_DB' (live data untouched)."
  fi
  read -r -p "Type 'yes' to continue: " answer
  [[ "$answer" == "yes" ]] || { echo "restore: cancelled."; exit 1; }
fi

if [[ "$TARGET_DB" == "$LIVE_DB" ]]; then
  log "stopping api + worker"
  "${COMPOSE[@]}" stop api worker
  restart() { log "starting api + worker"; "${COMPOSE[@]}" start api worker; }
  trap restart EXIT
else
  log "creating database $TARGET_DB if missing"
  # shellcheck disable=SC2016
  pg "psql -U \"\$POSTGRES_USER\" -d postgres -tAc \"SELECT 1 FROM pg_database WHERE datname='$TARGET_DB'\" | grep -q 1 \
      || createdb -U \"\$POSTGRES_USER\" '$TARGET_DB'"
fi

log "restoring $FILE into $TARGET_DB"
"${COMPOSE[@]}" exec -T postgres sh -c \
  "pg_restore -U \"\$POSTGRES_USER\" -d '$TARGET_DB' --clean --if-exists --no-owner --exit-on-error" < "$FILE"
log "restore complete"
