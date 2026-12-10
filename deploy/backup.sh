#!/usr/bin/env bash
# Back up the CyberTron database (pg_dump custom format, via the postgres container).
#
#   deploy/backup.sh [--dir DIR] [--keep N]
#
# Writes DIR/cybertron-YYYYmmdd-HHMMSS.dump (mode 600) and keeps the newest N dumps.
# Defaults: DIR=$BACKUP_DIR or /var/backups/cybertron, N=$BACKUP_KEEP or 14 (both may also be
# set in deploy/.env). Run daily by cybertron-backup.timer (installed by bootstrap.sh).
# Restore with deploy/restore.sh <file>.
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$DEPLOY_DIR/.env"

env_value() { # <NAME>: value from deploy/.env, empty if unset
  [[ -f "$ENV_FILE" ]] || return 0
  sed -n "s/^$1=//p" "$ENV_FILE" | tail -n1
}

BACKUP_DIR="${BACKUP_DIR:-$(env_value BACKUP_DIR)}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/cybertron}"
BACKUP_KEEP="${BACKUP_KEEP:-$(env_value BACKUP_KEEP)}"
BACKUP_KEEP="${BACKUP_KEEP:-14}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir) BACKUP_DIR="${2:?--dir needs a value}"; shift 2 ;;
    --keep) BACKUP_KEEP="${2:?--keep needs a value}"; shift 2 ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "backup: unknown argument: $1" >&2; exit 2 ;;
  esac
done

if ! [[ "$BACKUP_KEEP" =~ ^[1-9][0-9]*$ ]]; then
  echo "backup: BACKUP_KEEP must be a positive integer (got '$BACKUP_KEEP')" >&2
  exit 2
fi

log() { printf '[cybertron-backup %s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

umask 077
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

stamp="$(date +%Y%m%d-%H%M%S)"
target="$BACKUP_DIR/cybertron-$stamp.dump"
tmp="$(mktemp "$BACKUP_DIR/.cybertron-$stamp.XXXXXX")"
trap 'rm -f -- "$tmp"' EXIT

log "dumping database to $target"
# Credentials come from the container's own environment (POSTGRES_USER / POSTGRES_DB).
# shellcheck disable=SC2016  # expanded inside the container, not here
docker compose --project-directory "$DEPLOY_DIR" -f "$DEPLOY_DIR/docker-compose.yml" \
  exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > "$tmp"

if [[ ! -s "$tmp" ]]; then
  log "ERROR: pg_dump produced an empty file"
  exit 1
fi
chmod 600 "$tmp"
mv -- "$tmp" "$target"
trap - EXIT
log "wrote $target ($(wc -c < "$target" | tr -d ' ') bytes)"

# Prune: names sort chronologically, so the oldest come first in the glob.
shopt -s nullglob
dumps=("$BACKUP_DIR"/cybertron-*.dump)
excess=$(( ${#dumps[@]} - BACKUP_KEEP ))
if (( excess > 0 )); then
  for old in "${dumps[@]:0:excess}"; do
    rm -f -- "$old"
    log "pruned $old"
  done
fi
log "done (keeping the newest $BACKUP_KEEP)"
