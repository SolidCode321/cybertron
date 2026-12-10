#!/usr/bin/env bash
# CyberTron console — one-shot server installer for a fresh Ubuntu 22.04 / 24.04 host.
#
#   curl -fsSL https://raw.githubusercontent.com/SolidCode321/cybertron/main/deploy/bootstrap.sh \
#     | sudo bash -s -- [--domain console.example.com] [--repo URL] [--branch main]
#
# Without --domain the public IP is detected and <a-b-c-d>.sslip.io is used, so you get
# automatic Let's Encrypt HTTPS without owning a domain.
# Idempotent: re-running pulls the latest code and redeploys (secrets in deploy/.env are kept).
# The whole script is wrapped in { ... } so bash parses it fully before running: a re-run
# from the checkout stays safe while `git reset` rewrites this very file.
{
set -euo pipefail

ORIG_ARGS=("$@")
# Fingerprint of the script bash is running now (empty when piped from curl), taken before
# the checkout update can overwrite the file on disk.
SELF_SUM="$(sha256sum "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null | cut -d" " -f1 || true)"
REPO_URL="https://github.com/SolidCode321/cybertron.git"
BRANCH="main"
DOMAIN=""
INSTALL_DIR="/opt/cybertron-console"
LOG_FILE="/var/log/cybertron-bootstrap.log"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --domain=*) DOMAIN="${1#*=}"; shift ;;
    --repo) REPO_URL="${2:-}"; shift 2 ;;
    --repo=*) REPO_URL="${1#*=}"; shift ;;
    --branch) BRANCH="${2:-}"; shift 2 ;;
    --branch=*) BRANCH="${1#*=}"; shift ;;
    --dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "bootstrap: unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "bootstrap: must run as root (use sudo)." >&2
  exit 1
fi

touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
# On a re-exec stdout already goes through tee; adding another would log every line twice.
if [[ -z "${CYBERTRON_BOOTSTRAP_REEXEC:-}" ]]; then
  exec > >(tee -a "$LOG_FILE") 2>&1
fi

log() { printf '[cybertron-bootstrap %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
log "starting (repo=$REPO_URL branch=$BRANCH dir=$INSTALL_DIR domain=${DOMAIN:-<auto>})"

export DEBIAN_FRONTEND=noninteractive

# --- 1. swap on small instances --------------------------------------------------------
mem_kb="$(awk '/MemTotal/ {print $2}' /proc/meminfo)"
swap_kb="$(awk '/SwapTotal/ {print $2}' /proc/meminfo)"
if [[ "$mem_kb" -lt 3000000 && "$swap_kb" -eq 0 && ! -f /swapfile ]]; then
  log "RAM < 3G and no swap: creating 2G /swapfile"
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# --- 2. packages: git, curl, docker (+ compose plugin) ---------------------------------
if ! command -v git >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
  log "installing git/curl"
  apt-get update -y
  apt-get install -y git curl ca-certificates
fi
if ! command -v docker >/dev/null 2>&1; then
  log "installing Docker Engine (get.docker.com)"
  curl -fsSL https://get.docker.com | sh
fi
if ! docker compose version >/dev/null 2>&1; then
  log "installing docker compose plugin"
  apt-get update -y
  apt-get install -y docker-compose-plugin
fi
systemctl enable --now docker

# --- 3. code -----------------------------------------------------------------------------
if [[ -d "$INSTALL_DIR/.git" ]]; then
  log "updating existing checkout in $INSTALL_DIR"
  git -C "$INSTALL_DIR" remote set-url origin "$REPO_URL"
  git -C "$INSTALL_DIR" fetch --depth 1 origin "$BRANCH"
  git -C "$INSTALL_DIR" checkout -B "$BRANCH" FETCH_HEAD
  git -C "$INSTALL_DIR" reset --hard FETCH_HEAD
else
  log "cloning $REPO_URL ($BRANCH) into $INSTALL_DIR"
  mkdir -p "$(dirname "$INSTALL_DIR")"
  git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
fi

# bash already parsed this (old) script; if the checkout brought a newer bootstrap.sh, run
# that instead - once - so new steps (e.g. model download) apply on this very update.
NEW_SELF="$INSTALL_DIR/deploy/bootstrap.sh"
NEW_SUM="$(sha256sum "$NEW_SELF" 2>/dev/null | cut -d" " -f1 || true)"
if [[ -z "${CYBERTRON_BOOTSTRAP_REEXEC:-}" && -n "$NEW_SUM" && "$NEW_SUM" != "$SELF_SUM" ]]; then
  log "bootstrap.sh was updated; re-running the new version"
  CYBERTRON_BOOTSTRAP_REEXEC=1 exec bash "$NEW_SELF" "${ORIG_ARGS[@]}"
fi

# --- 4. public address -------------------------------------------------------------------
detect_ip() {
  local token ip=""
  token="$(curl -fsS -m 3 -X PUT http://169.254.169.254/latest/api/token \
    -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null || true)"
  if [[ -n "$token" ]]; then
    ip="$(curl -fsS -m 3 -H "X-aws-ec2-metadata-token: $token" \
      http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)"
  fi
  if [[ ! "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    ip="$(curl -fsS -m 5 https://checkip.amazonaws.com 2>/dev/null | tr -d '[:space:]' || true)"
  fi
  [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && echo "$ip"
}

ENV_FILE="$INSTALL_DIR/deploy/.env"
if [[ -f "$ENV_FILE" ]]; then
  log "keeping existing $ENV_FILE"
else
  if [[ -z "$DOMAIN" ]]; then
    ip="$(detect_ip || true)"
    if [[ -z "$ip" ]]; then
      log "ERROR: could not detect public IP; re-run with --domain <name>"
      exit 1
    fi
    DOMAIN="${ip//./-}.sslip.io"
    log "no --domain given; using $DOMAIN"
  fi
  bash "$INSTALL_DIR/deploy/gen-env.sh" --prod --domain "$DOMAIN"
fi

# --- 5. ML model (optional: without one the console runs rules-only) ---------------------
mkdir -p "$INSTALL_DIR/deploy/models"
card="$INSTALL_DIR/deploy/models/model_card.json"
card_before="$(cksum < "$card" 2>/dev/null || true)"
log "fetching the latest trained model (GitHub release), if any"
if ! bash "$INSTALL_DIR/deploy/fetch-model.sh" --dir "$INSTALL_DIR/deploy/models"; then
  log "WARNING: model download failed; continuing (rules-only until 'make model-fetch')"
fi

# --- 6. build & start ----------------------------------------------------------------------
cd "$INSTALL_DIR/deploy"
log "building and starting the stack (first build takes several minutes)"
docker compose up -d --build --remove-orphans
if [[ "$(cksum < "$card" 2>/dev/null || true)" != "$card_before" ]]; then
  log "model changed: restarting api + worker to load it"
  docker compose restart api worker
fi
docker image prune -f >/dev/null 2>&1 || true

# --- 7. daily database backups (systemd timer) -------------------------------------------
log "installing cybertron-backup.timer (daily 03:00, dumps in /var/backups/cybertron)"
chmod +x "$INSTALL_DIR/deploy/backup.sh" "$INSTALL_DIR/deploy/restore.sh"
sed "s|@INSTALL_DIR@|$INSTALL_DIR|g" "$INSTALL_DIR/deploy/systemd/cybertron-backup.service" \
  > /etc/systemd/system/cybertron-backup.service
install -m 644 "$INSTALL_DIR/deploy/systemd/cybertron-backup.timer" \
  /etc/systemd/system/cybertron-backup.timer
systemctl daemon-reload
systemctl enable --now cybertron-backup.timer

# --- 8. wait for health ------------------------------------------------------------------
log "waiting for the API to become healthy"
api_id="$(docker compose ps -q api)"
healthy=0
for _ in $(seq 1 90); do
  status="$(docker inspect -f '{{.State.Health.Status}}' "$api_id" 2>/dev/null || echo unknown)"
  if [[ "$status" == "healthy" ]]; then healthy=1; break; fi
  sleep 5
done

public_url="$(grep -E '^PUBLIC_URL=' "$ENV_FILE" | head -n1 | cut -d= -f2-)"
if [[ "$healthy" -ne 1 ]]; then
  log "WARNING: API not healthy after ~7.5 min. Inspect with:"
  log "  cd $INSTALL_DIR/deploy && docker compose ps && docker compose logs --tail=100 api"
  exit 1
fi

log "API healthy."
log "CyberTron console: $public_url"
log "(HTTPS certificate is issued on first request; allow up to a minute.)"
log "Update later with: sudo $INSTALL_DIR/deploy/bootstrap.sh"
log "Backups: daily 03:00 to /var/backups/cybertron (run now: sudo $INSTALL_DIR/deploy/backup.sh)"
if grep -q '^ALLOW_REGISTRATION=true' "$ENV_FILE"; then
  log "NOTE: ALLOW_REGISTRATION=true - anyone can sign up. For invite-only, set it to false in"
  log "      $ENV_FILE and run: cd $INSTALL_DIR/deploy && docker compose up -d"
fi
exit 0
}
