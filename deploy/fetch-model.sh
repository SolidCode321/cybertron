#!/usr/bin/env bash
# Download the trained CyberTron model (GitHub Release asset cybertron-model.tar.gz) into
# deploy/models/, which docker compose bind-mounts read-only at /srv/models (api + worker).
#
#   deploy/fetch-model.sh [--tag TAG] [--dir DIR] [--repo OWNER/NAME] [--url URL]
#
# Without --tag the latest release is used. If no release (or no model asset) exists yet the
# script exits 0 and the console keeps running rules-only. Restart api + worker afterwards
# (`make model-fetch` does both): models are loaded at process start.
set -euo pipefail

REPO="SolidCode321/cybertron"
TAG=""
URL=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="$SCRIPT_DIR/models"
ASSET="cybertron-model.tar.gz"
REQUIRED=(classifier.joblib anomaly.joblib model_card.json)

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag) TAG="${2:?--tag needs a value}"; shift 2 ;;
    --tag=*) TAG="${1#*=}"; shift ;;
    --dir) DEST="${2:?--dir needs a value}"; shift 2 ;;
    --dir=*) DEST="${1#*=}"; shift ;;
    --repo) REPO="${2:?--repo needs a value}"; shift 2 ;;
    --repo=*) REPO="${1#*=}"; shift ;;
    --url) URL="${2:?--url needs a value}"; shift 2 ;;
    --url=*) URL="${1#*=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "fetch-model: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

log() { printf '[fetch-model] %s\n' "$*"; }

if [[ -n "$URL" ]]; then
  :  # explicit mirror / local file:// URL
elif [[ -n "$TAG" ]]; then
  URL="https://github.com/$REPO/releases/download/$TAG/$ASSET"
else
  URL="https://github.com/$REPO/releases/latest/download/$ASSET"
fi

STAGE=""
WORK="$(mktemp -d "${TMPDIR:-/tmp}/cybertron-model.XXXXXX")"
trap 'rm -rf "$WORK" ${STAGE:+"$STAGE"}' EXIT

log "downloading $URL"
http_code="$(curl -sSL --retry 3 --connect-timeout 15 -o "$WORK/$ASSET" -w '%{http_code}' "$URL" || true)"
if [[ "$http_code" == "404" ]]; then
  log "no model release found (HTTP 404) - console keeps running rules-only. Nothing to do."
  exit 0
fi
if [[ "$http_code" != "200" && ! ( "$URL" == file://* && "$http_code" == "000" && -s "$WORK/$ASSET" ) ]]; then
  log "ERROR: download failed (HTTP ${http_code:-n/a})" >&2
  exit 1
fi

# Extract into the private temp dir and validate before touching DEST.
mkdir -p "$WORK/extract"
if ! tar -xzf "$WORK/$ASSET" -C "$WORK/extract" --no-same-owner --no-same-permissions; then
  log "ERROR: $ASSET is not a valid tar.gz" >&2
  exit 1
fi
for f in "${REQUIRED[@]}"; do
  if [[ ! -f "$WORK/extract/$f" || -L "$WORK/extract/$f" ]]; then
    log "ERROR: $ASSET has no regular file $f at the archive root" >&2
    exit 1
  fi
done
if ! version="$(python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c.get("model_version","?"), "feature_version=" + str(c.get("feature_version","?")))' "$WORK/extract/model_card.json")"; then
  log "ERROR: model_card.json is not valid JSON" >&2
  exit 1
fi

# Atomic-ish install: stage next to DEST, then rename each file into place (same filesystem).
mkdir -p "$DEST"
STAGE="$(mktemp -d "$DEST/.incoming.XXXXXX")"
for f in "${REQUIRED[@]}"; do
  cp "$WORK/extract/$f" "$STAGE/$f"
  chmod 0644 "$STAGE/$f"
done
# model_card.json last: a reader that sees the new card also sees the new models.
for f in classifier.joblib anomaly.joblib model_card.json; do
  mv -f "$STAGE/$f" "$DEST/$f"
done
rmdir "$STAGE" && STAGE=""
log "installed model $version into $DEST"
log "restart the console to load it: docker compose -f deploy/docker-compose.yml restart api worker"
