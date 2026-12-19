#!/usr/bin/env bash
# Download the trained CyberTron model (GitHub Release asset cybertron-model.tar.gz) into
# deploy/models/, which docker compose bind-mounts read-only at /srv/models (api + worker).
#
#   deploy/fetch-model.sh [--tag TAG] [--dir DIR] [--repo OWNER/NAME] [--url URL] [--sha256 HEX]
#
# Without --tag the latest release is used. If no release (or no model asset) exists yet the
# script exits 0 and the console keeps running rules-only. Restart api + worker afterwards
# (`make model-fetch` does both): models are loaded at process start.
# Integrity (CT-05): the tarball must match --sha256 HEX if given, else the SHA256SUMS file
# published next to it (same release / same URL directory). Missing or mismatching -> exit 1,
# nothing installed (the artifacts are pickles: loading them runs code).
set -euo pipefail

REPO="SolidCode321/cybertron"
TAG=""
URL=""
PIN_SHA256=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="$SCRIPT_DIR/models"
ASSET="cybertron-model.tar.gz"
REQUIRED=(classifier.joblib anomaly.joblib model_card.json)

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; }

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
    --sha256) PIN_SHA256="${2:?--sha256 needs a value}"; shift 2 ;;
    --sha256=*) PIN_SHA256="${1#*=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "fetch-model: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

log() { printf '[fetch-model] %s\n' "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
  fi
}

# Expected digest of <name> from a sha256sum-format file ("<hex>  <name>" / "<hex> *<name>").
sum_for() {
  awk -v n="$2" '{f=$2; sub(/^\*/, "", f); if (f == n) {print tolower($1); exit}}' "$1"
}

if [[ -n "$PIN_SHA256" ]]; then
  PIN_SHA256="$(printf '%s' "$PIN_SHA256" | tr 'A-F' 'a-f')"
  [[ "$PIN_SHA256" =~ ^[0-9a-f]{64}$ ]] || die "--sha256 must be 64 hex characters"
fi

if [[ -n "$URL" ]]; then
  :  # explicit mirror / local file:// URL
elif [[ -n "$TAG" ]]; then
  URL="https://github.com/$REPO/releases/download/$TAG/$ASSET"
else
  # Resolve "latest" to a concrete tag first, so the tarball and its SHA256SUMS come from the
  # same release even if a new one is published in between.
  latest="$(curl -sSL --connect-timeout 15 -o /dev/null -w '%{url_effective}' \
    "https://github.com/$REPO/releases/latest" 2>/dev/null || true)"
  if [[ "$latest" == */releases/tag/* ]]; then
    TAG="${latest##*/releases/tag/}"
    URL="https://github.com/$REPO/releases/download/$TAG/$ASSET"
  else
    URL="https://github.com/$REPO/releases/latest/download/$ASSET"
  fi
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

# Verify the tarball BEFORE extracting anything (fail closed).
actual="$(sha256_of "$WORK/$ASSET")"
SUMS=""
if [[ -n "$PIN_SHA256" ]]; then
  expected="$PIN_SHA256"
  log "verifying sha256 against --sha256"
else
  SUMS_URL="${URL%/*}/SHA256SUMS"
  log "downloading $SUMS_URL"
  sums_code="$(curl -sSL --retry 3 --connect-timeout 15 -o "$WORK/SHA256SUMS" -w '%{http_code}' "$SUMS_URL" || true)"
  if [[ "$sums_code" != "200" && ! ( "$SUMS_URL" == file://* && -s "$WORK/SHA256SUMS" ) ]]; then
    die "no SHA256SUMS next to the model (HTTP ${sums_code:-n/a}); refusing to install an unverified model. Pass --sha256 HEX to pin the digest explicitly."
  fi
  SUMS="$WORK/SHA256SUMS"
  expected="$(sum_for "$SUMS" "$ASSET")"
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS has no valid entry for $ASSET"
fi
if [[ "$actual" != "$expected" ]]; then
  die "sha256 mismatch for $ASSET: expected $expected, got $actual - NOT installing"
fi
log "sha256 OK ($actual)"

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
# Per-file digests, when SHA256SUMS lists them (it does for releases built by cybertron_ml.train).
if [[ -n "$SUMS" ]]; then
  for f in "${REQUIRED[@]}"; do
    want="$(sum_for "$SUMS" "$f")"
    if [[ -n "$want" && "$want" != "$(sha256_of "$WORK/extract/$f")" ]]; then
      die "sha256 mismatch for $f inside $ASSET - NOT installing"
    fi
  done
fi
if ! version="$(python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c.get("model_version","?"), "feature_version=" + str(c.get("feature_version","?")))' "$WORK/extract/model_card.json")"; then
  log "ERROR: model_card.json is not valid JSON" >&2
  exit 1
fi

# Atomic-ish install: stage next to DEST, then rename each file into place (same filesystem).
mkdir -p "$DEST"
STAGE="$(mktemp -d "$DEST/.incoming.XXXXXX")"
# Optional models (host process model, L1 triage): each installed only as a pair, only if its digests check out.
OPTIONAL=()
for pair in "host_classifier.joblib host_card.json" "triage_model.joblib triage_card.json"; do
  read -r m c <<<"$pair"
  [[ -f $WORK/extract/$m && -f $WORK/extract/$c ]] || continue
  for f in "$m" "$c"; do
    want=""
    [[ -n "${SUMS:-}" ]] && want="$(sum_for "$SUMS" "$f")"
    if [[ -n "$want" && "$want" != "$(sha256_of "$WORK/extract/$f")" ]]; then
      die "sha256 mismatch for $f inside $ASSET - NOT installing"
    fi
  done
  OPTIONAL+=("$m" "$c")
done
for f in "${REQUIRED[@]}" "${OPTIONAL[@]}"; do
  cp "$WORK/extract/$f" "$STAGE/$f"
  chmod 0644 "$STAGE/$f"
done
# model_card.json last: a reader that sees the new card also sees the new models.
for f in "${OPTIONAL[@]}" classifier.joblib anomaly.joblib model_card.json; do
  mv -f "$STAGE/$f" "$DEST/$f"
done
rmdir "$STAGE" && STAGE=""
log "installed model $version into $DEST"
log "restart the console to load it: docker compose -f deploy/docker-compose.yml restart api worker"
