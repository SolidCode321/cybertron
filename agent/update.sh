#!/usr/bin/env bash
# CyberTron agent auto-update. install.sh copies this to /opt/cybertron/update.sh; it runs
# hourly as root (Linux: cybertron-agent-update.timer, macOS: LaunchDaemon
# com.cybertron.agent.update). When the console serves a different agent version it downloads
# the console's install.sh and runs it in upgrade mode (no token: keeps the enrollment).
# Never runs the installer if the console is unreachable or answers with anything but a version.
# Bash 3.2 compatible (macOS /bin/bash).
set -euo pipefail

CONFIG=/etc/cybertron/agent.json
PY=/opt/cybertron/venv/bin/python
LOCK=/var/run/cybertron-update.lock # /var/run is emptied at boot, so a crash never wedges it
VERSION_RE='^[0-9]+(\.[0-9]+){1,3}$'
TMP=""

log() { printf '%s cybertron-update: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

config_value() {
  sed -n "s/^[[:space:]]*\"$1\":[[:space:]]*\"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}[[:space:]]*$/\1/p" \
    "$CONFIG" | head -n1
}

cleanup() {
  [[ -z $TMP ]] || rm -f "$TMP"
  rm -rf "$LOCK"
}

main() {
  [[ -f $CONFIG ]] || return 0
  # A lock older than 3 h belongs to a run that was killed; normal runs take minutes.
  find "$LOCK" -maxdepth 0 -mmin +180 -exec rm -rf {} \; 2>/dev/null || true
  if ! mkdir "$LOCK" 2>/dev/null; then
    log "another update is running; skipping"
    return 0
  fi
  trap cleanup EXIT
  trap 'exit 1' INT TERM

  local console want have
  local opts=(-fsS --retry 2 --retry-delay 5)
  console="$(config_value console_url)"
  console="${console%/}"
  if [[ $console != http://* && $console != https://* ]]; then
    log "no console_url in $CONFIG; skipping"
    return 0
  fi
  # Updates run as root: only over verified HTTPS (plain http only to this machine, for testing).
  if [[ "$(config_value verify_tls)" == false ]]; then
    log "TLS verification is off for this device; automatic updates skipped"
    return 0
  fi
  if [[ $console == http://* && $console != http://127.0.0.1[:/]* && $console != http://127.0.0.1 &&
    $console != http://localhost[:/]* && $console != http://localhost ]]; then
    log "console is not https; automatic updates skipped"
    return 0
  fi

  if ! want="$(curl "${opts[@]}" --max-time 30 "$console/downloads/agent-version.txt" |
    head -c 64 | tr -d '[:space:]')"; then
    log "console $console unreachable; skipping"
    return 0
  fi
  if ! [[ $want =~ $VERSION_RE ]]; then
    log "console did not return a valid version; skipping"
    return 0
  fi
  have="$("$PY" -c 'import cybertron_agent as a; print(a.__version__)' 2>/dev/null || true)"
  [[ $want != "$have" ]] || return 0

  log "updating agent ${have:-unknown} -> $want"
  TMP="$(mktemp)"
  if ! curl "${opts[@]}" --max-time 300 -o "$TMP" "$console/install.sh"; then
    log "installer download failed; skipping"
    return 0
  fi
  if [[ "$(head -n1 "$TMP")" != '#!/usr/bin/env bash' ]]; then
    log "console did not return an installer; skipping"
    return 0
  fi
  if bash "$TMP"; then
    log "updated to $want"
  else
    log "installer failed; will retry at the next check"
    return 1
  fi
}

# Wrapped in main: install.sh may replace this file while it runs.
main "$@"
