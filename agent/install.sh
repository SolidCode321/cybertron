#!/usr/bin/env bash
# CyberTron agent installer.
#
#   curl -fsSL <console>/install.sh | sudo bash -s -- --console URL --token cte_... \
#        [--name NAME] [--interface IFACE] [--insecure] [--docker] [--uninstall]
#
# Native mode (default): uv-managed Python 3.12 venv in /opt/cybertron, systemd service
# "cybertron-agent" running as the unprivileged user "cybertron" with CAP_NET_RAW/CAP_NET_ADMIN/CAP_SYS_PTRACE/CAP_DAC_READ_SEARCH.
# macOS: same paths, launchd daemon "com.cybertron.agent" running as root (macOS has no
# capabilities: packet capture, pf and other users' processes need root). Windows: install.ps1.
# Bash 3.2 compatible (macOS /bin/bash): no mapfile.
# Docker mode (--docker): builds the agent image locally and runs it with --network host.
# Re-running without --token upgrades the agent in place and keeps the existing enrollment.
# Native/macOS installs also get a root updater (update.sh, run hourly by a systemd timer or a
# second LaunchDaemon) that re-runs this installer when the console serves a new agent version.
set -euo pipefail

PREFIX=/opt/cybertron
ETC_DIR=/etc/cybertron
STATE_DIR=/var/lib/cybertron
CONFIG="$ETC_DIR/agent.json"
VENV="$PREFIX/venv"
SRC_DIR="$PREFIX/src"
SERVICE=cybertron-agent
UNIT_PATH="/etc/systemd/system/$SERVICE.service"
SVC_USER=cybertron
PLIST=/Library/LaunchDaemons/com.cybertron.agent.plist
LABEL=com.cybertron.agent
MAC_LOG=/var/log/cybertron-agent.log
UPDATER="$PREFIX/update.sh"
UPD_UNIT=cybertron-agent-update
UPD_LABEL=com.cybertron.agent.update
UPD_PLIST=/Library/LaunchDaemons/$UPD_LABEL.plist
UPD_LOG=/var/log/cybertron-agent-update.log
IMAGE=cybertron-agent:latest
CONTAINER=cybertron-agent

CONSOLE=""
TOKEN=""
NAME=""
IFACE=""
INSECURE=0
DOCKER=0
UNINSTALL=0
PKG_MGR=""
OS_NAME="$(uname -s)"

log() { printf '\033[1;36m[cybertron]\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m[cybertron] WARNING:\033[0m %s\n' "$*" >&2; }
die() {
  printf '\033[1;31m[cybertron] ERROR:\033[0m %s\n' "$*" >&2
  exit 1
}

usage() {
  cat >&2 <<'EOF'
Usage: install.sh --console URL --token cte_... [options]

  --console URL     CyberTron console base URL (e.g. https://1-2-3-4.sslip.io)
  --token TOKEN     enrollment token from the console (cte_...)
  --name NAME       agent display name (default: hostname)
  --interface IFACE capture interface (default: auto-detect default route)
  --insecure        skip TLS verification (self-signed test consoles only)
  --docker          install as a Docker container instead of a systemd service
  --uninstall       remove the agent, its config, buffer and system user
  -h, --help        show this help

Re-run without --token to upgrade an already-enrolled agent.
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --console) [[ $# -ge 2 ]] || die "--console needs a value"; CONSOLE="${2%/}"; shift 2 ;;
      --token) [[ $# -ge 2 ]] || die "--token needs a value"; TOKEN="$2"; shift 2 ;;
      --name) [[ $# -ge 2 ]] || die "--name needs a value"; NAME="$2"; shift 2 ;;
      --interface) [[ $# -ge 2 ]] || die "--interface needs a value"; IFACE="$2"; shift 2 ;;
      --insecure) INSECURE=1; shift ;;
      --docker) DOCKER=1; shift ;;
      --uninstall) UNINSTALL=1; shift ;;
      -h | --help) usage; exit 0 ;;
      *) usage; die "unknown argument: $1" ;;
    esac
  done
}

require_root() {
  [[ ${EUID:-$(id -u)} -eq 0 ]] || die "must run as root (pipe into 'sudo bash -s -- ...')"
}

config_value() {
  # Extract a scalar value from the agent JSON config without needing python/jq.
  local key="$1"
  [[ -f "$CONFIG" ]] || return 0
  sed -n "s/^[[:space:]]*\"$key\":[[:space:]]*\"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}[[:space:]]*$/\1/p" \
    "$CONFIG" | head -n1
}

detect_os() {
  if [[ $OS_NAME == Darwin ]]; then
    PKG_MGR=none
    log "detected macOS $(sw_vers -productVersion 2>/dev/null || echo '?') ($(uname -m))"
    return
  fi
  [[ $OS_NAME == Linux ]] || die "unsupported OS $OS_NAME (on Windows use install.ps1)"
  [[ -r /etc/os-release ]] || die "cannot read /etc/os-release; unsupported distribution"
  # Read only the fields we need, in a subshell: sourcing os-release directly would clobber
  # our own variables (it defines NAME=, which overrode --name).
  local ID ID_LIKE PRETTY_NAME
  # shellcheck disable=SC1091
  ID="$(. /etc/os-release && printf '%s' "${ID:-}")"
  # shellcheck disable=SC1091
  ID_LIKE="$(. /etc/os-release && printf '%s' "${ID_LIKE:-}")"
  # shellcheck disable=SC1091
  PRETTY_NAME="$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-}")"
  local ids="${ID:-} ${ID_LIKE:-}"
  case " $ids " in
    *" ubuntu "* | *" debian "* | *" raspbian "*) PKG_MGR=apt ;;
    *" fedora "* | *" rhel "* | *" rocky "* | *" almalinux "* | *" centos "* | *" amzn "*)
      PKG_MGR=dnf
      warn "${PRETTY_NAME:-this distro} is supported on a best-effort basis (tested: Ubuntu 24.04, Debian 12, Raspberry Pi OS)"
      ;;
    *) die "unsupported distribution '${PRETTY_NAME:-$ID}'. Supported: Ubuntu, Debian, Raspberry Pi OS (apt); Fedora/RHEL family (dnf, best effort). Or use --docker." ;;
  esac
  local arch
  arch="$(uname -m)"
  case "$arch" in
    x86_64 | amd64 | aarch64 | arm64) ;;
    *) warn "architecture $arch has no prebuilt nfstream wheel; installation may fail (use a 64-bit OS)" ;;
  esac
  log "detected ${PRETTY_NAME:-$ID} ($arch), package manager: $PKG_MGR"
}

install_packages() {
  log "installing system packages"
  if [[ $PKG_MGR == apt ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq curl ca-certificates tar libpcap0.8 >/dev/null
  else
    dnf install -y -q curl ca-certificates tar libpcap >/dev/null
  fi
}

curl_console() {
  # curl_console <url> <output-file>
  local opts=(-fsSL --retry 3 --retry-delay 2 -o "$2")
  [[ $INSECURE -eq 1 ]] && opts+=(-k)
  curl "${opts[@]}" "$1"
}

fetch_source() {
  local tmp
  tmp="$(mktemp -d)"
  log "downloading agent from $CONSOLE/downloads/cybertron-agent.tar.gz"
  curl_console "$CONSOLE/downloads/cybertron-agent.tar.gz" "$tmp/agent.tar.gz" ||
    die "download failed; is $CONSOLE reachable? (use --insecure for self-signed certs)"
  mkdir -p "$tmp/x"
  tar -xzf "$tmp/agent.tar.gz" -C "$tmp/x"
  [[ -f "$tmp/x/agent/pyproject.toml" ]] || die "unexpected tarball layout (expected top-level agent/)"
  mkdir -p "$PREFIX"
  rm -rf "$SRC_DIR"
  mkdir -p "$SRC_DIR"
  mv "$tmp/x/agent" "$SRC_DIR/agent"
  rm -rf "$tmp"
}

install_uv() {
  if [[ -x "$PREFIX/bin/uv" ]]; then
    log "uv already present"
    return
  fi
  log "installing uv into $PREFIX/bin"
  mkdir -p "$PREFIX/bin"
  curl -LsSf https://astral.sh/uv/install.sh |
    env UV_INSTALL_DIR="$PREFIX/bin" UV_NO_MODIFY_PATH=1 sh >/dev/null
  [[ -x "$PREFIX/bin/uv" ]] || die "uv installation failed"
}

install_venv() {
  local uv="$PREFIX/bin/uv"
  local cache
  cache="$(mktemp -d)"
  export UV_PYTHON_INSTALL_DIR="$PREFIX/python"
  export UV_PYTHON_PREFERENCE=only-managed
  export UV_CACHE_DIR="$cache"
  export UV_LINK_MODE=copy
  if [[ ! -x "$VENV/bin/python" ]]; then
    log "creating Python 3.12 virtualenv at $VENV"
    "$uv" venv --quiet --python 3.12 "$VENV"
  fi
  log "installing cybertron-agent (with nfstream)"
  "$uv" pip install --quiet --python "$VENV/bin/python" \
    --reinstall-package cybertron-agent "$SRC_DIR/agent[capture]"
  rm -rf "$cache"
  chmod -R a+rX "$PREFIX"
}

create_user_and_dirs() {
  if ! id -u "$SVC_USER" >/dev/null 2>&1; then
    log "creating system user $SVC_USER"
    local nologin
    nologin="$(command -v nologin || echo /usr/sbin/nologin)"
    useradd --system --no-create-home --home-dir "$STATE_DIR" --shell "$nologin" "$SVC_USER"
  fi
  install -d -o root -g "$SVC_USER" -m 0750 "$ETC_DIR"
  install -d -o "$SVC_USER" -g "$SVC_USER" -m 0750 "$STATE_DIR"
}

enroll_args() {
  # Fills the global array ENROLL (no mapfile: macOS ships bash 3.2).
  ENROLL=(enroll --console "$CONSOLE" --token "$TOKEN" --config "$CONFIG")
  if [[ -n $NAME ]]; then ENROLL+=(--name "$NAME"); fi
  if [[ -n $IFACE ]]; then ENROLL+=(--interface "$IFACE"); fi
  if [[ $INSECURE -eq 1 ]]; then ENROLL+=(--insecure); fi
}

secure_config() {
  if [[ $OS_NAME == Darwin ]]; then
    chown root:wheel "$CONFIG"
    chmod 0600 "$CONFIG"
  else
    chown root:"$SVC_USER" "$CONFIG"
    chmod 0640 "$CONFIG"
  fi
}

resolve_mode() {
  # Decide between fresh enrollment and upgrade; fill CONSOLE from config on upgrade.
  if [[ -n $TOKEN ]]; then
    [[ -n $CONSOLE ]] || die "--console is required with --token"
    [[ $TOKEN == cte_* ]] || warn "token does not look like an enrollment token (cte_...)"
    MODE=enroll
  elif [[ -f "$CONFIG" ]]; then
    MODE=upgrade
    [[ -n $CONSOLE ]] || CONSOLE="$(config_value console_url)"
    [[ -n $CONSOLE ]] || die "cannot read console_url from $CONFIG; pass --console"
    if [[ "$(config_value verify_tls)" == "false" ]]; then INSECURE=1; fi
    [[ -z $NAME && -z $IFACE ]] || warn "--name/--interface are ignored on upgrade (re-enroll with --token to change them)"
    log "existing enrollment found ($CONFIG); upgrading in place"
  else
    usage
    die "--console and --token are required for a first install"
  fi
}

copy_updater() {
  # Copy then rename: this installer may be running *from* the updater, and bash reads its
  # script lazily, so the running file must never be rewritten in place.
  cp "$SRC_DIR/agent/update.sh" "$UPDATER.new"
  chmod 0755 "$UPDATER.new"
  mv -f "$UPDATER.new" "$UPDATER"
}

install_updater_systemd() {
  log "installing hourly auto-update timer $UPD_UNIT.timer"
  copy_updater
  install -m 0644 "$SRC_DIR/agent/$UPD_UNIT.service" "/etc/systemd/system/$UPD_UNIT.service"
  install -m 0644 "$SRC_DIR/agent/$UPD_UNIT.timer" "/etc/systemd/system/$UPD_UNIT.timer"
  systemctl daemon-reload
  systemctl enable --now "$UPD_UNIT.timer" >/dev/null 2>&1 || warn "could not enable $UPD_UNIT.timer"
}

install_native() {
  command -v systemctl >/dev/null 2>&1 || die "systemd is required for the native install (or use --docker)"
  install_packages
  fetch_source
  install_uv
  install_venv
  create_user_and_dirs
  if [[ $MODE == enroll ]]; then
    log "enrolling with $CONSOLE"
    enroll_args
    "$VENV/bin/cybertron-agent" "${ENROLL[@]}" || die "enrollment failed"
  fi
  secure_config
  log "installing systemd unit"
  install -m 0644 "$SRC_DIR/agent/cybertron-agent.service" "$UNIT_PATH"
  systemctl daemon-reload
  systemctl enable "$SERVICE" >/dev/null 2>&1
  systemctl restart "$SERVICE"
  install_updater_systemd
  sleep 3
  if systemctl is-active --quiet "$SERVICE"; then
    log "service $SERVICE is running"
  else
    warn "service $SERVICE is not active yet; check the logs below"
  fi
  "$VENV/bin/cybertron-agent" status --config "$CONFIG" || true
  log "done. Follow logs with: journalctl -u $SERVICE -f"
}

write_plist() {
  cat >"$PLIST" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$VENV/bin/cybertron-agent</string>
    <string>--log-file</string><string>$MAC_LOG</string>
    <string>run</string>
    <string>--config</string><string>$CONFIG</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ExitTimeOut</key><integer>30</integer>
  <key>EnvironmentVariables</key>
  <dict><key>PYTHONUNBUFFERED</key><string>1</string></dict>
</dict>
</plist>
PLIST_EOF
  chown root:wheel "$PLIST"
  chmod 0644 "$PLIST"
}

install_updater_macos() {
  log "installing hourly auto-update daemon $UPD_LABEL"
  copy_updater
  cat >"$UPD_PLIST" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$UPD_LABEL</string>
  <key>ProgramArguments</key>
  <array><string>/bin/bash</string><string>$UPDATER</string></array>
  <key>StartInterval</key><integer>3600</integer>
  <key>StandardOutPath</key><string>$UPD_LOG</string>
  <key>StandardErrorPath</key><string>$UPD_LOG</string>
</dict>
</plist>
PLIST_EOF
  chown root:wheel "$UPD_PLIST"
  chmod 0644 "$UPD_PLIST"
  # Leave a loaded job alone: booting it out would kill this installer when the updater runs it.
  if ! launchctl print "system/$UPD_LABEL" >/dev/null 2>&1; then
    launchctl bootstrap system "$UPD_PLIST" || warn "could not load $UPD_LABEL"
  fi
}

install_macos() {
  command -v launchctl >/dev/null 2>&1 || die "launchctl not found"
  fetch_source
  install_uv
  install_venv
  install -d -o root -g wheel -m 0700 "$ETC_DIR" "$STATE_DIR"
  if [[ $MODE == enroll ]]; then
    log "enrolling with $CONSOLE"
    enroll_args
    "$VENV/bin/cybertron-agent" "${ENROLL[@]}" || die "enrollment failed"
  fi
  secure_config
  log "installing launchd daemon $LABEL"
  launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
  # bootout returns before launchd has finished removing the old job; bootstrapping too soon
  # fails with "5: Input/output error" (seen on upgrade), so wait for it and retry.
  for _ in $(seq 1 20); do
    launchctl print "system/$LABEL" >/dev/null 2>&1 || break
    sleep 0.5
  done
  write_plist
  ok=0
  for _ in 1 2 3 4 5; do
    if launchctl bootstrap system "$PLIST" 2>/dev/null; then ok=1; break; fi
    sleep 2
  done
  ((ok)) || launchctl bootstrap system "$PLIST" || die "launchctl bootstrap failed"
  launchctl enable "system/$LABEL" || true
  install_updater_macos
  sleep 3
  if [[ "$(launchctl print "system/$LABEL" 2>/dev/null)" == *"state = running"* ]]; then
    log "daemon $LABEL is running"
  else
    warn "daemon $LABEL is not running yet; see $MAC_LOG"
  fi
  "$VENV/bin/cybertron-agent" status --config "$CONFIG" || true
  log "done. Follow logs with: sudo tail -f $MAC_LOG"
}

install_docker() {
  command -v docker >/dev/null 2>&1 || die "docker is not installed (https://docs.docker.com/engine/install/)"
  command -v curl >/dev/null 2>&1 || die "curl is required"
  command -v tar >/dev/null 2>&1 || die "tar is required"
  fetch_source
  log "building image $IMAGE"
  docker build -q -t "$IMAGE" "$SRC_DIR/agent" >/dev/null
  mkdir -p "$ETC_DIR" "$STATE_DIR"
  chmod 0750 "$ETC_DIR" "$STATE_DIR"
  if [[ $MODE == enroll ]]; then
    log "enrolling with $CONSOLE"
    enroll_args
    docker run --rm --network host -v "$ETC_DIR:$ETC_DIR" "$IMAGE" "${ENROLL[@]}" ||
      die "enrollment failed"
  fi
  chmod 0640 "$CONFIG"
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  log "starting container $CONTAINER"
  docker run -d --name "$CONTAINER" --network host \
    --pid host --cap-add NET_RAW --cap-add NET_ADMIN --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH --restart unless-stopped \
    -v "$ETC_DIR:$ETC_DIR" -v "$STATE_DIR:$STATE_DIR" "$IMAGE" >/dev/null
  sleep 3
  docker run --rm --network host -v "$ETC_DIR:$ETC_DIR" -v "$STATE_DIR:$STATE_DIR" \
    "$IMAGE" status --config "$CONFIG" || true
  log "done. Follow logs with: docker logs -f $CONTAINER"
}

uninstall() {
  log "uninstalling CyberTron agent"
  local gone="Remove the device in the console to invalidate its key."
  if [[ -x "$VENV/bin/cybertron-agent" ]] &&
    "$VENV/bin/cybertron-agent" unenroll --config "$CONFIG" >&2; then
    gone="This device is gone from your dashboard."
  fi
  if [[ $OS_NAME == Darwin ]]; then
    launchctl bootout "system/$UPD_LABEL" >/dev/null 2>&1 || true
    launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
    rm -f "$PLIST" "$MAC_LOG"* "$UPD_PLIST" "$UPD_LOG"
    pfctl -a com.apple/cybertron -F all >/dev/null 2>&1 || true
    if [[ -f "$STATE_DIR/pf.token" ]]; then
      pfctl -X "$(cat "$STATE_DIR/pf.token")" >/dev/null 2>&1 || true
    fi
    rm -rf "$PREFIX" "$ETC_DIR" "$STATE_DIR"
    log "removed. $gone"
    return
  fi
  if command -v nft >/dev/null 2>&1; then nft delete table inet cybertron >/dev/null 2>&1 || true; fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now "$UPD_UNIT.timer" >/dev/null 2>&1 || true
    systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true
    rm -f "$UNIT_PATH" "/etc/systemd/system/$UPD_UNIT.service" "/etc/systemd/system/$UPD_UNIT.timer"
    systemctl daemon-reload || true
  fi
  if command -v docker >/dev/null 2>&1; then
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    docker rmi "$IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$PREFIX" "$ETC_DIR" "$STATE_DIR"
  if id -u "$SVC_USER" >/dev/null 2>&1; then
    userdel "$SVC_USER" >/dev/null 2>&1 || warn "could not remove user $SVC_USER"
  fi
  log "removed. $gone"
}

main() {
  parse_args "$@"
  require_root
  if [[ $UNINSTALL -eq 1 ]]; then
    uninstall
    return
  fi
  [[ -z $CONSOLE || $CONSOLE == http://* || $CONSOLE == https://* ]] ||
    die "--console must start with http:// or https://"
  MODE=""
  resolve_mode
  if [[ $DOCKER -eq 1 ]]; then
    [[ $OS_NAME == Linux ]] || die "--docker is supported on Linux only"
    install_docker
  elif [[ $OS_NAME == Darwin ]]; then
    detect_os
    install_macos
  else
    detect_os
    install_native
  fi
}

# Wrapped in main so a truncated download never runs a partial script.
main "$@"
