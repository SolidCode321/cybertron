#!/usr/bin/env bash
# Host-detection lab scenarios for macOS (same CSV as host_scenarios.sh). Run ON the agent Mac:
#   sudo bash benchmark/host_scenarios_macos.sh [--out DIR] [--only a,b] [--gap SEC] [--wait SEC]
# Writes DIR/host_attack_log.csv: scenario,label,expected,start_ms,end_ms,repeat,family,variant
# (score it with benchmark/score_host.py).
#
# SAFETY: nothing leaves the machine and everything is undone.
#  - Commands that would really weaken the Mac (spctl --master-disable, csrutil disable,
#    tccutil reset, log erase, tmutil disable, dscl -create/-append, security dump-keychain,
#    a password dialog) run as a renamed copy of bash: "$T/spctl -c 'sleep 1; :' --master-disable"
#    shows up as process "spctl" with that command line (all the rules look at), but only sleeps.
#  - Real but harmless: discovery commands, a LaunchAgent/LaunchDaemon plist for /usr/bin/true
#    that is never loaded (removed after --wait, default 35 s, so the 30 s file scan sees it),
#    xattr -d com.apple.quarantine on a temp file we created.
# NOTE: without eslogger (needs Full Disk Access, see agent/README.md) the agent polls processes
# every 100 ms, so the very short discovery commands (id, sw_vers) can be missed.
set -uo pipefail
OUT=./host-run-$(date +%Y%m%d-%H%M%S); ONLY=""; GAP=20; WAIT=35
while [[ $# -gt 0 ]]; do case "$1" in
  --out) OUT=$2; shift 2;; --only) ONLY=$2; shift 2;; --gap) GAP=$2; shift 2;;
  --wait) WAIT=$2; shift 2;; *) echo "unknown arg $1" >&2; exit 2;; esac; done
[[ $(uname) == Darwin ]] || { echo "macOS only (Linux: host_scenarios.sh)" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
R=$(LC_ALL=C tr -dc a-z </dev/urandom | head -c 6); T=$(mktemp -d "/tmp/ctlab-$R.XXXX")
PL=(/Library/LaunchAgents/com.ctlab.$R.plist /Library/LaunchDaemons/com.ctlab.$R.plist)
mkdir -p "$OUT"; LOG=$OUT/host_attack_log.csv
[[ -f $LOG ]] || echo "scenario,label,expected,start_ms,end_ms,repeat,family,variant" > "$LOG"
cleanup() { rm -rf -- "$T" "${PL[@]}"; }
trap cleanup EXIT; trap 'exit 130' INT TERM
now_ms() { python3 -c 'import time;print(int(time.time()*1000))' 2>/dev/null || echo "$(date +%s)000"; }
as() { local n=$1; shift; cp /bin/bash "$T/$n"; "$T/$n" -c 'sleep 1; :' "$@"; }   # renamed no-op
plist() { cat > "$1" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>com.ctlab.$R</string>
<key>ProgramArguments</key><array><string>/usr/bin/true</string></array></dict></plist>
EOF
}

# name|family|label|expected   (body: s_<name>)
SCEN=(
  "b_admin_checks|admin|0|none" "b_security_reads|admin|0|none"
  "discovery_burst|recon|1|host_discovery" "launch_agent|persistence|1|host_launch_agent"
  "launch_daemon|persistence|1|host_launch_daemon" "fake_prompt|credential_access|1|host_fake_prompt"
  "keychain_dump|credential_access|1|host_keychain" "gatekeeper_off|evasion|1|host_gatekeeper_off"
  "sip_tcc_off|evasion|1|host_kill_security" "curl_sh|download|1|host_download_exec"
  "b64_sh|obfuscation|1|host_obfuscated_exec" "admin_user|persistence|1|host_admin_grant"
  "log_erase|evasion|1|host_log_tamper" "backup_off|impact|1|host_inhibit_recovery"
)
s_b_admin_checks() { id >/dev/null; sw_vers >/dev/null; launchctl list >/dev/null; sleep 1; }
s_b_security_reads() { security find-certificate -a /Library/Keychains/System.keychain >/dev/null
  spctl --status >/dev/null 2>&1; csrutil status >/dev/null 2>&1; xattr -l /bin/ls >/dev/null; }
s_discovery_burst() { sw_vers; system_profiler SPSoftwareDataType; dscl . list /Users; id; ifconfig
  whoami; scutil --dns; networksetup -listallhardwareports; } >/dev/null 2>&1
s_launch_agent() { plist "${PL[0]}"; sleep "$WAIT"; rm -f "${PL[0]}"; }
s_launch_daemon() { plist "${PL[1]}"; as launchctl load -w "${PL[1]}"; sleep "$WAIT"; rm -f "${PL[1]}"; }
s_fake_prompt() { as osascript -e 'display dialog "macOS needs your password" default answer "" with hidden answer'; }
s_keychain_dump() { as security dump-keychain -d login.keychain; as security find-generic-password -s ctlab -w; }
s_gatekeeper_off() { touch "$T/app"; xattr -w com.apple.quarantine "0081;00000000;ctlab;" "$T/app"
  xattr -d com.apple.quarantine "$T/app"; as spctl --master-disable; }
s_sip_tcc_off() { as csrutil disable; as tccutil reset All; }
s_curl_sh() { bash -c "curl -fsS file:///dev/null | sh; sleep 1"; }
s_b64_sh() { bash -c "echo dHJ1ZQo= | base64 -D | sh; sleep 1"; }
s_admin_user() { as dscl . -create "/Users/ctlab-$R"; as dscl . -append /Groups/admin GroupMembership "ctlab-$R"; }
s_log_erase() { as log erase --all; }
s_backup_off() { as tmutil disable; }

first=1
for row in "${SCEN[@]}"; do
  IFS='|' read -r name fam label expected <<<"$row"
  [[ -z $ONLY || ",$ONLY," == *",$name,"* ]] || continue
  ((first)) || sleep "$GAP"; first=0
  echo "[ctlab] $name"; start=$(now_ms)
  "s_$name"
  echo "$name,$label,$expected,$start,$(now_ms),1,$fam,default" >> "$LOG"
done
echo "[ctlab] log: $LOG"
