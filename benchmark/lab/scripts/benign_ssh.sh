#!/usr/bin/env bash
# Benign admin logins: correct password, run a command, log out; COUNT times, MIN..MAX s apart.
# Usage: benign_ssh.sh TARGET COUNT PASSWORD [SEED] [MIN_GAP] [MAX_GAP]   (gaps default 4..7 s)
set -euo pipefail
target="$1"; count="$2"; password="$3"; RANDOM="${4:-1}"; min_gap="${5:-4}"; max_gap="${6:-7}"
for i in $(seq 1 "$count"); do
  sshpass -p "$password" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR "labuser@$target" "uptime; ls -la ~ >/dev/null; df -h / | tail -n1" || true
  echo "benign ssh session $i done"
  if (( i < count )); then sleep $(( min_gap + RANDOM % (max_gap - min_gap + 1) )); fi
done
