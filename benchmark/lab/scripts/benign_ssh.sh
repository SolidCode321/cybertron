#!/usr/bin/env bash
# Benign admin logins: correct password, run a command, log out; a few times.
# Usage: benign_ssh.sh TARGET COUNT PASSWORD
set -euo pipefail
target="$1"; count="$2"; password="$3"
for i in $(seq 1 "$count"); do
  sshpass -p "$password" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR "labuser@$target" "uptime; ls -la ~ >/dev/null; df -h / | tail -n1" || true
  sleep $(( 4 + RANDOM % 4 ))
  echo "benign ssh session $i done"
done
