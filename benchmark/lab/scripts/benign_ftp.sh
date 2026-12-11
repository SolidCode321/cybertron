#!/usr/bin/env bash
# Benign FTP use (brute-force look-alike on port 21): COUNT sessions with the right password, each
# listing the home directory and downloading a small file, 4..9 s apart. Lab-only target.
# Usage: benign_ftp.sh TARGET COUNT PASSWORD [SEED]
set -euo pipefail
target="$1"; count="$2"; password="$3"; RANDOM="${4:-1}"
for i in $(seq 1 "$count"); do
  # one control connection per session: login, LIST, RETR, QUIT (curl reuses it for both URLs)
  curl -s --max-time 20 --user "labuser:$password" "ftp://$target/" -o /dev/null \
    "ftp://$target/.profile" -o /dev/null || true
  echo "benign ftp session $i done"
  if (( i < count )); then sleep $(( 4 + RANDOM % 6 )); fi
done
