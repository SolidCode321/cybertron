#!/usr/bin/env bash
# Sustained HTTP connection flood (lab-only target): COUNT requests, one new TCP connection each
# (no keep-alive), a new one started every GAP seconds without waiting for the previous.
# Usage: http_flood.sh TARGET COUNT GAP
set -euo pipefail
target="$1"; count="$2"; gap="$3"
for _ in $(seq 1 "$count"); do
  curl -s -o /dev/null --max-time 5 "http://$target/" &
  sleep "$gap"
done
wait
echo "http_flood: $count requests sent"
