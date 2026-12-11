#!/usr/bin/env bash
# Benign home-user browsing: fetch pages (and one larger file) from the victim's web server
# at a human pace for DURATION seconds.  Usage: benign_web.sh TARGET DURATION [SEED]
set -euo pipefail
target="$1"; duration="$2"; RANDOM="${3:-1}"
end=$(( $(date +%s) + duration ))
pages=(/ /about.html /photos.html /index.html /video.bin /photos.html)
n=0
while (( $(date +%s) < end )); do
  p="${pages[$(( RANDOM % ${#pages[@]} ))]}"
  curl -s -o /dev/null --max-time 10 "http://$target$p" || true
  n=$(( n + 1 ))
  sleep "$(( 1 + RANDOM % 3 ))"
done
echo "benign_web requests: $n"
