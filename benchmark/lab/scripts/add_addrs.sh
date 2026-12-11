#!/usr/bin/env bash
# add_addrs.sh <subnet-prefix> <addr|a.b.c.first-last>... : add extra /16 addresses to the NIC that
# holds <subnet-prefix> ("10.77." or "100.66."), so one lab container can stand in for several hosts.
# Lab use only.
set -euo pipefail
prefix="$1"
shift
nic="$(ip -o -4 addr show | awk -v p="$prefix" 'index($4, p) == 1 {print $2; exit}')"
nic="${nic%%@*}"
[[ -n "$nic" ]] || { echo "add_addrs: no NIC in $prefix" >&2; exit 1; }
for spec in "$@"; do
  if [[ "$spec" == *-* ]]; then
    base="${spec%.*}"; range="${spec##*.}"
    addrs=$(seq -f "$base.%g" "${range%-*}" "${range#*-}")
  else
    addrs="$spec"
  fi
  for a in $addrs; do ip addr add "$a/16" dev "$nic" 2>/dev/null || true; done
done
echo "add_addrs: $nic +$*"
