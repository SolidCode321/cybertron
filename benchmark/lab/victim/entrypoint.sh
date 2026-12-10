#!/usr/bin/env bash
# Lab victim entrypoint: sshd + nginx, then the CyberTron agent once the harness has enrolled it.
set -euo pipefail
LAB_IP="${LAB_IP:-10.77.0.10}"

mkdir -p /run/sshd /var/lib/cybertron
/usr/sbin/sshd -E /var/log/sshd.log
nginx

# The capture interface is the NIC that holds the lab address (not the uplink to the console).
iface="$(ip -o -4 addr show | awk -v ip="$LAB_IP" '{split($4,a,"/"); if (a[1]==ip) print $2}' | head -n1)"
iface="${iface%%@*}"
echo "lab-victim: lab interface is ${iface:-?} ($LAB_IP)"

# Clock ticker: nfstream expires idle flows only while packets keep arriving, so a quiet lab
# would hold finished attack flows back. One tiny broadcast flow per second; see /lab/ticker.py.
python3 /lab/ticker.py "${TICKER_TARGET:-10.77.255.255}" "${TICKER_RATE:-1}" >/dev/null 2>&1 &

# Wait for run_scenarios.sh to enroll us (it runs `cybertron-agent enroll` via docker exec).
until [[ -s /etc/cybertron/agent.json ]]; do sleep 1; done
echo "lab-victim: enrolled, starting agent on $iface"
exec cybertron-agent run --config /etc/cybertron/agent.json --interface "$iface"
