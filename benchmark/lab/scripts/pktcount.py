"""Traffic check (run_scenarios.sh --traffic-check): count the packets the victim's NIC sees for one host.

  pktcount.py --iface IF --host IP --out FILE
Captures on IF with an AF_PACKET socket (what the agent's capture sees) until SIGTERM/SIGINT, then
writes a JSON summary of IPv4 packets with IP as source or destination: packets, bytes, distinct
peers, distinct 5-tuples, and packets per protocol / remote port. Independent of the console: it
says only that traffic happened, nothing about detection. Needs CAP_NET_RAW. Lab use only.
"""

import argparse
import json
import signal
import socket
import struct
from collections import Counter

p = argparse.ArgumentParser()
p.add_argument("--iface", required=True)
p.add_argument("--host", required=True)
p.add_argument("--out", required=True)
a = p.parse_args()
host = socket.inet_aton(a.host)
PROTO = {1: "icmp", 6: "tcp", 17: "udp"}
stats = {"packets": 0, "bytes": 0}
peers: set[str] = set()
tuples: set[tuple] = set()
by_kind: Counter = Counter()
running = True


def stop(*_):
    global running
    running = False


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
sock.bind((a.iface, 0))
sock.settimeout(0.5)
while running:
    try:
        frame = sock.recv(65535)
    except (TimeoutError, socket.timeout):
        continue
    except InterruptedError:
        continue
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        continue
    ip = frame[14:]
    src, dst = ip[12:16], ip[16:20]
    if host not in (src, dst):
        continue
    proto = ip[9]
    ihl = (ip[0] & 0x0F) * 4
    sport = dport = 0
    if proto in (6, 17) and len(ip) >= ihl + 4:
        sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
    peer = dst if src == host else src
    peers.add(socket.inet_ntoa(peer))
    stats["packets"] += 1
    stats["bytes"] += struct.unpack("!H", ip[2:4])[0]
    remote_port = dport if src == host else sport
    tuples.add((proto, *sorted([(src, sport), (dst, dport)])))
    by_kind[f"{PROTO.get(proto, proto)}:{remote_port}" if proto in (6, 17) else PROTO.get(proto, str(proto))] += 1

summary = {**stats, "peers": len(peers), "five_tuples": len(tuples),
           "top": dict(by_kind.most_common(8)), "peer_sample": sorted(peers)[:5]}
with open(a.out, "w") as f:
    json.dump(summary, f)
