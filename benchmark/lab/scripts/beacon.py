"""Compromised-device beaconing: call home every INTERVAL s (+-JITTER fraction) for DURATION s.

  beacon.py --c2 IP --duration S --interval S --jitter 0.2 [--proto http|tcp|udp] [--port P]
            [--path /beacon] [--seed N]
http: GET http://C2:PORT/PATH?... ; tcp: "HTTPS-like" session (inet_host --tcp, ~600 B up / ~2 KB
down); udp: one 64-byte datagram + 48-byte reply. Jitter is drawn from a seeded RNG (reproducible).
"""

import argparse
import random
import sys
import time

sys.path.insert(0, "/lab")
from labnet import http, jittered, tcp_exchange, udp_exchange  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--c2", required=True)
p.add_argument("--duration", type=float, required=True)
p.add_argument("--interval", type=float, required=True)
p.add_argument("--jitter", type=float, default=0.2)
p.add_argument("--proto", choices=["http", "tcp", "udp"], default="http")
p.add_argument("--port", type=int)
p.add_argument("--path", default="/beacon")
p.add_argument("--seed", type=int, default=1)
a = p.parse_args()
rng = random.Random(a.seed)
port = a.port or {"http": 80, "tcp": 443, "udp": 4500}[a.proto]

deadline = time.time() + a.duration
n = 0
while time.time() < deadline:
    try:
        if a.proto == "http":
            http(f"http://{a.c2}:{port}{a.path}?id=lab-victim&n={n}", timeout=5)
        elif a.proto == "tcp":
            tcp_exchange(a.c2, port, upload=500 + rng.randint(0, 200), reply=1800 + rng.randint(0, 600), timeout=5)
        else:
            udp_exchange(a.c2, port, bytes(rng.getrandbits(8) for _ in range(64)))
    except OSError as exc:
        print("beacon error:", exc, file=sys.stderr)
    n += 1
    time.sleep(jittered(rng, a.interval, a.jitter))
print(f"beacons sent: {n} ({a.proto}:{port}, every {a.interval}s +-{a.jitter:.0%})")
