"""Low-and-slow TCP connect() port scan: one probe every MIN..MAX seconds (seeded random), random port order.

  slow_scan.py --target IP --ports P1,P2,... [--min-delay 10] [--max-delay 40] [--duration S] [--seed N]
The kind of scan an intruder runs to stay under per-minute thresholds. Stops when all ports are
probed or after --duration seconds. Lab use only.
"""

import argparse
import random
import socket
import time

p = argparse.ArgumentParser()
p.add_argument("--target", required=True)
p.add_argument("--ports", required=True)
p.add_argument("--min-delay", type=float, default=10.0)
p.add_argument("--max-delay", type=float, default=40.0)
p.add_argument("--duration", type=float, default=0.0)
p.add_argument("--seed", type=int, default=1)
a = p.parse_args()
rng = random.Random(a.seed)
port_list = [int(x) for x in a.ports.split(",") if x.strip()]
rng.shuffle(port_list)
deadline = time.time() + a.duration if a.duration else float("inf")

opened, n = [], 0
for i, port in enumerate(port_list):
    if time.time() >= deadline:
        break
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        if s.connect_ex((a.target, port)) == 0:
            opened.append(port)
    n += 1
    if i < len(port_list) - 1:
        delay = rng.uniform(a.min_delay, a.max_delay)
        if time.time() + delay >= deadline:
            break
        time.sleep(delay)
print(f"slow scan: {n} probes, open: {sorted(opened)}")
