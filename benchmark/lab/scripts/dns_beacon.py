"""DNS-based C2 beacon: periodic check-ins as DNS queries through the home resolver.

  dns_beacon.py --server IP --domain D [--interval 20] [--jitter 0.15] [--duration 360]
                [--task-every 4] [--seed N]
Each check-in is an A query for <8-hex implant id>.<domain> (the A answer encodes 'sleep' or
'task'); every --task-every-th check-in also fetches a task as TXT for <counter>.<id>.<domain>.
Uses the system-style stub path: a fresh UDP socket per query, to the home resolver (not the C2
directly), like DNS beacons of common C2 frameworks. Seeded. Lab use only.
"""

import argparse
import random
import sys
import time

sys.path.insert(0, "/lab")
from labnet import dns_query, jittered, udp_exchange  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--server", required=True)
p.add_argument("--domain", required=True)
p.add_argument("--interval", type=float, default=20.0)
p.add_argument("--jitter", type=float, default=0.15)
p.add_argument("--duration", type=float, default=360.0)
p.add_argument("--task-every", type=int, default=4)
p.add_argument("--seed", type=int, default=1)
a = p.parse_args()
rng = random.Random(a.seed)
implant = f"{rng.getrandbits(32):08x}"
deadline = time.time() + a.duration
n = q = 0
while time.time() < deadline:
    udp_exchange(a.server, 53, dns_query(rng.randint(0, 0xFFFF), f"{implant}.{a.domain}", 1), timeout=1.0)
    q += 1
    if a.task_every and n % a.task_every == a.task_every - 1:
        udp_exchange(a.server, 53, dns_query(rng.randint(0, 0xFFFF), f"{n:x}.{implant}.{a.domain}", 16), timeout=1.0)
        q += 1
    n += 1
    time.sleep(jittered(rng, a.interval, a.jitter))
print(f"dns beacon: {n} check-ins ({q} queries) for implant {implant}.{a.domain} via {a.server}")
