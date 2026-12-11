"""Benign heavy browsing DNS: resolve COUNT distinct, normal-looking domains (A + AAAA, some www./cdn.
sub-names, a CDN with hash-like host names) at a browsing pace, via the home resolver.

  benign_dns.py --server IP --count 200 --duration S [--seed N]
Names are generated from a seeded RNG over many registrable domains and TLDs (reproducible).
They never leave the lab: the resolver is inet_host.py --dns answer on the lab router.
"""

import argparse
import random
import sys
import time

sys.path.insert(0, "/lab")
from labnet import dns_query, udp_exchange  # noqa: E402

WORDS = ("river cloud maple stone pixel garden north blue bright market daily news photo travel "
         "green city smart home kitchen recipe sport music movie book learn open fast star coffee "
         "shop paper ocean forest metro urban radio game health family school bank weather solar "
         "tech design studio craft local fresh happy quiet").split()
TLDS = ["com", "com", "com", "net", "org", "fr", "io", "co.uk", "de", "eu"]
SUBS = ["", "", "www", "www", "cdn", "static", "img", "api", "fonts", "m"]

p = argparse.ArgumentParser()
p.add_argument("--server", required=True)
p.add_argument("--count", type=int, default=200)
p.add_argument("--duration", type=float, default=100)
p.add_argument("--seed", type=int, default=1)
a = p.parse_args()
rng = random.Random(a.seed)

names: list[str] = []
seen = set()
while len(names) < a.count - 12:
    reg = f"{rng.choice(WORDS)}{rng.choice(WORDS)}.{rng.choice(TLDS)}"
    sub = rng.choice(SUBS)
    name = f"{sub}.{reg}" if sub else reg
    if name not in seen:
        seen.add(name)
        names.append(name)
# A CDN whose host names look random (d1a2b3c4e5f6.cloudfront.net-style): a hard negative for
# entropy-based tunnel detection, but only a dozen names under one registrable domain.
for _ in range(12):
    names.insert(rng.randrange(len(names)), f"d{rng.getrandbits(52):013x}.cdn-edge.net")

pause = a.duration / max(1, len(names))
n = 0
for name in names:
    for qtype in (1, 28):  # A + AAAA like a browser
        udp_exchange(a.server, 53, dns_query(rng.randint(0, 0xFFFF), name, qtype), timeout=1.0)
        n += 1
    time.sleep(pause * rng.uniform(0.3, 1.7))
print(f"resolved {len(names)} distinct names ({n} queries)")
