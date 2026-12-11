"""Benign periodic traffic: NTP-like clock sync (UDP 123 every ~64 s) + an "update check"
(HTTPS-like GET to the update host every ~3 min with jitter) for DURATION s.

  periodic.py --ntp IP --updates IP --duration S [--ntp-interval 64] [--update-interval 180]
              [--update-jitter 0.15] [--seed N]
"""

import argparse
import random
import sys
import time

sys.path.insert(0, "/lab")
from labnet import jittered, tcp_exchange, udp_exchange  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--ntp", required=True)
p.add_argument("--updates", required=True)
p.add_argument("--duration", type=float, required=True)
p.add_argument("--ntp-interval", type=float, default=64)
p.add_argument("--update-interval", type=float, default=180)
p.add_argument("--update-jitter", type=float, default=0.15)
p.add_argument("--seed", type=int, default=1)
a = p.parse_args()
rng = random.Random(a.seed)

t0 = time.time()
next_ntp, next_upd = t0, t0 + rng.uniform(5, 20)
ntp = upd = 0
while time.time() < t0 + a.duration:
    now = time.time()
    if now >= next_ntp:
        # 48-byte NTP v4 client request (LI=0, VN=4, Mode=3)
        udp_exchange(a.ntp, 123, b"\x23" + bytes(47))
        ntp += 1
        next_ntp += jittered(rng, a.ntp_interval, 0.01)
    if now >= next_upd:
        try:
            tcp_exchange(a.updates, 443, upload=700 + rng.randint(0, 150), reply=3500 + rng.randint(0, 800), timeout=10)
        except OSError as exc:
            print("update check error:", exc, file=sys.stderr)
        upd += 1
        next_upd += jittered(rng, a.update_interval, a.update_jitter)
    time.sleep(max(0.05, min(next_ntp, next_upd) - time.time()))
print(f"ntp polls: {ntp}, update checks: {upd}")
