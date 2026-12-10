"""Compromised-device beaconing: GET http://C2/beacon every ~INTERVAL s (+-jitter) for DURATION s."""

import random
import sys
import time
import urllib.request

c2, duration, interval = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
deadline = time.time() + duration
n = 0
while time.time() < deadline:
    try:
        with urllib.request.urlopen(f"http://{c2}/beacon?id=lab-victim&n={n}", timeout=5) as r:
            r.read()
    except OSError as exc:
        print("beacon error:", exc, file=sys.stderr)
    n += 1
    time.sleep(max(0.5, interval + random.uniform(-1.0, 1.0)))
print(f"beacons sent: {n}")
