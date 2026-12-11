"""Benign downloads from a pretend-internet host (inet_host.py GET /blob): video streaming or a software update.

  download.py stream --host IP [--port 80] --duration S [--segment-kb 2048] [--interval 4]
              [--jitter 0.1] [--seed N]
      a smart TV playing a video: one HLS-like segment GET every ~--interval s for --duration s
  download.py update --host IP [--port 80] --total-mb 100 [--rate-kbps 4096]
      a software update: manifest GET, then one large image download paced by the client
Lab use only.
"""

import argparse
import random
import sys
import time
import urllib.request

sys.path.insert(0, "/lab")
from labnet import http, jittered  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("mode", choices=["stream", "update"])
p.add_argument("--host", required=True)
p.add_argument("--port", type=int, default=80)
p.add_argument("--duration", type=float, default=300.0)
p.add_argument("--segment-kb", type=int, default=2048)
p.add_argument("--interval", type=float, default=4.0)
p.add_argument("--jitter", type=float, default=0.1)
p.add_argument("--total-mb", type=float, default=100.0)
p.add_argument("--rate-kbps", type=float, default=4096.0)
p.add_argument("--seed", type=int, default=1)
a = p.parse_args()
rng = random.Random(a.seed)
base = f"http://{a.host}:{a.port}"


def get(path: str, rate_kbps: float = 0.0) -> int:
    got, t0 = 0, time.monotonic()
    with urllib.request.urlopen(base + path, timeout=60) as r:
        while True:
            part = r.read(65536)
            if not part:
                break
            got += len(part)
            if rate_kbps > 0:
                ahead = got / (rate_kbps * 1024) - (time.monotonic() - t0)
                if ahead > 0:
                    time.sleep(ahead)
    return got


total = 0
if a.mode == "stream":
    http(f"{base}/blob/manifest.m3u8?bytes=1800", timeout=10)
    deadline = time.time() + a.duration
    seg = 0
    while time.time() < deadline:
        size = int(a.segment_kb * 1024 * rng.uniform(0.8, 1.2))  # variable bitrate
        try:
            total += get(f"/blob/seg{seg:05d}.ts?bytes={size}")
        except OSError as exc:
            print("segment error:", exc, file=sys.stderr)
        seg += 1
        time.sleep(jittered(rng, a.interval, a.jitter))
    print(f"stream: {seg} segments, {total / 1e6:.1f} MB")
else:
    http(f"{base}/update/check?channel=stable", timeout=10)
    total = get(f"/blob/firmware-4.2.1.img?bytes={int(a.total_mb * 1024 * 1024)}", a.rate_kbps)
    print(f"update: {total / 1e6:.1f} MB downloaded")
