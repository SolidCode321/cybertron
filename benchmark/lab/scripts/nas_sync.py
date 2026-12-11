"""Benign NAS sync over an SMB-like port: many files, request/response framed (inet_host.py --smb).

  nas_sync.py --host IP [--port 445] [--folders 12] [--files 400] [--total-mb 150]
              [--rate-kbps 3072] [--seed N]
One TCP session per folder (like an SMB tree connect); per file a ~200-byte metadata request and
the file data, each acknowledged by the server. File sizes are log-normal (4 KB .. 8 MB, seeded),
the whole sync is paced to --rate-kbps. Lab use only.
"""

import argparse
import os
import random
import socket
import struct
import time

p = argparse.ArgumentParser()
p.add_argument("--host", required=True)
p.add_argument("--port", type=int, default=445)
p.add_argument("--folders", type=int, default=12)
p.add_argument("--files", type=int, default=400)
p.add_argument("--total-mb", type=float, default=150.0)
p.add_argument("--rate-kbps", type=float, default=3072.0)
p.add_argument("--seed", type=int, default=1)
a = p.parse_args()
rng = random.Random(a.seed)
sizes = [int(min(8 << 20, max(4096, rng.lognormvariate(11.5, 1.6)))) for _ in range(a.files)]
cap = int(a.total_mb * 1024 * 1024)
blob = os.urandom(1 << 20)


def frame(s: socket.socket, n: int) -> None:
    s.sendall(struct.pack(">I", n))
    left = n
    while left > 0:
        k = min(len(blob), left)
        s.sendall(blob[:k])
        left -= k
    ack = b""
    while len(ack) < 32:
        part = s.recv(32 - len(ack))
        if not part:
            raise OSError("nas closed the session")
        ack += part


sent = files = 0
t0 = time.monotonic()
per_folder = max(1, a.files // a.folders)
for f in range(a.folders):
    batch = sizes[f * per_folder:(f + 1) * per_folder]
    if not batch or sent >= cap:
        break
    with socket.create_connection((a.host, a.port), timeout=60) as s:
        for size in batch:
            size = min(size, cap - sent)
            if size <= 0:
                break
            frame(s, 180 + rng.randint(0, 60))  # create/metadata request
            frame(s, size)
            sent += size
            files += 1
            ahead = sent / (a.rate_kbps * 1024) - (time.monotonic() - t0)
            time.sleep(max(ahead, rng.uniform(0.01, 0.08)))
        s.sendall(struct.pack(">I", 0))
    time.sleep(rng.uniform(0.5, 2.0))
print(f"nas sync: {files} files, {sent / 1e6:.1f} MB to {a.host}:{a.port}")
