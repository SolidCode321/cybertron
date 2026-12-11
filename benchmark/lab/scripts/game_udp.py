"""Benign game-console traffic: UDP bursts to a game server during matches, quiet between them.

  game_udp.py --host IP [--port 3074] [--duration 240] [--pps 30] [--seed N]
A match lasts 25-45 s at ~--pps datagrams/s (60-140 B each, server answers 48 B); 10-25 s lobby
pause between matches (seeded). One UDP socket (source port) per match. Lab use only.
"""

import argparse
import random
import socket
import time

p = argparse.ArgumentParser()
p.add_argument("--host", required=True)
p.add_argument("--port", type=int, default=3074)
p.add_argument("--duration", type=float, default=240.0)
p.add_argument("--pps", type=float, default=30.0)
p.add_argument("--seed", type=int, default=1)
a = p.parse_args()
rng = random.Random(a.seed)
deadline = time.time() + a.duration
matches = sent = got = 0
while time.time() < deadline:
    end = min(deadline, time.time() + rng.uniform(25, 45))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        while time.time() < end:
            s.sendto(rng.randbytes(rng.randint(60, 140)), (a.host, a.port))
            sent += 1
            try:
                while True:
                    s.recvfrom(2048)
                    got += 1
            except BlockingIOError:
                pass
            time.sleep(1.0 / a.pps * rng.uniform(0.8, 1.2))
    matches += 1
    pause = rng.uniform(10, 25)
    if time.time() + pause >= deadline:
        break
    time.sleep(pause)
print(f"game: {matches} matches, {sent} datagrams sent, {got} received")
