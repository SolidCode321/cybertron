"""Internal sweeps from a compromised device: ICMP ping sweep or TCP connect() scan of many hosts.

  sweep.py icmp --targets 10.77.0.1-254 [--exclude IP,...] [--rate 10] [--seed N]
  sweep.py tcp  --targets 10.77.0.1-80 --ports 445,139,3389 [--exclude IP,...] [--rate 12]
                [--timeout 1.5] [--seed N]
Host (and port) order is shuffled with a seeded RNG; --rate caps probes per second. The source
address is whatever the kernel route picks (the harness routes the targets from the run's alias).
icmp needs a raw socket (CAP_NET_RAW). Lab use only: targets must be lab addresses.
"""

import argparse
import ipaddress
import os
import random
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, "/lab")
from labnet import icmp_echo  # noqa: E402


def expand(spec: str) -> list[str]:
    out = []
    for part in spec.split(","):
        part = part.strip()
        if "/" in part:
            out += [str(h) for h in ipaddress.ip_network(part, strict=False).hosts()]
        elif "-" in part:
            base, _, last = part.rpartition("-")
            prefix, _, first = base.rpartition(".")
            out += [f"{prefix}.{i}" for i in range(int(first), int(last) + 1)]
        elif part:
            out.append(part)
    for ip in out:
        net = ipaddress.ip_address(ip)
        assert net in ipaddress.ip_network("10.77.0.0/16") or net in ipaddress.ip_network("100.66.0.0/16"), ip
    return out


def do_icmp(hosts: list[str], rate: float, rng: random.Random) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    sock.settimeout(0.2)
    ident = rng.randint(1, 0xFFFF)
    alive: set[str] = set()
    stop = threading.Event()

    def rx():
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except OSError:
                continue
            ihl = (data[0] & 0x0F) * 4
            if data[ihl] == 0 and struct.unpack("!H", data[ihl + 4: ihl + 6])[0] == ident:
                alive.add(addr[0])

    t = threading.Thread(target=rx, daemon=True)
    t.start()
    payload = os.urandom(32)  # nmap/ping-sized
    for i, h in enumerate(hosts):
        try:
            sock.sendto(icmp_echo(ident, i + 1, payload), (h, 0))
        except OSError:
            pass
        time.sleep(1.0 / rate)
    time.sleep(3)
    stop.set()
    t.join()
    print(f"icmp sweep: {len(hosts)} hosts probed, {len(alive)} answered: {sorted(alive, key=ipaddress.ip_address)}")


def do_tcp(hosts: list[str], port_list: list[int], rate: float, timeout: float, rng: random.Random) -> None:
    probes = [(h, p) for h in hosts for p in port_list]
    rng.shuffle(probes)
    opened: list[str] = []
    lock = threading.Lock()
    threads = []

    def probe(h: str, p: int) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((h, p)) == 0:
                with lock:
                    opened.append(f"{h}:{p}")

    for h, p in probes:
        t = threading.Thread(target=probe, args=(h, p), daemon=True)
        t.start()
        threads.append(t)
        time.sleep(1.0 / rate)
    for t in threads:
        t.join(timeout + 1)
    print(f"tcp sweep: {len(probes)} probes ({len(hosts)} hosts x {len(port_list)} ports), open: {sorted(opened)}")


p = argparse.ArgumentParser()
p.add_argument("mode", choices=["icmp", "tcp"])
p.add_argument("--targets", required=True)
p.add_argument("--ports", default="445")
p.add_argument("--exclude", default="")
p.add_argument("--rate", type=float, default=10.0)
p.add_argument("--timeout", type=float, default=1.5)
p.add_argument("--seed", type=int, default=1)
a = p.parse_args()
rng = random.Random(a.seed)
excl = set(a.exclude.split(","))
hosts = [h for h in expand(a.targets) if h not in excl]
rng.shuffle(hosts)
if a.mode == "icmp":
    do_icmp(hosts, a.rate, rng)
else:
    do_tcp(hosts, [int(x) for x in a.ports.split(",")], a.rate, a.timeout, rng)
