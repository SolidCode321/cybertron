"""Lab clock ticker for nfstream (runs on the victim).

Why: nfstream only expires idle flows while packets keep arriving (its clock is the packet
timestamps), and its flow cache is ordered by *insertion*, not last use (NFCache.__getitem__
does not move_to_end on update), so a scan stops at the oldest flow that is still active.
Consequences in a quiet lab:
  * no packets            -> finished attack flows are never exported;
  * one long-lived ticker -> it sits at the head of the cache and blocks every younger flow
                             until its 120 s active timeout (we measured 60-90 s export lag).
So each tick is a *new, one-packet* UDP flow (fresh source port) to the lab broadcast address
(no host replies, so no long-lived reply flow). Every tick advances every meter's clock and
itself expires 15 s later. Cost: RATE background flows per second on victim -> 10.77.255.255.
Usage: ticker.py [BROADCAST] [RATE]
"""

import socket
import sys
import time

target = sys.argv[1] if len(sys.argv) > 1 else "10.77.255.255"
rate = float(sys.argv[2]) if len(sys.argv) > 2 else 1.0
while True:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind(("10.77.0.10", 0))
            s.sendto(b"tick", (target, 9))
    except OSError:
        pass
    time.sleep(1.0 / rate)
