"""Linux proc connector: kernel exec notifications (needs CAP_NET_ADMIN), stdlib only."""

from __future__ import annotations

import logging
import os
import socket
import struct
import threading

log = logging.getLogger(__name__)

NETLINK_CONNECTOR, CN_IDX_PROC = 11, 1
PROC_CN_MCAST_LISTEN, PROC_EVENT_EXEC = 1, 2
_NLH = "=IHHII"  # len, type, flags, seq, pid


def subscribe_msg(pid: int) -> bytes:
    data = struct.pack("=I", PROC_CN_MCAST_LISTEN)
    cn = struct.pack("=IIIIHH", CN_IDX_PROC, 1, 0, 0, len(data), 0) + data
    return struct.pack(_NLH, 16 + len(cn), 3, 0, 0, pid) + cn  # NLMSG_DONE


def parse_exec_pids(buf: bytes) -> list[int]:
    """tgids of every PROC_EVENT_EXEC in a netlink datagram."""
    out, off = [], 0
    while off + 16 <= len(buf):
        ln = struct.unpack_from(_NLH, buf, off)[0]
        if ln < 16 or off + ln > len(buf):
            break
        body = off + 16 + 20  # nlmsghdr + cn_msg -> proc_event
        if ln >= 16 + 20 + 24 and struct.unpack_from("=I", buf, body)[0] == PROC_EVENT_EXEC:
            out.append(struct.unpack_from("=I", buf, body + 16 + 4)[0])
        off += (ln + 3) & ~3
    return out


class ExecWatch:
    def __init__(self, on_exec) -> None:
        self.on_exec = on_exec
        self._stop = threading.Event()
        self._sock: socket.socket | None = None

    def start(self) -> bool:
        try:
            s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
            s.bind((os.getpid(), CN_IDX_PROC))
            s.send(subscribe_msg(os.getpid()))
            s.settimeout(1.0)
        except (OSError, AttributeError) as exc:
            log.warning("exec watch unavailable (%s); process polling only", exc)
            return False
        self._sock = s
        threading.Thread(target=self._run, name="cybertron-execwatch", daemon=True).start()
        return True

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                buf = self._sock.recv(65536)
            except TimeoutError:
                continue
            except OSError:
                return
            for pid in parse_exec_pids(buf):
                try:
                    self.on_exec(pid)
                except Exception:
                    log.debug("exec handler failed", exc_info=True)

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            self._sock.close()


class PidWatch:
    """macOS/Windows: no kernel exec feed without a signed system extension / ETW consumer,
    so the pid list is polled every ``interval`` s (psutil.pids() is one cheap syscall).
    Processes that live shorter than the interval can be missed; the 5 s poll is the backstop.
    """

    def __init__(self, on_exec, interval: float = 0.25) -> None:
        self.on_exec = on_exec
        self.interval = interval
        self._stop = threading.Event()

    def start(self) -> bool:
        import psutil

        seen = set(psutil.pids())

        def run() -> None:
            nonlocal seen
            while not self._stop.wait(self.interval):
                try:
                    cur = set(psutil.pids())
                except Exception:
                    continue
                for pid in sorted(cur - seen):
                    try:
                        self.on_exec(pid)
                    except Exception:
                        log.debug("exec handler failed", exc_info=True)
                seen = cur

        threading.Thread(target=run, name="cybertron-pidwatch", daemon=True).start()
        return True

    def stop(self) -> None:
        self._stop.set()
