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
    """Fallback on macOS/Windows when the OS event feed (eslogger / Security log 4688) is not
    available: the pid list is polled every ``interval`` s (psutil.pids() is one cheap
    syscall). Processes that live shorter than the interval can be missed."""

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


def _iso_ms(stamp: str) -> int:
    """'2026-12-20T01:02:03.123456789Z' -> epoch ms."""
    from datetime import datetime

    head, _, frac = stamp.rstrip("Z").partition(".")
    return int(datetime.fromisoformat(head + "+00:00").timestamp() * 1000) + int((frac + "000")[:3])


def parse_eslogger(line: str) -> dict | None:
    """One `eslogger exec --format json` line -> the record ProcMon.observe_record takes."""
    import json
    import pwd

    try:
        m = json.loads(line)
        ex = m["event"]["exec"]
        tgt = ex["target"]
        path = tgt["executable"]["path"]
        tok = tgt.get("audit_token") or {}
        pid = int(tok["pid"])
    except (ValueError, KeyError, TypeError):
        return None
    args = ex.get("args") or [path]
    try:
        user = pwd.getpwuid(int(tok.get("euid", -1))).pw_name
    except (KeyError, ValueError, OverflowError):
        user = ""
    try:
        ts = _iso_ms(m.get("time", ""))
    except ValueError:
        import time

        ts = int(time.time() * 1000)
    parent = ((m.get("process") or {}).get("executable") or {}).get("path", "")
    return {
        "pid": pid,
        "ppid": int(tgt.get("ppid") or 0),
        "exe": path,
        "name": os.path.basename(path),
        "cmdline": " ".join(str(a) for a in args),
        "user": user,
        "ts_ms": ts,
        # the image doing the exec is the forked copy of the parent (fork + exec), so its path
        # is the parent's program in the usual case
        "parent_exe": parent,
    }


class EsloggerWatch:
    """macOS: Apple's `eslogger exec` (Endpoint Security, macOS 13+). It needs Full Disk Access
    for the agent's process, which only the user (or an MDM profile) can grant; without it
    eslogger exits at once and start() returns False, so the pid poller stays in charge."""

    def __init__(self, on_record, binary: str = "/usr/bin/eslogger") -> None:
        self.on_record = on_record
        self.binary = binary
        self._proc = None

    def start(self) -> bool:
        import subprocess
        import time

        if not os.path.exists(self.binary) or os.geteuid() != 0:
            return False
        try:
            p = subprocess.Popen(
                [self.binary, "exec", "--format", "json"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
            )  # fmt: skip
        except OSError as exc:
            log.warning("eslogger unavailable (%s); process polling only", exc)
            return False
        time.sleep(2)
        if p.poll() is not None:
            err = (p.stderr.read() if p.stderr else "")[:200].strip()
            log.warning("eslogger refused (%s); grant Full Disk Access for faster exec "
                        "capture. Process polling only", err or p.returncode)  # fmt: skip
            return False
        self._proc = p
        log.info("exec capture: eslogger (Endpoint Security)")
        threading.Thread(target=self._run, name="cybertron-eslogger", daemon=True).start()
        return True

    def _run(self) -> None:
        for line in self._proc.stdout:
            rec = parse_eslogger(line)
            if rec:
                try:
                    self.on_record(rec)
                except Exception:
                    log.debug("eslogger handler failed", exc_info=True)

    def stop(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
