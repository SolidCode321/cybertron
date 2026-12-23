"""Windows Security log via wevtapi.dll (ctypes): every process creation (event 4688) and every
connection the Windows firewall permits or blocks (5156/5157).

Needs the "Process Creation" audit subcategory (install.ps1 turns it on, with the command line
in the event) and read access to the Security log (SYSTEM / Administrators). The log is polled
with a record-id bookmark every 0.5 s: one EvtQuery, no child processes, no extra dependency.
The event outlives the process, so a 20 ms `whoami` is still seen with its full command line.
"""

from __future__ import annotations

import logging
import ntpath
import re
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime

log = logging.getLogger(__name__)

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
EVT_QUERY_CHANNEL_PATH, EVT_FORWARD, EVT_REVERSE = 0x1, 0x100, 0x200
EVT_RENDER_XML = 1
ERROR_NO_MORE_ITEMS, ERROR_INSUFFICIENT_BUFFER = 259, 122


def _ts_ms(stamp: str) -> int:
    """'2026-12-19T23:05:23.0851234Z' -> epoch ms (fraction cut to microseconds)."""
    s = stamp.rstrip("Z")
    head, _, frac = s.partition(".")
    dt = datetime.fromisoformat(head + "+00:00")
    return int(dt.timestamp() * 1000) + int((frac + "000")[:3] or 0)


def _pid(v: str | None) -> int:
    try:
        return int(v or "0", 0)  # "0x1a2c"
    except ValueError:
        return 0


def parse_4688(xml: str) -> dict | None:
    """Render XML of a 4688 event -> {record, pid, ppid, exe, name, cmdline, user, ts_ms,
    parent_exe}. None for anything else."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    sysn = root.find(f"{NS}System")
    if sysn is None or (sysn.findtext(f"{NS}EventID") or "").strip() != "4688":
        return None
    data = {d.get("Name"): (d.text or "") for d in root.iter(f"{NS}Data")}
    tc = sysn.find(f"{NS}TimeCreated")
    exe = data.get("NewProcessName", "")
    user = data.get("TargetUserName", "")
    dom = data.get("TargetDomainName", "")
    if user in ("", "-"):  # same token as the creator
        user, dom = data.get("SubjectUserName", ""), data.get("SubjectDomainName", "")
    user, dom = ("" if user == "-" else user), ("" if dom == "-" else dom)
    try:
        ts = _ts_ms(tc.get("SystemTime", "")) if tc is not None else int(time.time() * 1000)
    except ValueError:
        ts = int(time.time() * 1000)
    return {
        "record": int(sysn.findtext(f"{NS}EventRecordID") or 0),
        "pid": _pid(data.get("NewProcessId")),
        "ppid": _pid(data.get("ProcessId")),
        "exe": exe,
        "name": ntpath.basename(exe),
        "cmdline": data.get("CommandLine", "") or exe,
        "user": f"{dom}\\{user}" if dom and user else user,
        "ts_ms": ts,
        "parent_exe": data.get("ParentProcessName", ""),
    }


class _Wevt:
    """Thin ctypes wrapper: query a channel with XPath, yield rendered XML strings."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes as w

        self.c = ctypes
        api = ctypes.WinDLL("wevtapi", use_last_error=True)
        api.EvtQuery.restype = ctypes.c_void_p
        api.EvtQuery.argtypes = [ctypes.c_void_p, w.LPCWSTR, w.LPCWSTR, w.DWORD]
        api.EvtNext.restype = w.BOOL
        api.EvtNext.argtypes = [ctypes.c_void_p, w.DWORD, ctypes.POINTER(ctypes.c_void_p),
                                w.DWORD, w.DWORD, ctypes.POINTER(w.DWORD)]  # fmt: skip
        api.EvtRender.restype = w.BOOL
        api.EvtRender.argtypes = [ctypes.c_void_p, ctypes.c_void_p, w.DWORD, w.DWORD,
                                  ctypes.c_void_p, ctypes.POINTER(w.DWORD),
                                  ctypes.POINTER(w.DWORD)]  # fmt: skip
        api.EvtClose.argtypes = [ctypes.c_void_p]
        self.api, self.w = api, w

    def query(self, xpath: str, reverse: bool = False, limit: int = 500) -> list[str]:
        c, w, api = self.c, self.w, self.api
        flags = EVT_QUERY_CHANNEL_PATH | (EVT_REVERSE if reverse else EVT_FORWARD)
        h = api.EvtQuery(None, "Security", xpath, flags)
        if not h:
            raise OSError(c.get_last_error(), "EvtQuery(Security) failed")
        out: list[str] = []
        try:
            arr = (c.c_void_p * 64)()
            got = w.DWORD()
            while len(out) < limit:
                if not api.EvtNext(h, min(64, limit - len(out)), arr, 0, 0, c.byref(got)):
                    err = c.get_last_error()
                    if err == ERROR_NO_MORE_ITEMS:
                        break
                    raise OSError(err, "EvtNext failed")
                for i in range(got.value):
                    try:
                        out.append(self._render(arr[i]))
                    finally:
                        api.EvtClose(arr[i])
        finally:
            api.EvtClose(h)
        return out

    def _render(self, ev) -> str:
        c, w = self.c, self.w
        used, props = w.DWORD(), w.DWORD()
        self.api.EvtRender(None, ev, EVT_RENDER_XML, 0, None, c.byref(used), c.byref(props))
        buf = c.create_unicode_buffer(used.value // 2 + 1)
        if not self.api.EvtRender(
            None, ev, EVT_RENDER_XML, c.sizeof(buf), buf, c.byref(used), c.byref(props)
        ):
            raise OSError(c.get_last_error(), "EvtRender failed")
        return buf.value


def record_id(xml: str) -> int:
    m = re.search(r"<EventRecordID>(\d+)<", xml)
    return int(m[1]) if m else 0


class SecurityLogWatch:
    """Polls Security-log records of ``EVENT_IDS`` newer than the bookmark and hands each
    parsed one to ``on_record``.

    ``on_working`` is called once, when the first record arrives: proof that the audit policy
    is on, so the caller can switch its fallback off.
    """

    EVENT_IDS: tuple[int, ...] = ()
    NAME = "security-log"
    LIMIT = 500  # records per query; poll() repeats up to MAX_QUERIES while the log has more
    MAX_QUERIES = 8
    WORKING_MSG = "Security log events arriving"

    def __init__(self, on_record, on_working=None, interval: float = 0.5, api=None) -> None:
        self.on_record, self.on_working = on_record, on_working
        self.interval = interval
        self.api = api
        self.last = 0
        self.working = False
        self._quiet_since = time.monotonic()
        self._stop = threading.Event()

    @staticmethod
    def parse(xml: str) -> dict | None:
        raise NotImplementedError

    def _ids(self) -> str:
        return " or ".join(f"EventID={i}" for i in self.EVENT_IDS)

    def _latest(self) -> int:
        got = self.api.query(f"*[System[({self._ids()})]]", reverse=True, limit=1)
        return record_id(got[0]) if got else 0

    def start(self) -> bool:
        try:
            self.api = self.api or _Wevt()
            self.last = self._latest()
        except (OSError, AttributeError) as exc:
            log.warning("Security log unavailable for %s (%s)", self.NAME, exc)
            return False
        threading.Thread(target=self._run, name=f"cybertron-{self.NAME}", daemon=True).start()
        return True

    def poll(self) -> int:
        n = 0
        for _ in range(self.MAX_QUERIES):
            xp = f"*[System[({self._ids()}) and (EventRecordID>{int(self.last)})]]"
            got = self.api.query(xp, limit=self.LIMIT)
            for xml in got:
                # Also for events we skip: a run of them must not stall or rewind the reader.
                self.last = max(self.last, record_id(xml))
                rec = self.parse(xml)
                if rec is None:
                    continue
                n += 1
                try:
                    self.on_record(rec)
                except Exception:
                    log.debug("%s handler failed", self.NAME, exc_info=True)
            if len(got) < self.LIMIT:
                break
        now = time.monotonic()
        if n:
            self._quiet_since = now
            if not self.working:
                self.working = True
                log.info(self.WORKING_MSG)
                if self.on_working:
                    self.on_working()
        elif now - self._quiet_since > 30:
            self._quiet_since = now
            if self._latest() < self.last:  # log was cleared: record ids restart at 1
                self.last = 0
        return n

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.poll()
            except Exception:
                log.debug("%s poll failed", self.NAME, exc_info=True)

    def stop(self) -> None:
        self._stop.set()


class ProcessAuditWatch(SecurityLogWatch):
    """Every process creation (4688)."""

    EVENT_IDS = (4688,)
    NAME = "exec-4688"
    WORKING_MSG = "exec capture: Security log event 4688"  # the live test waits for this line
    parse = staticmethod(parse_4688)


# Windows Filtering Platform: 5156 = connection permitted, 5157 = connection blocked (audit
# subcategory "Filtering Platform Connection", success + failure; install.ps1 turns it on).
# One event per new connection (TCP) or new remote endpoint (UDP), however short-lived: the
# connection table alone misses those, and it never sees an inbound probe the firewall drops.
DIR_IN = ("%%14592", "Inbound")
_PROTOS = {6, 17}


def parse_wfp(xml: str) -> dict | None:
    """Render XML of a 5156/5157 event -> {record, blocked, inbound, proto, src, sport, dst,
    dport, pid, app, ts_ms}; None for anything else (other ids, ICMP, missing ports)."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    sysn = root.find(f"{NS}System")
    eid = (sysn.findtext(f"{NS}EventID") or "").strip() if sysn is not None else ""
    if eid not in ("5156", "5157"):
        return None
    d = {x.get("Name"): (x.text or "").strip() for x in root.iter(f"{NS}Data")}
    try:
        proto = int(d.get("Protocol") or -1)
        sport, dport = int(d["SourcePort"]), int(d["DestPort"])
        src, dst = d["SourceAddress"], d["DestAddress"]
    except (KeyError, ValueError):
        return None
    if proto not in _PROTOS or not src or not dst:
        return None
    tc = sysn.find(f"{NS}TimeCreated")
    try:
        ts = _ts_ms(tc.get("SystemTime", "")) if tc is not None else int(time.time() * 1000)
    except ValueError:
        ts = int(time.time() * 1000)
    return {
        "record": int(sysn.findtext(f"{NS}EventRecordID") or 0),
        "blocked": eid == "5157",
        "inbound": d.get("Direction", "") in DIR_IN,
        "proto": proto,
        "src": src,
        "sport": sport,
        "dst": dst,
        "dport": dport,
        "pid": _pid(d.get("ProcessID")),
        "app": d.get("Application", ""),
        "ts_ms": ts,
    }


class ConnAuditWatch(SecurityLogWatch):
    """Connection events (5156/5157), queued for the connection-table flow collector."""

    EVENT_IDS = (5156, 5157)
    NAME = "conn-wfp"
    WORKING_MSG = "flow capture: firewall connection log (events 5156/5157)"
    LIMIT = 2000
    parse = staticmethod(parse_wfp)

    def __init__(self, on_working=None, interval: float = 0.5, api=None, maxlen: int = 50000):
        from collections import deque

        self.queue: deque = deque(maxlen=maxlen)  # a flood drops the oldest, never blocks
        super().__init__(self.queue.append, on_working, interval, api)

    def drain(self) -> list[dict]:
        out = []
        while self.queue:
            out.append(self.queue.popleft())
        return out
