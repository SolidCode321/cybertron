"""Windows: every process creation from the Security log (event 4688), via wevtapi.dll (ctypes).

Needs the "Process Creation" audit subcategory (install.ps1 turns it on, with the command line
in the event) and read access to the Security log (SYSTEM / Administrators). The log is polled
with a record-id bookmark every 0.5 s: one EvtQuery, no child processes, no extra dependency.
The event outlives the process, so a 20 ms `whoami` is still seen with its full command line.
"""

from __future__ import annotations

import logging
import ntpath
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


class ProcessAuditWatch:
    """Polls 4688 records newer than the bookmark and hands each one to ``on_record``.

    ``on_working`` is called once, when the first 4688 record arrives: proof that auditing is
    on, so the caller can stop the pid-poll fallback.
    """

    XPATH = "*[System[(EventID=4688)]]"

    def __init__(self, on_record, on_working=None, interval: float = 0.5, api=None) -> None:
        self.on_record, self.on_working = on_record, on_working
        self.interval = interval
        self.api = api
        self.last = 0
        self.working = False
        self._quiet_since = time.monotonic()
        self._stop = threading.Event()

    def _latest(self) -> int:
        got = self.api.query(self.XPATH, reverse=True, limit=1)
        rec = parse_4688(got[0]) if got else None
        return rec["record"] if rec else 0

    def start(self) -> bool:
        try:
            self.api = self.api or _Wevt()
            self.last = self._latest()
        except (OSError, AttributeError) as exc:
            log.warning("Security log unavailable (%s); process polling only", exc)
            return False
        threading.Thread(target=self._run, name="cybertron-4688", daemon=True).start()
        return True

    def poll(self) -> int:
        xp = f"*[System[(EventID=4688) and (EventRecordID>{int(self.last)})]]"
        n = 0
        for xml in self.api.query(xp):
            rec = parse_4688(xml)
            if rec is None:
                continue
            self.last = max(self.last, rec["record"])
            n += 1
            try:
                self.on_record(rec)
            except Exception:
                log.debug("4688 handler failed", exc_info=True)
        now = time.monotonic()
        if n:
            self._quiet_since = now
            if not self.working:
                self.working = True
                log.info("exec capture: Security log event 4688")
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
                log.debug("4688 poll failed", exc_info=True)

    def stop(self) -> None:
        self._stop.set()
