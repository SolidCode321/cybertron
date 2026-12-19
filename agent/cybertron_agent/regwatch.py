"""Windows registry persistence watch: Run/RunOnce (machine + every loaded user hive), Winlogon
Shell/Userinit, Image File Execution Options Debugger, and new services.

No schema change: each value is reported as a ``kind="file"`` event, ``category="persistence"``,
whose ``path`` is the registry path of the value (``HKLM\\...\\Run\\<value name>``, users as
``HKU\\<SID>\\...``) and whose ``sha256`` is the hash of the value's data. The first scan is a
silent baseline, like the file watch.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time

log = logging.getLogger(__name__)

RUN_KEYS = (
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
)
WINLOGON = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
IFEO = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
SERVICES = r"SYSTEM\CurrentControlSet\Services"
SERVICE_USER_SERVICE = 0x40  # per-user service instances (CDPUserSvc_1a2b3) come and go at logon
_SID = re.compile(r"S-1-5-21-[\d-]+$")


def _hive(path: str) -> str:
    """'HKU\\S-1-5-21-..\\Software..' -> 'HKU\\S-1-5-21-..'; HKLM paths -> 'HKLM'."""
    parts = path.split("\\", 2)
    return "\\".join(parts[:2]) if parts[0] == "HKU" else parts[0]


def _sha(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8", "replace")).hexdigest()


class WinReg:
    """Reads the watched values with the stdlib ``winreg`` module (Windows only)."""

    def __init__(self) -> None:
        import winreg

        self.r = winreg

    def _values(self, hive, sub: str) -> dict[str, str]:
        r, out = self.r, {}
        try:
            with r.OpenKey(hive, sub, 0, r.KEY_READ | r.KEY_WOW64_64KEY) as k:
                i = 0
                while True:
                    try:
                        name, data, _ = r.EnumValue(k, i)
                    except OSError:
                        break
                    out[name] = str(data)
                    i += 1
        except OSError:
            pass
        return out

    def _subkeys(self, hive, sub: str) -> list[str]:
        r, out = self.r, []
        try:
            with r.OpenKey(hive, sub, 0, r.KEY_READ | r.KEY_WOW64_64KEY) as k:
                i = 0
                while True:
                    try:
                        out.append(r.EnumKey(k, i))
                    except OSError:
                        break
                    i += 1
        except OSError:
            pass
        return out

    def read(self) -> dict[str, str]:
        """{registry path of a value: its data as text}"""
        r, out = self.r, {}
        hives = [("HKLM", r.HKEY_LOCAL_MACHINE, "")]
        hives += [("HKU", r.HKEY_USERS, s + "\\") for s in self._subkeys(r.HKEY_USERS, "")
                  if _SID.match(s) or s == ".DEFAULT"]  # fmt: skip
        for label, hive, pre in hives:
            if pre:
                out[f"HKU\\{pre[:-1]}"] = ""  # the hive itself: tells "new user" from "new value"
            for key in RUN_KEYS:
                for name, data in self._values(hive, pre + key).items():
                    out[f"{label}\\{pre}{key}\\{name or '(Default)'}"] = data
        wl = self._values(r.HKEY_LOCAL_MACHINE, WINLOGON)
        for name in ("Shell", "Userinit", "Taskman", "AppSetup"):
            if name in wl:
                out[f"HKLM\\{WINLOGON}\\{name}"] = wl[name]
        for exe in self._subkeys(r.HKEY_LOCAL_MACHINE, IFEO):
            dbg = self._values(r.HKEY_LOCAL_MACHINE, f"{IFEO}\\{exe}").get("Debugger")
            if dbg is not None:
                out[f"HKLM\\{IFEO}\\{exe}\\Debugger"] = dbg
        for svc in self._subkeys(r.HKEY_LOCAL_MACHINE, SERVICES):
            v = self._values(r.HKEY_LOCAL_MACHINE, f"{SERVICES}\\{svc}")
            try:
                typ = int(v.get("Type", "0"))
            except ValueError:
                typ = 0
            if "ImagePath" in v and not typ & SERVICE_USER_SERVICE:
                out[f"HKLM\\{SERVICES}\\{svc}\\ImagePath"] = v["ImagePath"]
        return out


class RegWatch:
    def __init__(self, emit, reader=None) -> None:
        self.emit = emit
        self.reader = reader
        self.state: dict[str, str] | None = None

    def scan(self) -> list[dict]:
        if self.reader is None:
            self.reader = WinReg()
        cur = {p: _sha(d) for p, d in self.reader.read().items()}
        if self.state is None:
            self.state = cur
            return []
        evs = []
        hives = {_hive(p) for p in self.state}
        for p, h in cur.items():
            old = self.state.get(p)
            if old is None and _hive(p) not in hives:
                continue  # a user just logged on: their hive is new, its values are not
            if old is None:
                evs.append(self._event(p, "created", h))
            elif old != h and SERVICES not in p:  # updates rewrite service paths (Defender)
                evs.append(self._event(p, "modified", h))
        now = {_hive(p) for p in cur}
        evs += [self._event(p, "deleted", h) for p, h in self.state.items()
                if p not in cur and SERVICES not in p and _hive(p) in now]  # fmt: skip
        self.state = cur
        if evs:
            self.emit(evs)
        return evs

    @staticmethod
    def _event(path: str, change: str, sha: str) -> dict:
        return {
            "ts_ms": int(time.time() * 1000),
            "kind": "file",
            "path": path[:512],
            "change": change,
            "category": "persistence",
            "sha256": sha,
            "size": 0,
            "mode": "0o0",
            "uid": -1,
            "executable": False,
        }
