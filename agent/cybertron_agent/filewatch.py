"""File integrity watch: stat/hash poll of persistence, credential, tmp and system-bin paths.

The path lists are per OS (cybertron_agent/platforms/*.FILE_WATCH); the categories are the
contract's four on every OS."""

from __future__ import annotations

import glob
import hashlib
import logging
import os
import stat
import sys
import time

import psutil

from cybertron_agent.platforms import current as _plat
from cybertron_agent.procmon import open_files

log = logging.getLogger(__name__)

MAX_HASH_BYTES = 50 * 1024 * 1024
MAX_FILES = 50_000  # tracked paths overall
MAX_HASHES = 300  # hashes per cycle
_W = _plat.FILE_WATCH  # per-OS watch lists, see cybertron_agent/platforms
_PERSIST, _CRED, _TMP, _BIN = _W["persistence"], _W["credentials"], _W["tmp_exec"], _W["system_bin"]


def _files(root: str, depth: int, blind: set | None = None):
    """Regular files under root (a file or dir), no symlink following. Directories that cannot
    be listed (macOS privacy protection before Full Disk Access) are added to ``blind``."""
    try:
        st = os.lstat(root)
    except OSError:
        return
    if stat.S_ISREG(st.st_mode):
        yield root, st
    elif stat.S_ISDIR(st.st_mode) and depth >= 0:
        try:
            with os.scandir(root) as it:
                for e in it:
                    yield from _files(e.path, depth - 1, blind)
        except OSError:
            if blind is not None:
                blind.add(root)
            return


def _is_elf(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4).startswith(_plat.EXEC_MAGIC)
    except OSError:
        return False


def _sha(path: str, size: int) -> str | None:
    if size > MAX_HASH_BYTES:
        return None
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


class FileWatch:
    def __init__(self, emit, persistence=_PERSIST, credentials=_CRED, tmp=_TMP, system_bin=_BIN):
        self.emit = emit
        self.cats = {
            "persistence": persistence,
            "credentials": credentials,
            "tmp_exec": tmp,
            "system_bin": system_bin,
        }
        self.state: dict[str, tuple] = {}  # path -> (cat, mtime_ns, size, mode, sha)
        self.baselined = False
        # Directories that could not be listed last scan: when one becomes readable (Full Disk
        # Access granted) its files are a baseline, not "created"; when one stops being
        # readable (access removed) its files are not "deleted".
        self.blind: set[str] = set()

    def _under(self, path: str, dirs: set[str]) -> bool:
        return any(path.startswith(d.rstrip(os.sep) + os.sep) for d in dirs)

    def _scan(self) -> dict[str, tuple]:
        cur: dict[str, tuple] = {}
        self._blind_now: set[str] = set()
        hashes = 0
        real_seen: set[str] = set()
        for cat, roots in self.cats.items():
            for pat in roots:
                for root in glob.glob(pat):
                    real = os.path.realpath(root)
                    if real in real_seen:  # /bin -> /usr/bin
                        continue
                    real_seen.add(real)
                    for path, st in _files(root, 3 if cat == "tmp_exec" else 2, self._blind_now):
                        if len(cur) >= MAX_FILES:
                            return cur
                        if cat == "tmp_exec" and not (st.st_mode & 0o111 or _is_elf(path)):
                            continue
                        old = self.state.get(path)
                        same = old and old[1:3] == (st.st_mtime_ns, st.st_size)
                        sha = old[4] if same and cat == "system_bin" else None
                        if cat != "system_bin" and hashes < MAX_HASHES:
                            sha, hashes = _sha(path, st.st_size), hashes + 1
                        elif cat != "system_bin":
                            sha = old[4] if old else None
                        cur[path] = (cat, st.st_mtime_ns, st.st_size, st.st_mode, sha, st.st_uid)
        return cur

    def scan(self) -> list[dict]:
        cur = self._scan()
        opened, closed = self.blind - self._blind_now, self._blind_now - self.blind
        self.blind = self._blind_now
        if not self.baselined:
            self.state, self.baselined = cur, True
            return []
        evs = []
        for path, new in cur.items():
            old = self.state.get(path)
            if old is None:
                if opened and self._under(path, opened):
                    continue  # first look inside a folder we could not read before
                change = "created"
            elif old[1:3] != new[1:3] or (old[4] and new[4] and old[4] != new[4]):
                change = "modified"
            elif old[3] != new[3]:
                change = "mode"
            else:
                continue
            evs.append(self._event(path, change, new))
        for path, old in self.state.items():
            if path not in cur and not (closed and self._under(path, closed)):
                evs.append(self._event(path, "deleted", old))
        # system_bin hashes are computed only for changed files, so reported events carry one
        for ev in evs:
            if ev["category"] == "system_bin" and ev["change"] != "deleted" and not ev["sha256"]:
                ev["sha256"] = _sha(ev["path"], ev["size"])
                cur[ev["path"]] = (*cur[ev["path"]][:4], ev["sha256"], cur[ev["path"]][5])
        self.state = cur
        if evs:
            self.emit(evs)
        return evs

    def _event(self, path: str, change: str, t: tuple) -> dict:
        cat, _, size, mode, sha, uid = t
        ev = {
            "ts_ms": int(time.time() * 1000),
            "kind": "file",
            "path": path,
            "change": change,
            "category": cat,
            "sha256": sha or "",
            "size": size,
            "mode": oct(mode & 0o7777),
            "uid": uid,
            "executable": bool(mode & 0o111),
        }
        if change != "deleted":
            ev.update(self._owner(path))
        return ev

    @staticmethod
    def _owner(path: str) -> dict:
        """Best effort: a process that has the file open right now (not on Windows)."""
        if sys.platform == "win32":
            return {}
        try:
            for p in psutil.process_iter(["pid", "name"]):
                try:
                    if path in open_files(p):
                        return {"by_pid": p.info["pid"], "by_name": p.info["name"]}
                except (psutil.Error, OSError):
                    continue
        except (psutil.Error, OSError):
            pass
        return {}
