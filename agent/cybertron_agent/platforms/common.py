"""Helpers shared by the macOS and Windows platform modules."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import tempfile
import time


def run(
    cmd: list[str], stdin: str | None = None, timeout: float = 15
) -> subprocess.CompletedProcess:
    """Run a command (argument list, never a shell string); never raises on exit status."""
    return subprocess.run(
        cmd, input=stdin, capture_output=True, text=True, timeout=timeout, check=False
    )


class BlockLedger:
    """{ip: expires_epoch} in a JSON file: pf tables and Windows Firewall rules have no TTL, so
    the agent removes expired blocks itself (also after a restart)."""

    def __init__(self, path: str) -> None:
        self.path = path

    def load(self) -> dict[str, float]:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            return {str(k): float(v) for k, v in data.items()} if isinstance(data, dict) else {}
        except (OSError, ValueError, TypeError):
            return {}

    def _save(self, data: dict[str, float]) -> None:
        d = os.path.dirname(self.path)
        os.makedirs(d, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".blocks.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def add(self, ip: str, ttl_s: int) -> None:
        data = self.load()
        data[ip] = time.time() + ttl_s
        self._save(data)

    def remove(self, ip: str) -> bool:
        """Forget ip; returns True if no blocks are left."""
        data = self.load()
        data.pop(ip, None)
        self._save(data)
        return not data

    def expired(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        return [ip for ip, exp in self.load().items() if exp <= now]
