"""Loader for lab recordings: JSONL of process HostEvents + ``label`` (0/1), optional ``host``."""

from __future__ import annotations

import json
from pathlib import Path


def load_lab(path: str | Path) -> list[dict]:
    """Return events (kind=process) with int ``label``; ``host`` defaults to ``lab:<file stem>``."""
    p = Path(path)
    out = []
    for line in p.read_text().splitlines():
        if not line.strip():
            continue
        ev = json.loads(line)
        if ev.get("kind", "process") != "process" or ev.get("label") not in (0, 1, True, False):
            continue
        ev["label"] = int(ev["label"])
        ev.setdefault("host", f"lab:{p.stem}")
        out.append(ev)
    return out
