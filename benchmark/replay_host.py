#!/usr/bin/env python3
"""Replay exported host events through HostDetector offline; write alerts.jsonl for score_host.py.

    python3 benchmark/replay_host.py --events events.jsonl --out alerts.jsonl
Tier 3 (per-device baseline) is skipped: a stub session keeps it in its learning window.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "console"))
from app.detection.host import HostDetector  # noqa: E402


class _Stub:
    def scalars(self, *_a, **_k):
        return []

    def scalar(self, *_a, **_k):
        return None

    def add(self, *_a, **_k):
        pass


def replay(events: list[dict], batch: int = 50) -> list[dict]:
    det = HostDetector(None, learning_hours=10**6)
    uid, aid, out = uuid.uuid4(), uuid.uuid4(), []
    events = sorted(events, key=lambda e: e["ts_ms"])
    for i in range(0, len(events), batch):
        chunk = events[i : i + batch]
        now = datetime.fromtimestamp(chunk[-1]["ts_ms"] / 1000, UTC)
        for e, v in zip(chunk, det.score_batch(_Stub(), uid, aid, chunk, now), strict=True):
            if v is not None:
                out.append(
                    {
                        "created_ms": e["ts_ms"],
                        "kind": v.kind,
                        "tier": v.tier,
                        "severity": v.severity,
                        "reason": v.reason,
                    }
                )
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    ev = [json.loads(x) for x in Path(a.events).read_text().splitlines() if x.strip()]
    alerts = replay(ev)
    Path(a.out).write_text("".join(json.dumps(x) + "\n" for x in alerts))
    print(f"{len(ev)} events -> {len(alerts)} alerts")


if __name__ == "__main__":
    main()
