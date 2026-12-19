#!/usr/bin/env python3
"""Score a host-scenario run and export labelled lab events for training.

    python3 benchmark/score_host.py --log RUN/host_attack_log.csv --alerts alerts.jsonl \
        [--events events.jsonl --lab-out lab.jsonl] [--horizon 120] --out RUN

alerts.jsonl / events.jsonl: one JSON object per line, exported from the console DB for ONE agent:
  alerts: {"created_ms", "kind", "tier", "severity", "reason"}   (host_* kinds only are scored)
  events: {"ts_ms", "kind", ...HostEvent fields}
(see benchmark/README.md "Host scenarios" for the psql export one-liner).

An attack run is detected if a host alert was created in [start-2 s, end+horizon]; correctly named if
one of them has the expected kind. A benign run is a false positive if any host alert at medium or
higher severity lands in its window. Lab labels: a process event whose name or parent_chain has an
atk-* scenario executable is 1, ben-* is 0, anything else is not exported.
Stdlib only.
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

SEV = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _jsonl(path: str | None) -> list[dict]:
    if not path:
        return []
    return [json.loads(x) for x in Path(path).read_text().splitlines() if x.strip()]


def score(runs: list[dict], alerts: list[dict], horizon_ms: int) -> list[dict]:
    rows = []
    for r in runs:
        lo, hi = int(r["start_ms"]) - 2000, int(r["end_ms"]) + horizon_ms
        hit = [a for a in alerts if lo <= int(a["created_ms"]) <= hi]
        attack = r["label"] == "1"
        if not attack:
            hit = [a for a in hit if SEV.get(a.get("severity", "low"), 0) >= 1]
        rows.append({
            "scenario": r["scenario"], "repeat": r["repeat"], "attack": attack,
            "alerted": bool(hit), "named": bool(hit) if r["expected"] == "any" else any(a["kind"] == r["expected"] for a in hit),
            "kinds": sorted({a["kind"] for a in hit}),
        })
    return rows


def label_events(events: list[dict], runs: list[dict] | None = None) -> list[dict]:
    """atk-* chain -> 1, ben-* chain -> 0; with runs, unmarked events outside every attack window
    (+-60 s) are the device's own background activity -> 0."""
    attack = [(int(r["start_ms"]) - 60000, int(r["end_ms"]) + 60000) for r in runs or [] if r["label"] == "1"]
    out = []
    for e in events:
        if e.get("kind") != "process":
            continue
        names = [e.get("name") or ""] + list(e.get("parent_chain") or [])
        if any(n.startswith("atk-") for n in names):
            out.append({**e, "label": 1})
        elif any(n.startswith("ben-") for n in names):
            out.append({**e, "label": 0})
        elif runs is not None and not any(lo <= int(e.get("ts_ms", 0)) <= hi for lo, hi in attack):
            out.append({**e, "label": 0, "background": True})
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--events")
    ap.add_argument("--lab-out")
    ap.add_argument("--horizon", type=int, default=45)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    runs = list(csv.DictReader(open(a.log)))
    alerts = [x for x in _jsonl(a.alerts) if str(x.get("kind", "")).startswith("host_")]
    rows = score(runs, alerts, a.horizon * 1000)
    atk = [r for r in rows if r["attack"]]
    ben = [r for r in rows if not r["attack"]]
    lines = ["| scenario | repeat | attack | alerted | named | alert kinds |", "|---|---|---|---|---|---|"]
    lines += [f"| {r['scenario']} | {r['repeat']} | {r['attack']} | {r['alerted']} | {r['named']} | "
              f"{', '.join(r['kinds'])} |" for r in rows]
    det = sum(r["alerted"] for r in atk)
    named = sum(r["named"] for r in atk)
    fp = sum(r["alerted"] for r in ben)
    lines += ["", f"Detected {det}/{len(atk)} attack runs ({named} with the expected kind); "
              f"false positives on {fp}/{len(ben)} benign runs."]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "host_score.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines[-1:]))
    if a.events and a.lab_out:
        lab = label_events(_jsonl(a.events), runs)
        Path(a.lab_out).write_text("".join(json.dumps(e) + "\n" for e in lab))
        print(f"lab events: {len(lab)} ({sum(e['label'] for e in lab)} attack)")


if __name__ == "__main__":
    main()
