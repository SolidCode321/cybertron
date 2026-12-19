#!/usr/bin/env python3
"""Replay labelled host-scenario incidents through L1 triage and report the safety numbers.

    python3 benchmark/triage_eval.py --run LOG ALERTS [--run ...] [--model DIR | --prior-only]
        [--out FILE.md]

--model DIR (triage_model.joblib + triage_card.json) should be evaluated on rounds NOT used for
training. Incidents are built like cybertron_ml.train_triage (one per scenario run window).
Policy: p <= auto_close_benign -> auto-closed, p >= escalate -> escalated, else left open.
Needs the ml/ package on the path (pip install -e ml).
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

from cybertron_ml.train_triage import build_incidents
from cybertron_ml.triage_features import PRIOR_CLOSE, PRIOR_ESCALATE, triage_prior, triage_vector


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(c - h, 0.0), min(c + h, 1.0)


def evaluate(items: list[dict], score, close: float, esc: float) -> dict:
    res = {"attack": [0, 0, 0], "benign": [0, 0, 0]}  # n, escalated, auto_closed
    for it in items:
        r = res["attack" if it["label"] else "benign"]
        p = score(it["incident"])
        r[0] += 1
        r[1] += p >= esc
        r[2] += p <= close
    return res


def report(res: dict, quiet: int, mode: str) -> str:
    def row(name, k, n):
        lo, hi = wilson(k, n)
        return (
            f"| {name} | {k}/{n} | {k / n:.1%} | {lo:.1%} - {hi:.1%} |"
            if n
            else f"| {name} | 0/0 | - | - |"
        )

    a, b = res["attack"], res["benign"]
    return "\n".join([
        f"# Triage evaluation ({mode})", "",
        "| metric | count | rate | 95% Wilson CI |", "|---|---|---|---|",
        row("attack incidents escalated (recall)", a[1], a[0]),
        row("attacks wrongly auto-closed (must be 0)", a[2], a[0]),
        row("benign incidents auto-closed", b[2], b[0]),
        row("benign incidents escalated (false escalation)", b[1], b[0]), "",
        f"{quiet} scenario runs produced no alert, hence no incident (not counted above).", "",
    ])  # fmt: skip


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", nargs=2, action="append", metavar=("LOG", "ALERTS"), required=True)
    ap.add_argument("--model")
    ap.add_argument("--prior-only", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    items, quiet = [], 0
    for n, (log, al) in enumerate(a.run):
        its, q = build_incidents(log, al, f"r{n + 1}:")
        items, quiet = items + its, quiet + q
    if a.model and not a.prior_only:
        import joblib  # noqa: PLC0415

        card = json.loads((Path(a.model) / "triage_card.json").read_text())
        m = joblib.load(Path(a.model) / "triage_model.joblib")
        th = card["thresholds"]
        close, esc = th["auto_close_benign"], th["escalate"]

        def score(inc):
            return float(m.predict_proba([triage_vector(inc)])[0, 1])

        mode = f"model {card['model']}"
    else:
        close, esc, score, mode = PRIOR_CLOSE, PRIOR_ESCALATE, triage_prior, "prior only"
    md = report(evaluate(items, score, close, esc), quiet, mode)
    print(md)
    if a.out:
        Path(a.out).write_text(md)


if __name__ == "__main__":
    main()
