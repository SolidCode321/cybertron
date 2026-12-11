#!/usr/bin/env python3
"""Build ADAPTIVITY.md + charts from an adaptivity_demo.sh run.

    python3 benchmark/adaptivity_report.py --out benchmark/results/adaptivity-<ts>

Reads <out>/phase_a/results.json, <out>/phase_b/results.json (written by score.py) and
<out>/adaptivity_steps.json (feedback + learning evidence written by adaptivity_demo.sh).
Stdlib only; matplotlib (optional) adds adaptivity_detection.png and adaptivity_false_alarms.png.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

C2_IP = "100.66.0.99"
C2_SCENARIOS = {"beaconing", "exfiltration", "dns_tunnel"}
DEVICE_REASON = "Unusual for this device"


def load(out: Path) -> tuple[dict, dict, dict]:
    a = json.loads((out / "phase_a" / "results.json").read_text())
    b = json.loads((out / "phase_b" / "results.json").read_text())
    steps_p = out / "adaptivity_steps.json"
    steps = json.loads(steps_p.read_text()) if steps_p.exists() else {}
    return a, b, steps


def by_name(res: dict) -> dict[str, dict]:
    return {s["scenario"]: s for s in res["summary"]}


def reasons(res: dict, scenario: str) -> Counter:
    c: Counter = Counter()
    for r in res["runs"]:
        if r["scenario"] == scenario:
            c.update(r.get("top_flow_reasons") or {})
    return c


def device_flagged(res: dict, scenario: str) -> int:
    return sum(v for k, v in reasons(res, scenario).items() if k.startswith(DEVICE_REASON))


def cell(s: dict | None) -> str:
    if s is None:
        return "- | - | -"
    if s["label"] == "attack":
        det = f"{'yes' if s['detected_runs'] else 'no'}"
    else:
        det = "n/a (benign)"
    kinds = ", ".join(f"{k} x{v}" for k, v in s["alert_kinds"].items())
    return f"{det} | {s['pct_flagged']}% of {s['flows']} | {s['alerts']}" + (f" ({kinds})" if kinds else "")


def tiers(s: dict) -> str:
    return ", ".join(f"{t} {s[f'pct_{t}']}%" for t in ("rules", "ml", "anomaly") if s[f"pct_{t}"] > 0) or "none"


def explain(name: str, a: dict, b: dict, ra: dict, rb: dict, rule_value: str) -> str:
    da, db = a["pct_flagged"], b["pct_flagged"]
    delta = f"{da}% -> {db}% of flows flagged"
    if name in C2_SCENARIOS:
        if b["pct_rules"] > 0:
            src = "the same exfiltration traffic the user confirmed" if name == "exfiltration" else (
                "a *different* attack that happens to talk to the same C2 server")
            return (
                f"{delta}. Now caught by Tier 1: the deny rule `dst_ip={rule_value}` the user created "
                f"from phase A's exfiltration alert ({b['pct_rules']}% decided by rules). This is "
                f"{src}. It is learning from feedback, but rule-based: anything sent to that address "
                "is flagged, whatever it looks like; the ML/anomaly models did not get smarter."
            )
        return f"{delta}. The promoted C2 rule did not fire here (tiers after: {tiers(b)}) - unexpected, check the flows."
    if name == "ssh_bruteforce":
        if db > da or b["alerts"] > a["alerts"]:
            return (
                f"{delta}; alerts {a['alerts']} -> {b['alerts']}. No feedback was given for this attack: "
                f"the change comes from Tier 3 judging the flows against this device's learned baseline "
                f"(tiers after: {tiers(b)}). Hydra's many short failed-login SSH connections do not look like "
                "this device's normal SSH sessions, so they fall below its threshold. It is reported as "
                "'unusual activity', not named as a brute force."
            )
        return (
            f"{delta}; alerts {a['alerts']} -> {b['alerts']} (no improvement). No feedback was given for "
            f"this attack and the device baseline did not flag it either (tiers after: {tiers(b)})."
        )
    if name == "benign_web":
        dev = device_flagged(rb, name)
        if db < da:
            why = (
                "fewer false alarms: Tier 3 now compares this device's traffic against its own learned "
                "baseline (normal browsing of its web server) instead of the global CIC-IDS2017 model"
            )
        elif db == da:
            why = "no change in false alarms"
        else:
            why = "more false alarms after learning"
        extra = f" {dev} flagged flow(s) carry the device-baseline reason." if dev else ""
        return f"{delta}; FP alerts {a['alerts']} -> {b['alerts']}: {why}.{extra}"
    return f"{delta} (tiers after: {tiers(b)})."


def write_md(out: Path, a_res: dict, b_res: dict, steps: dict) -> None:
    A, B = by_name(a_res), by_name(b_res)
    names = list(A)
    promote = steps.get("feedback_promote", {})
    rule = (promote.get("response") or {}).get("rule", {})
    alert = steps.get("feedback_alert", {})
    train = steps.get("baseline_training", {})
    after_tr = steps.get("baseline_after_training", {})
    before_tr = steps.get("baseline_after_phase_a", {})
    learn = steps.get("learning", {})
    meta = steps.get("meta", {})
    rule_value = rule.get("value", C2_IP)

    def benign_rate(summary: dict) -> tuple[int, int, int]:
        bs = [s for s in summary.values() if s["label"] == "benign"]
        return (sum(s["fp_flows"] or 0 for s in bs), sum(s["flows"] for s in bs),
                sum(s["fp_alerts"] or 0 for s in bs))

    fa, na, aa = benign_rate(A)
    fb, nb, ab = benign_rate(B)
    det_a = sum(1 for s in A.values() if s["label"] == "attack" and s["detected_runs"])
    det_b = sum(1 for s in B.values() if s["label"] == "attack" and s["detected_runs"])
    n_att = sum(1 for s in A.values() if s["label"] == "attack")
    trained = (train.get("trained_this_call") or [{}])[0]

    L = [
        "# CyberTron adaptivity demo - before vs after",
        "",
        f"- Console `{meta.get('console')}`, one victim agent `{meta.get('agent_id')}` for both phases, "
        f"{meta.get('started')} -> {meta.get('ended')} (UTC).",
        f"- Model: {a_res['meta'].get('model') or 'rules only'}",
        f"- **Attacks detected: {det_a}/{n_att} before -> {det_b}/{n_att} after.**",
        f"- **Benign flows flagged (false positives): {fa}/{na} "
        f"({100.0 * fa / na if na else 0:.1f}%) before -> {fb}/{nb} ({100.0 * fb / nb if nb else 0:.1f}%) after;** "
        f"benign alerts {aa} -> {ab}.",
        "",
        "## What CyberTron was taught between the two phases",
        "",
        "1. **User feedback -> rule promotion.** Acting as the user on phase A's alert "
        f"`{alert.get('id')}` ({alert.get('kind')}, {alert.get('src_ip')} -> {alert.get('dst_ip')}, "
        f"\"{alert.get('reason')}\"), the demo clicked *Always warn me about this computer*: "
        f"`{promote.get('request')}` with `{json.dumps(promote.get('body'))}`. "
        f"Result: rule `{rule.get('action')} {rule.get('field')}={rule.get('value')}` "
        f"(source `{rule.get('source')}`, all devices), reason \"{rule.get('reason')}\".",
        "2. **Per-device baseline learning.** The victim ran normal household traffic (web browsing + SSH "
        f"logins from 10.77.0.20) for {learn.get('seconds')} s in {learn.get('rounds')} rounds, until it had "
        f"{train.get('eligible_flows_now')} eligible flows (minimum {train.get('min_flows')}). Eligible = not "
        "flagged by Tier 1/2, so the lab's 1/s clock ticker and the phase-A traffic count too. The demo then ran "
        f"`{train.get('called')}` in the worker container. The worker runs this same cycle by itself every "
        "15 min; calling it directly only shortens the wait"
        + (" (it had already trained this device on its own during phase A, so the demo retrained it with "
           "`train_agent` to include the learning traffic)" if train.get("forced_retrain_via_train_agent") else "")
        + f". Trained on {trained.get('n_train')} flows, threshold {trained.get('threshold')} "
        f"(~{100 * (train.get('baseline_fpr') or 0):.0f}% of the device's own normal flows fall below it), "
        f"model version {trained.get('version')}.",
        f"   - `GET /agents` baseline after phase A: `{json.dumps(before_tr)}`",
        f"   - `GET /agents` baseline after training: `{json.dumps(after_tr)}`",
        "   - The demo then waited 75 s (worker baseline cache 60 s, rule cache 30 s) before phase B.",
        "",
        "## Before vs after",
        "",
        "| Scenario | Before: detected | Before: % flagged | Before: alerts | After: detected | After: % flagged | "
        "After: alerts | What changed and why |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for n in names:
        a, b = A[n], B.get(n)
        why = explain(n, a, b, a_res, b_res, rule_value) if b else "not run in phase B"
        L.append(f"| {n}{' (x2)' if a['runs'] > 1 else ''} | {cell(a)} | {cell(b)} | {why} |")
    L += [
        "",
        "Deciding tier per scenario (share of flows; rules / ml / anomaly):",
        "",
    ]
    for n in names:
        a, b = A[n], B.get(n) or {}
        L.append(
            f"- **{n}**: before {a['pct_rules']} / {a['pct_ml']} / {a['pct_anomaly']}%, "
            f"after {b.get('pct_rules')} / {b.get('pct_ml')} / {b.get('pct_anomaly')}%. "
            f"Top reasons after: {dict(reasons(b_res, n).most_common(2)) or '-'}"
        )
    newly = [n for n in names if n in C2_SCENARIOS and n in B and not A[n]["detected_runs"]
             and B[n]["detected_runs"]]
    newly_txt = (
        f"it is why {' and '.join(newly)} - missed by the models in phase A - {'are' if len(newly) > 1 else 'is'} now caught"
        if newly else "it applies to every C2 scenario above"
    )
    L += [
        "",
        "## Honest reading",
        "",
        f"- The C2 rule catches *any* traffic to {rule_value}. That is the intended effect of the "
        "feedback loop (the user confirmed the C2 once; every device is now warned about it), and "
        f"{newly_txt}. But it is a rule, not a smarter model: the same attack against a new C2 address "
        "would be judged exactly as in phase A.",
        "- `ssh_bruteforce` got no feedback, so any change there comes from the device baseline alone, "
        "not from a rule. Its phase-A flows were not flagged, so they were *eligible* training data: the "
        "baseline learned from the attack it missed (here only a handful of flows among the training "
        "set, so the effect was small). A long undetected attack could teach the device that it is "
        "\"normal\" (baseline poisoning). Detection by the baseline only says 'unusual for this device'; "
        "it does not name the attack.",
        "- The false-positive change comes from Tier 3 switching from the global anomaly model to this "
        "device's baseline. The benign traffic is synthetic and similar to the learning traffic, so the "
        "drop is a best case; a real home has far more varied traffic.",
        "- One run per phase (benign_web twice). Flow counts are small (tens of flows per scenario), so a "
        "few flows move a percentage by several points.",
        "- Scored with `benchmark/score.py` unchanged: per-scenario unique source IPs, flows in "
        "[start-2 s, end+5 s], alerts up to 900 s after a run. Per-run rows: `before.csv`, `after.csv`; "
        "full scorer output under `phase_a/` and `phase_b/`; step evidence in `adaptivity_steps.json`.",
    ]
    (out / "ADAPTIVITY.md").write_text("\n".join(L) + "\n")


def write_charts(out: Path, a_res: dict, b_res: dict) -> list[str]:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not available - skipping charts", file=sys.stderr)
        return []
    surface, ink, muted, grid = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
    c_before, c_after = "#a3a29c", "#2a78d6"
    plt.rcParams.update({
        "font.size": 10, "axes.edgecolor": grid, "axes.labelcolor": muted, "xtick.color": ink,
        "ytick.color": muted, "axes.spines.top": False, "axes.spines.right": False,
        "figure.facecolor": surface, "axes.facecolor": surface,
    })
    A, B = by_name(a_res), by_name(b_res)
    made = []

    def grouped(names, title, ylabel, fname, xlabels):
        fig, ax = plt.subplots(figsize=(max(7.5, 1.5 * len(names) + 2), 4.2))
        w = 0.36
        xs = range(len(names))
        for off, res, color, lab in ((-w / 2, A, c_before, "Before (phase A)"),
                                     (w / 2, B, c_after, "After feedback + learning (phase B)")):
            vals = [res[n]["pct_flagged"] if n in res else 0 for n in names]
            ax.bar([x + off for x in xs], vals, width=w - 0.03, color=color, label=lab,
                   edgecolor=surface, linewidth=1)
            for x, v in zip(xs, vals):
                ax.text(x + off, v + 1.5, f"{v:.0f}%", ha="center", va="bottom", color=muted, fontsize=8.5)
        ax.set_xticks(list(xs))
        ax.set_xlim(-0.9, len(names) - 0.1)
        ax.set_xticklabels(xlabels)
        ax.set_ylim(0, 115)
        ax.set_yticks([0, 25, 50, 75, 100])
        ax.set_ylabel(ylabel)
        ax.yaxis.grid(True, color=grid, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.legend(loc="upper left", frameon=False, ncol=2, bbox_to_anchor=(0, 1.08))
        ax.set_title(title, loc="left", color=ink, pad=26)
        fig.tight_layout()
        fig.savefig(out / fname, dpi=150)
        plt.close(fig)
        made.append(fname)

    attacks = [n for n in A if A[n]["label"] == "attack"]
    grouped(attacks, "Attack flows flagged, before vs after CyberTron adapts",
            "% of the scenario's flows flagged", "adaptivity_detection.png", attacks)
    benign = [n for n in A if A[n]["label"] == "benign"]
    grouped(benign, "False alarms on normal traffic, before vs after",
            "% of benign flows flagged (lower is better)", "adaptivity_false_alarms.png",
            [f"{n}\n({A[n]['flows']} -> {B[n]['flows'] if n in B else 0} flows)" for n in benign])
    return made


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    a_res, b_res, steps = load(a.out)
    write_md(a.out, a_res, b_res, steps)
    charts = write_charts(a.out, a_res, b_res)
    print(f"wrote {a.out}/ADAPTIVITY.md" + (f", {', '.join(charts)}" if charts else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
