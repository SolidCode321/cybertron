#!/usr/bin/env python3
"""Score a CyberTron scenario run: join attack_log.csv against the console's flows and alerts.

    python3 benchmark/score.py --attack-log RUN/attack_log.csv --out RUN \
        --console http://localhost:8080 --email E [--password P | env BENCH_PASSWORD] \
        --agent-id UUID [--from-db] [--grace 5]

Flows come from the API (GET /flows, newest 500 only - see README) or, with --from-db, straight
from the local console's Postgres (docker compose -f deploy/docker-compose.yml exec postgres psql).
Alerts come from the same source. Stdlib only; matplotlib (optional) adds two PNG charts.

A flow belongs to a scenario run if its endpoints are exactly the run's {attacker_ip, target_ip}
pair and it *started* inside [start - 2 s, end + grace]. An alert belongs to a run if its
src/dst are in that pair and it was created in [start - 2 s, end + alert_horizon]. Every run uses
its own source IP, so the long horizon cannot pick up another scenario's alerts; it is needed
because flows (and so alerts) can reach the console well after the attack ends.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import json
import os
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FLAGGED = {"malicious", "suspicious"}
TIERS = ("rules", "ml", "anomaly")

# Alert kinds we would consider the "right" category per scenario (informative only;
# `detected` is any alert on the scenario's IP pair during the run).
EXPECTED_KINDS = {
    "port_scan": {"port_scan", "network_sweep"},
    "service_scan": {"port_scan", "network_sweep"},
    "ssh_bruteforce": {"brute_force"},
    "syn_flood": {"dos", "ddos"},
    "http_flood": {"dos", "ddos", "web_attack"},
    "beaconing": {"botnet", "unusual_activity"},
    "exfiltration": {"unusual_activity", "botnet"},
    "dns_tunnel": {"unusual_activity", "botnet"},
}

DESCRIPTIONS = {
    "benign_web": "a family member browsing the home web server",
    "benign_ssh": "the owner logging in over SSH with the right password",
    "port_scan": "an nmap SYN scan of the top 1000 ports",
    "service_scan": "an nmap service/version scan of a few ports",
    "ssh_bruteforce": "a hydra password-guessing attack on SSH",
    "syn_flood": "an hping3 SYN flood against the web server",
    "http_flood": "an ApacheBench HTTP request flood",
    "beaconing": "a compromised device calling home to a C2 server every ~5 s",
    "exfiltration": "a compromised device uploading 20 MB to an outside server",
    "dns_tunnel": "data smuggled out in thousands of odd DNS queries (the 'novel' attack)",
}


# ------------------------------------------------------------------------------ helpers
def parse_ts(s: str) -> float:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


class Api:
    def __init__(self, base: str, email: str, password: str) -> None:
        self.base = base.rstrip("/") + "/api/v1"
        body = json.dumps({"email": email, "password": password}).encode()
        self.token = self._req("POST", "/auth/login", body, auth=False)["access_token"]

    def _req(self, method: str, path: str, body: bytes | None = None, auth: bool = True):
        # The console may be restarting (502/503 from Caddy): retry with backoff for ~1 min.
        for attempt in range(8):
            try:
                return self._req_once(method, path, body, auth)
            except urllib.error.HTTPError as exc:
                if (exc.code < 500 and exc.code != 429) or attempt == 7:
                    raise
                if exc.code == 429:
                    time.sleep(15)
                    continue
            except urllib.error.URLError:
                if attempt == 7:
                    raise
            time.sleep(min(2 ** attempt, 15))
        raise AssertionError("unreachable")

    def _req_once(self, method: str, path: str, body: bytes | None, auth: bool):
        req = urllib.request.Request(self.base + path, data=body, method=method)
        req.add_header("Accept", "application/json")
        if body is not None:
            req.add_header("Content-Type", "application/json")
        if auth:
            req.add_header("Authorization", f"Bearer {self.token}")
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read() or b"null")

    def get(self, path: str):
        return self._req("GET", path)


def fetch_api(api: Api, agent_id: str) -> tuple[list[dict], list[dict]]:
    flows = api.get(f"/flows?limit=500&agent_id={agent_id}")
    for f in flows:
        f["t"] = parse_ts(f["flow_start"])
    alerts = [a for a in api.get("/alerts?limit=500") if a.get("agent_id") == agent_id]
    for a in alerts:
        a["t"] = parse_ts(a["created_at"])
    if len(flows) >= 500:
        print(
            "WARNING: the API returns only the newest 500 flows (no time paging); flow-level "
            "percentages for early scenarios will be incomplete. Use --from-db on a local console.",
            file=sys.stderr,
        )
    return flows, alerts


def psql_csv(sql: str, compose_file: Path) -> list[dict]:
    cmd = [
        "docker", "compose", "-f", str(compose_file), "exec", "-T", "postgres",
        "sh", "-c", 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -q',
    ]
    copy = f"COPY ({sql}) TO STDOUT WITH CSV HEADER"
    out = subprocess.run(cmd, input=copy, capture_output=True, text=True, check=False)
    if out.returncode != 0:
        sys.exit(f"psql failed: {out.stderr.strip()}")
    return list(csv.DictReader(io.StringIO(out.stdout)))


def fetch_db(agent_id: str, compose_file: Path) -> tuple[list[dict], list[dict]]:
    import uuid

    aid = str(uuid.UUID(agent_id))  # validated: safe to inline
    flows = psql_csv(
        "SELECT id, extract(epoch FROM flow_start) AS t, "
        "extract(epoch FROM received_at - flow_end) AS export_lag, src_ip, src_port, dst_ip, dst_port, "
        "protocol, packets, bytes, verdict, confidence, tier, reason "
        f"FROM flows WHERE agent_id = '{aid}'",
        compose_file,
    )
    alerts = psql_csv(
        "SELECT id, extract(epoch FROM created_at) AS t, severity, verdict, confidence, tier, "
        "kind, reason, src_ip, dst_ip, dst_port, flow_id "
        f"FROM alerts WHERE agent_id = '{aid}'",
        compose_file,
    )
    for row in flows + alerts:
        row["t"] = float(row["t"])
        if row.get("export_lag"):
            row["export_lag"] = float(row["export_lag"])
        for k, v in list(row.items()):
            if v == "":
                row[k] = None
    return flows, alerts


# ------------------------------------------------------------------------------ scoring
def score_runs(
    runs: list[dict], flows: list[dict], alerts: list[dict], grace: float, alert_horizon: float
) -> list[dict]:
    results = []
    for run in runs:
        start, end = parse_ts(run["start_utc"]), parse_ts(run["end_utc"])
        pair = {run["attacker_ip"], run["target_ip"]}
        # Source IPs are unique per run, so the alert window need not stop at the next run:
        # flows can reach the console minutes late (nfstream export), and so can their alerts.
        alert_until = end + alert_horizon
        fl = [
            f for f in flows
            if {f["src_ip"], f["dst_ip"]} == pair and start - 2 <= f["t"] <= end + grace
        ]
        flagged = [f for f in fl if f["verdict"] in FLAGGED]
        by_tier = Counter(f["tier"] or "none" for f in flagged)
        al = sorted(
            (
                a for a in alerts
                if a.get("src_ip") in pair
                and (a.get("dst_ip") in pair or a.get("dst_ip") is None)
                and start - 2 <= a["t"] < alert_until
            ),
            key=lambda a: a["t"],
        )
        kinds = Counter(a.get("kind") or "unknown" for a in al)
        lags = sorted(f["export_lag"] for f in fl if f.get("export_lag") is not None)
        n = len(fl)
        is_attack = run["label"] == "attack"
        res = {
            "scenario": run["scenario"],
            "label": run["label"],
            "start_utc": run["start_utc"],
            "end_utc": run["end_utc"],
            "duration_s": round(end - start, 1),
            "attacker_ip": run["attacker_ip"],
            "target_ip": run["target_ip"],
            "flows": n,
            "flows_flagged": len(flagged),
            "pct_flagged": round(100.0 * len(flagged) / n, 1) if n else 0.0,
            **{f"pct_{t}": round(100.0 * by_tier.get(t, 0) / n, 1) if n else 0.0 for t in TIERS},
            **{f"flagged_{t}": by_tier.get(t, 0) for t in TIERS},
            "alerts": len(al),
            "alert_kinds": dict(kinds),
            "alert_severities": dict(Counter(a["severity"] for a in al)),
            "alert_tiers": dict(Counter(a["tier"] for a in al)),
            "detected": bool(al) if is_attack else None,
            "kind_match": (
                bool(set(kinds) & EXPECTED_KINDS.get(run["scenario"], set())) if is_attack else None
            ),
            "time_to_detect_s": round(al[0]["t"] - start, 1) if (al and is_attack) else None,
            "fp_flows": len(flagged) if not is_attack else None,
            "fp_alerts": len(al) if not is_attack else None,
            "first_alert_reason": al[0]["reason"] if al else None,
            # flow end -> stored by the console (nfstream idle timeout + export + shipping + worker)
            "export_lag_p50_s": round(lags[len(lags) // 2], 1) if lags else None,
            "export_lag_max_s": round(lags[-1], 1) if lags else None,
            "top_flow_reasons": dict(Counter((f["reason"] or "")[:60] for f in flagged).most_common(3)),
        }
        results.append(res)
    return results


def _median(vals):
    vals = [v for v in vals if v is not None]
    return round(statistics.median(vals), 1) if vals else None


def summarize(results: list[dict]) -> list[dict]:
    """One row per scenario (aggregated over repeats)."""
    out = []
    for name in dict.fromkeys(r["scenario"] for r in results):
        rs = [r for r in results if r["scenario"] == name]
        flows = sum(r["flows"] for r in rs)
        flagged = sum(r["flows_flagged"] for r in rs)
        ttds = [r["time_to_detect_s"] for r in rs if r["time_to_detect_s"] is not None]
        kinds: Counter = Counter()
        for r in rs:
            kinds.update(r["alert_kinds"])
        row = {
            "scenario": name,
            "label": rs[0]["label"],
            "runs": len(rs),
            "flows": flows,
            "pct_flagged": round(100.0 * flagged / flows, 1) if flows else 0.0,
            **{
                f"pct_{t}": round(100.0 * sum(r[f"flagged_{t}"] for r in rs) / flows, 1)
                if flows else 0.0
                for t in TIERS
            },
            "alerts": sum(r["alerts"] for r in rs),
            "alert_kinds": dict(kinds),
            "detected_runs": sum(1 for r in rs if r["detected"]) if rs[0]["label"] == "attack" else None,
            "median_ttd_s": round(statistics.median(ttds), 1) if ttds else None,
            "fp_flows": sum(r["fp_flows"] for r in rs) if rs[0]["label"] == "benign" else None,
            "fp_alerts": sum(r["fp_alerts"] for r in rs) if rs[0]["label"] == "benign" else None,
            "export_lag_p50_s": _median([r["export_lag_p50_s"] for r in rs]),
            "first_alert_reason": next((r["first_alert_reason"] for r in rs if r["first_alert_reason"]), None),
        }
        out.append(row)
    return out


def plain_english(s: dict) -> str:
    what = DESCRIPTIONS.get(s["scenario"], s["scenario"])
    tiers = ", ".join(
        f"{t} {s[f'pct_{t}']}%" for t in TIERS if s[f"pct_{t}"] > 0
    ) or "no tier"
    kinds = ", ".join(f"{k} x{v}" for k, v in s["alert_kinds"].items())
    if s["label"] == "benign":
        if s["fp_alerts"] == 0 and s["fp_flows"] == 0:
            return f"Simulated {what}. No false alarms: none of {s['flows']} flows was flagged."
        return (
            f"Simulated {what}. **False positives**: {s['fp_flows']} of {s['flows']} flows flagged "
            f"({tiers}), {s['fp_alerts']} alert(s) ({kinds or '-'})."
        )
    if s["detected_runs"]:
        ttd = f" first alert {s['median_ttd_s']} s after the attack started" if s["median_ttd_s"] is not None else ""
        reason = f' Reason given: "{s["first_alert_reason"]}".' if s["first_alert_reason"] else ""
        return (
            f"Simulated {what}. **Detected** in {s['detected_runs']}/{s['runs']} run(s);{ttd}. "
            f"{s['alerts']} alert(s) ({kinds}); {s['pct_flagged']}% of {s['flows']} flows flagged "
            f"({tiers}).{reason}"
        )
    if s["pct_flagged"] > 0:
        return (
            f"Simulated {what}. **Missed** (no alert), although {s['pct_flagged']}% of "
            f"{s['flows']} flows were flagged ({tiers}) - de-duplication or alert rules held them back."
        )
    return (
        f"Simulated {what}. **Missed**: no alert and none of {s['flows']} flows flagged - the "
        "detector saw this traffic as normal."
    )


def fmt(v) -> str:
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "yes" if v else "no"
    return str(v)


def write_markdown(path: Path, summary: list[dict], meta: dict, results: list[dict]) -> None:
    attacks = [s for s in summary if s["label"] == "attack"]
    benign = [s for s in summary if s["label"] == "benign"]
    det = sum(1 for s in attacks if s["detected_runs"])
    benign_flows = sum(s["flows"] for s in benign)
    benign_fp = sum(s["fp_flows"] or 0 for s in benign)
    lines = [
        "# CyberTron scenario benchmark",
        "",
        f"- Run: {meta['run_started']} -> {meta['run_ended']} (UTC), console `{meta['console']}`, "
        f"flow source `{meta['source']}`",
        f"- Model: {meta.get('model') or 'rules only'}",
        f"- Detected **{det}/{len(attacks)}** attack scenarios; benign false-positive flow rate "
        f"**{(100.0 * benign_fp / benign_flows) if benign_flows else 0:.1f}%** "
        f"({benign_fp}/{benign_flows}), benign alerts: "
        f"**{sum(s['fp_alerts'] or 0 for s in benign)}**.",
        f"- Flows outside any scenario window/IP pair (warm-up, clock ticker, IPv6 chatter): {meta['background_flows']} "
        f"({meta['background_flagged']} flagged).",
        "",
        "| Scenario | Type | Detected | Flows | % flagged | rules / ml / anomaly % | Alerts (kinds) | Time to detect | FP flows / alerts | Export lag p50 |",
        "|---|---|---|---:|---:|---|---|---:|---|---:|",
    ]
    for s in summary:
        detected = (
            f"{'yes' if s['detected_runs'] else 'no'} ({s['detected_runs']}/{s['runs']})"
            if s["label"] == "attack" else "n/a"
        )
        kinds = ", ".join(f"{k} x{v}" for k, v in s["alert_kinds"].items()) or "-"
        ttd = f"{s['median_ttd_s']} s" if s["median_ttd_s"] is not None else "-"
        fp = f"{s['fp_flows']} / {s['fp_alerts']}" if s["label"] == "benign" else "-"
        lines.append(
            f"| {s['scenario']} | {s['label']} | {detected} | {s['flows']} | {s['pct_flagged']} | "
            f"{s['pct_rules']} / {s['pct_ml']} / {s['pct_anomaly']} | {s['alerts']} ({kinds}) | {ttd} | {fp} | "
            f"{fmt(s['export_lag_p50_s'])} s |"
        )
    lines += ["", "## What happened, scenario by scenario", ""]
    lines += [f"- **{s['scenario']}**: {plain_english(s)}" for s in summary]
    lines += [
        "",
        "## How to read this",
        "",
        "- *Detected* = at least one console alert on the scenario's IP pair, raised during or after the "
        "scenario (up to the alert horizon). Each scenario uses its own source IP, so alerts cannot be "
        "mis-attributed and alert de-duplication cannot carry over between scenarios.",
        "- *% flagged* = share of the scenario's flows the engine scored `suspicious` or `malicious`, "
        "split by the tier that decided (Tier 1 rules, Tier 2 ML classifier, Tier 3 anomaly).",
        "- *Time to detect* = first alert `created_at` minus the scenario start. It includes the agent's "
        "15 s nfstream idle timeout before a flow is exported, so ~20 s is the practical floor.",
        "- *Export lag* = flow end -> row stored by the console (nfstream 15 s idle timeout + export + "
        "shipping + scoring); only available with `--from-db`.",
        "- Per-run rows: `results.csv` / `results.json`. Attack windows: `attack_log.csv`.",
    ]
    if any(r["flows"] == 0 for r in results):
        lines.append(
            "- A scenario with 0 flows means no matching flow reached the console (capture or "
            "API-limit issue), not a clean result."
        )
    path.write_text("\n".join(lines) + "\n")


def write_charts(out: Path, summary: list[dict]) -> list[str]:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not available - skipping charts", file=sys.stderr)
        return []
    surface, ink, muted, grid = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
    colors = {"rules": "#2a78d6", "ml": "#eb6834", "anomaly": "#1baf7a"}
    plt.rcParams.update({
        "font.size": 10, "axes.edgecolor": grid, "axes.labelcolor": muted, "xtick.color": muted,
        "ytick.color": ink, "axes.spines.top": False, "axes.spines.right": False,
        "figure.facecolor": surface, "axes.facecolor": surface,
    })
    made = []
    names = [s["scenario"] + (" (benign)" if s["label"] == "benign" else "") for s in summary][::-1]
    rows = summary[::-1]

    fig, ax = plt.subplots(figsize=(8, 0.42 * len(rows) + 1.4))
    left = [0.0] * len(rows)
    for t in TIERS:
        vals = [r[f"pct_{t}"] for r in rows]
        ax.barh(names, vals, left=left, color=colors[t], label={"rules": "Tier 1 rules",
                "ml": "Tier 2 ML", "anomaly": "Tier 3 anomaly"}[t], height=0.6,
                edgecolor=surface, linewidth=2)
        left = [a + b for a, b in zip(left, vals)]
    for y, (total, r) in enumerate(zip(left, rows)):
        ax.text(total + 1, y, f"{total:.0f}%  ({r['flows']} flows)", va="center", color=muted, fontsize=9)
    ax.set_xlim(0, 125)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.set_xlabel("% of the scenario's flows flagged suspicious/malicious")
    ax.xaxis.grid(True, color=grid, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.legend(loc="lower right", frameon=False, ncol=3, bbox_to_anchor=(1, 1.0))
    ax.set_title("Flows flagged per scenario, by deciding tier", loc="left", color=ink, pad=22)
    fig.tight_layout()
    fig.savefig(out / "detection_by_scenario.png", dpi=150)
    plt.close(fig)
    made.append("detection_by_scenario.png")

    attacks = [s for s in summary if s["label"] == "attack"][::-1]
    fig, ax = plt.subplots(figsize=(8, 0.42 * len(attacks) + 1.4))
    vals = [s["median_ttd_s"] or 0 for s in attacks]
    ax.barh([s["scenario"] for s in attacks], vals, color="#2a78d6", height=0.6)
    xmax = max(vals + [30])
    for y, s in enumerate(attacks):
        label = f"{s['median_ttd_s']:.0f} s" if s["median_ttd_s"] is not None else "not detected"
        ax.text((s["median_ttd_s"] or 0) + xmax * 0.01, y, label, va="center", color=muted, fontsize=9)
    ax.set_xlim(0, xmax * 1.25)
    ax.set_xlabel("seconds from attack start to first alert (median over runs)")
    ax.xaxis.grid(True, color=grid, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_title("Time to detect", loc="left", color=ink)
    fig.tight_layout()
    fig.savefig(out / "time_to_detect.png", dpi=150)
    plt.close(fig)
    made.append("time_to_detect.png")
    return made


# ------------------------------------------------------------------------------ main
def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--attack-log", required=True, type=Path)
    p.add_argument("--out", type=Path, help="output dir (default: the attack log's dir)")
    p.add_argument("--console", default="http://localhost:8080")
    p.add_argument("--email", required=True)
    p.add_argument("--password", default=os.environ.get("BENCH_PASSWORD"))
    p.add_argument("--agent-id", required=True)
    p.add_argument("--from-db", action="store_true", help="read flows/alerts from the local Postgres")
    p.add_argument("--compose-file", type=Path, default=REPO_ROOT / "deploy" / "docker-compose.yml")
    p.add_argument("--grace", type=float, default=5.0, help="seconds after a run's end still counted")
    p.add_argument("--alert-horizon", type=float, default=900.0,
                   help="alerts on a run's IP pair count until this many seconds after its end")
    a = p.parse_args()
    if not a.password:
        p.error("--password or BENCH_PASSWORD is required")
    out = a.out or a.attack_log.parent
    out.mkdir(parents=True, exist_ok=True)

    with a.attack_log.open(newline="") as fh:
        runs = list(csv.DictReader(fh))
    if not runs:
        sys.exit("attack log is empty")

    api = Api(a.console, a.email, a.password)
    try:
        model = api.get("/model")
        model_desc = (
            f"{model.get('classifier')} {model.get('model_version')} (thresholds {model.get('thresholds')})"
            if model.get("loaded") else None
        )
    except urllib.error.URLError:
        model_desc = None
    flows, alerts = fetch_db(a.agent_id, a.compose_file) if a.from_db else fetch_api(api, a.agent_id)

    results = score_runs(runs, flows, alerts, a.grace, a.alert_horizon)
    summary = summarize(results)

    in_any = set()
    for r, run in zip(results, runs):
        pair = {run["attacker_ip"], run["target_ip"]}
        s, e = parse_ts(run["start_utc"]) - 2, parse_ts(run["end_utc"]) + a.grace
        in_any.update(id(f) for f in flows if {f["src_ip"], f["dst_ip"]} == pair and s <= f["t"] <= e)
    background = [f for f in flows if id(f) not in in_any]
    meta = {
        "console": a.console,
        "source": "postgres" if a.from_db else "api (newest 500 flows)",
        "agent_id": a.agent_id,
        "model": model_desc,
        "run_started": runs[0]["start_utc"],
        "run_ended": runs[-1]["end_utc"],
        "total_flows": len(flows),
        "total_alerts": len(alerts),
        "background_flows": len(background),
        "background_flagged": sum(1 for f in background if f["verdict"] in FLAGGED),
        "scored_at": iso(dt.datetime.now(dt.timezone.utc).timestamp()),
    }

    cols = [k for k in results[0] if k not in ("top_flow_reasons",)]
    with (out / "results.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in results:
            w.writerow({k: json.dumps(v) if isinstance(v, dict) else v for k, v in r.items()})
    (out / "results.json").write_text(
        json.dumps({"meta": meta, "summary": summary, "runs": results}, indent=2) + "\n"
    )
    write_markdown(out / "RESULTS.md", summary, meta, results)
    charts = write_charts(out, summary)

    print(f"\n{'scenario':16} {'type':7} {'det':>4} {'flows':>6} {'%flag':>6} {'alerts':>6} {'ttd_s':>6}")
    for s in summary:
        det = "-" if s["label"] == "benign" else f"{s['detected_runs']}/{s['runs']}"
        print(f"{s['scenario']:16} {s['label']:7} {det:>4} {s['flows']:>6} {s['pct_flagged']:>6} "
              f"{s['alerts']:>6} {fmt(s['median_ttd_s']):>6}")
    print(f"\nwrote {out}/results.csv, results.json, RESULTS.md" + (f", {', '.join(charts)}" if charts else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
