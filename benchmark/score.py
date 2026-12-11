#!/usr/bin/env python3
"""Score a CyberTron scenario run: join attack_log.csv against the console's flows and alerts.

    python3 benchmark/score.py --attack-log RUN/attack_log.csv --out RUN \
        --console http://localhost:8080 --email E [--password P | env BENCH_PASSWORD] \
        --agent-id UUID [--from-db] [--grace 5]

Flows come from the API (GET /flows, newest 500 only - see README) or, with --from-db, straight
from the local console's Postgres (docker compose -f deploy/docker-compose.yml exec postgres psql).
Alerts come from the same source. Stdlib only; matplotlib (optional) adds two PNG charts.

Every run has its own source alias (attack_log column `src_alias`, 10.77.<repeat>.<100+index>).
A flow belongs to a run if the alias is one of its endpoints and it *started* inside
[start - 2 s, end + grace]; an alert belongs to it if the alias is its src or dst and it was
created in [start - 2 s, end + alert_horizon]. (Old logs without `src_alias` fall back to the exact
{attacker_ip, target_ip} pair.) The alias is unique per run, so the long horizon cannot pick up
another scenario's alerts; it is needed because flows (and so alerts) can reach the console well
after the attack ends.

An attack run is *detected* if any alert of an attack kind matches it, and *correctly named* if
one of those alerts has the kind expected for the scenario's family (e.g. beaconing -> botnet).
Results are reported per variant set (dev / test / benign) and, with --repeat N, as mean +- sd
over the repeats.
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

# Alert kinds the console raises for attacks (docs/CONTRACT.md). Any of them on a run counts as a
# detection; an alert with an unknown/empty kind is counted too (old console rows).
ATTACK_KINDS = {
    "brute_force", "botnet", "dns_tunnel", "exfiltration", "unusual_activity", "port_scan",
    "network_sweep", "dos", "ddos", "web_attack", "flagged_by_rule",
}
NON_ATTACK_KINDS: set[str] = set()  # e.g. informational kinds, if the console ever adds some

# Family -> the alert kinds that *name* the attack correctly.
FAMILY_KINDS = {
    "scan": {"port_scan", "network_sweep"},
    "brute_force": {"brute_force"},
    "dos": {"dos", "ddos"},
    "http_dos": {"dos", "ddos", "web_attack"},
    "beaconing": {"botnet"},
    "exfiltration": {"exfiltration"},
    "dns_tunnel": {"dns_tunnel"},
    "lateral": {"port_scan", "network_sweep"},          # test_v2: internal scan from a compromised device
    "dns_exfil": {"dns_tunnel", "exfiltration"},        # test_v2: file exfiltration over DNS
}

# scenario -> (family, plain-English description). Sets come from attack_log.csv (lib.sh).
SCENARIOS = {
    # benign (families are informative: which detector the look-alike exercises)
    "benign_web": ("benign", "a family member browsing the home web server"),
    "benign_ssh": ("benign", "the owner logging in over SSH with the right password, 5 times in ~30 s"),
    "benign_ssh_admin": ("benign", "5 legitimate admin SSH logins spread over 2 minutes"),
    "benign_periodic": ("benign", "clock sync (NTP every 64 s) + an update check every ~3 min to a cloud host"),
    "benign_backup": ("benign", "an 80 MB cloud backup upload to an outside backup host"),
    "benign_dns_heavy": ("benign", "heavy browsing: 200 distinct normal domain names resolved in ~100 s"),
    "benign_ftp": ("benign", "8 correct FTP logins (list + download) 4-9 s apart"),
    # dev
    "port_scan": ("scan", "an nmap SYN scan of the top 1000 ports"),
    "service_scan": ("scan", "an nmap service/version scan of a few ports"),
    "ssh_bruteforce": ("brute_force", "a hydra password-guessing attack on SSH (4 threads)"),
    "syn_flood": ("dos", "an hping3 SYN flood against the web server (500 pps)"),
    "http_flood": ("http_dos", "an ApacheBench HTTP request flood (20 concurrent)"),
    "beaconing": ("beaconing", "a compromised device calling home over HTTP every 5 s +-20 %"),
    "exfiltration": ("exfiltration", "a compromised device uploading 20 MB over HTTP to an outside server"),
    "dns_tunnel": ("dns_tunnel", "data smuggled out in long hex DNS labels, 8 queries/s"),
    "ftp_bruteforce_fast": ("brute_force", "a hydra password-guessing attack on FTP (4 threads, dev wordlists)"),
    "http_flood_sustained": ("http_dos", "a sustained HTTP connection flood (~15-20 new connections/s for ~40 s)"),
    # test (held out)
    "ssh_bruteforce_slow": ("brute_force", "a slow SSH brute force (1 thread, 3 s waits, other user list)"),
    "ftp_bruteforce": ("brute_force", "a hydra brute force against the victim's FTP server"),
    "port_scan_connect": ("scan", "an nmap TCP connect() scan of the top 1000 ports"),
    "port_scan_slow": ("scan", "a slow nmap -T2 SYN scan of the top 150 ports"),
    "udp_scan": ("scan", "an nmap UDP scan of the top 50 ports"),
    "syn_flood_ssh": ("dos", "an hping3 SYN flood against SSH at 250 pps"),
    "http_flood_slow": ("http_dos", "a lighter HTTP flood (4 concurrent, other page)"),
    "beacon_slow_http": ("beaconing", "HTTP beaconing every 30 s +-10 %"),
    "beacon_tls": ("beaconing", "HTTPS-like TCP/443 beaconing every 30 s +-10 %"),
    "beacon_udp": ("beaconing", "UDP beaconing to port 4500 every 30 s +-10 %"),
    "dns_tunnel_b32": ("dns_tunnel", "DNS tunnelling with base32 TXT queries under another domain, 2 queries/s"),
    "dns_tunnel_short": ("dns_tunnel", "DNS tunnelling with short 20-char labels and mixed query types, 1 query/s"),
    "exfil_chunked": ("exfiltration", "60 MB exfiltrated in 2 MB HTTP POSTs over 5 min to port 8080"),
    "exfil_drip": ("exfiltration", "a slow drip: ~15 MB as 256 KB HTTPS-like uploads every ~4 s"),
    # test_v2: blind held-out set (README "test_v2"; lib.sh scenario_meta has the expected kinds)
    "t2_telnet_sweep": ("scan", "an infected device's masscan Telnet sweep of 4096 outside addresses (120 pps)"),
    "t2_ping_sweep": ("scan", "a compromised device ping-sweeping the home /24"),
    "t2_lateral_smb": ("lateral", "lateral movement: SMB/RDP/WinRM/SSH connect() scan of 79 LAN hosts"),
    "t2_version_light": ("scan", "an nmap -sV --version-light scan of 8 ports"),
    "t2_slow_scan": ("scan", "a low-and-slow connect() scan, one port every 10-40 s"),
    "t2_telnet_brute": ("brute_force", "a medusa Telnet brute force with IoT default passwords"),
    "t2_webadmin_brute": ("brute_force", "a medusa HTTP basic-auth brute force on a camera web admin page"),
    "t2_imap_spray": ("brute_force", "an IMAP password spray, one login per minute across 8 accounts"),
    "t2_udp_flood": ("dos", "an hping3 UDP flood on a game-server port (~333 pps)"),
    "t2_slowloris": ("http_dos", "a slowloris attack holding 150 half-open HTTP requests"),
    "t2_icmp_flood": ("dos", "an hping3 ICMP flood with 1200-byte pings (400 pps)"),
    "t2_dns_beacon": ("beaconing", "DNS C2 check-ins via the home resolver every 20 s +-15 %"),
    "t2_beacon_long": ("beaconing", "HTTPS-like beaconing to :8443 every 90 s +-30 %"),
    "t2_beacon_jitter": ("beaconing", "HTTP beaconing to :8080 every 15 s +-50 %"),
    "t2_exfil_dns": ("dns_exfil", "a 32 KB file exfiltrated in base64url DNS NULL queries via the home resolver"),
    "t2_exfil_burst": ("exfiltration", "45 MB uploaded to TCP 9001 in 5 bursts"),
    "t2_exfil_icmp": ("exfiltration", "a 768 KB file smuggled out in ping payloads"),
    "b2_tv_stream": ("benign", "a smart TV streaming ~110 MB of video segments from a CDN"),
    "b2_nas_sync": ("benign", "a NAS sync of 400 files (~85 MB) over an SMB-like port on the LAN"),
    "b2_game_udp": ("benign", "a game console's UDP match traffic to a game server"),
    "b2_phone_mail": ("benign", "a phone checking two IMAP mailboxes every 5 min"),
    "b2_speaker_heartbeat": ("benign", "a smart speaker's cloud heartbeat every 60 s"),
    "b2_update_download": ("benign", "a 100 MB software update download"),
}
SET_ORDER = ("dev", "test", "benign", "test_v2", "benign_v2")


def scenario_family(name: str) -> str:
    return SCENARIOS.get(name, ("unknown", name))[0]


def scenario_set(run: dict) -> str:
    if run.get("set"):
        return run["set"]
    return "benign" if run["label"] == "benign" else "dev"  # pre-variant logs


def mean_sd(vals: list) -> tuple[float | None, float | None]:
    vals = [v for v in vals if v is not None]
    if not vals:
        return None, None
    m = statistics.fmean(vals)
    return round(m, 1), round(statistics.stdev(vals), 1) if len(vals) > 1 else 0.0


def pm(m, sd, unit: str = "") -> str:
    if m is None:
        return "-"
    return f"{m}{unit}" if not sd else f"{m} ± {sd}{unit}"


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
        raise RuntimeError(f"psql failed: {out.stderr.strip()}")
    return list(csv.DictReader(io.StringIO(out.stdout)))


def fetch_db(agent_id: str, compose_file: Path) -> tuple[list[dict], list[dict]]:
    import uuid

    aid = str(uuid.UUID(agent_id))  # validated: safe to inline
    alert_sql = (
        "SELECT id, extract(epoch FROM created_at) AS t, severity, verdict, confidence, tier, "
        "kind, reason, src_ip, dst_ip, dst_port, flow_id{extra} "
        f"FROM alerts WHERE agent_id = '{aid}'"
    )
    try:  # alert aggregation v2 (DG-2) adds occurrences; older consoles do not have it
        alerts = psql_csv(alert_sql.format(extra=", occurrences"), compose_file)
    except RuntimeError:
        alerts = psql_csv(alert_sql.format(extra=""), compose_file)
    flows = psql_csv(
        "SELECT id, extract(epoch FROM flow_start) AS t, "
        "extract(epoch FROM received_at - flow_end) AS export_lag, src_ip, src_port, dst_ip, dst_port, "
        "protocol, packets, bytes, verdict, confidence, tier, reason "
        f"FROM flows WHERE agent_id = '{aid}'",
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
def run_matcher(run: dict):
    """-> predicate(src, dst) telling whether an endpoint pair belongs to this run."""
    alias = (run.get("src_alias") or "").strip()
    if alias:
        return lambda src, dst: alias in (src, dst)
    pair = {run["attacker_ip"], run["target_ip"]}
    return lambda src, dst: {src, dst} == pair or (src in pair and dst is None)


def repeat_of(run: dict, seen: Counter) -> int:
    alias = (run.get("src_alias") or "").strip()
    if alias.count(".") == 3:
        return int(alias.split(".")[2])
    seen[run["scenario"]] += 1  # pre-variant logs: n-th occurrence of the scenario
    return seen[run["scenario"]]


def score_runs(
    runs: list[dict], flows: list[dict], alerts: list[dict], grace: float, alert_horizon: float
) -> list[dict]:
    results = []
    seen: Counter = Counter()
    for run in runs:
        start, end = parse_ts(run["start_utc"]), parse_ts(run["end_utc"])
        match = run_matcher(run)
        # Source aliases are unique per run, so the alert window need not stop at the next run:
        # flows can reach the console minutes late (nfstream export), and so can their alerts.
        alert_until = end + alert_horizon
        fl = [f for f in flows if match(f["src_ip"], f["dst_ip"]) and start - 2 <= f["t"] <= end + grace]
        flagged = [f for f in fl if f["verdict"] in FLAGGED]
        by_tier = Counter(f["tier"] or "none" for f in flagged)
        al = sorted(
            (a for a in alerts if match(a.get("src_ip"), a.get("dst_ip")) and start - 2 <= a["t"] < alert_until),
            key=lambda a: a["t"],
        )
        attack_al = [a for a in al if (a.get("kind") or "unknown") not in NON_ATTACK_KINDS]
        kinds = Counter(a.get("kind") or "unknown" for a in al)
        family = scenario_family(run["scenario"])
        expected = FAMILY_KINDS.get(family, set())
        named = [a for a in attack_al if a.get("kind") in expected]
        lags = sorted(f["export_lag"] for f in fl if f.get("export_lag") is not None)
        n = len(fl)
        is_attack = run["label"] == "attack"
        occ = sum(int(a.get("occurrences") or 1) for a in al)
        res = {
            "scenario": run["scenario"],
            "set": scenario_set(run),
            "family": family,
            "repeat": repeat_of(run, seen),
            "label": run["label"],
            "start_utc": run["start_utc"],
            "end_utc": run["end_utc"],
            "duration_s": round(end - start, 1),
            "src_alias": run.get("src_alias") or None,
            "attacker_ip": run["attacker_ip"],
            "target_ip": run["target_ip"],
            "seed": run.get("seed") or None,
            "flows": n,
            "flows_flagged": len(flagged),
            "pct_flagged": round(100.0 * len(flagged) / n, 1) if n else 0.0,
            **{f"pct_{t}": round(100.0 * by_tier.get(t, 0) / n, 1) if n else 0.0 for t in TIERS},
            **{f"flagged_{t}": by_tier.get(t, 0) for t in TIERS},
            "alerts": len(al),
            "alert_occurrences": occ,
            "alert_kinds": dict(kinds),
            "alert_severities": dict(Counter(a["severity"] for a in al)),
            "alert_tiers": dict(Counter(a["tier"] for a in al)),
            "expected_kinds": sorted(expected) if is_attack else None,
            "detected": bool(attack_al) if is_attack else None,
            "correctly_named": bool(named) if is_attack else None,
            "kind_match": bool(named) if is_attack else None,  # older name, kept for readers
            "time_to_detect_s": round(attack_al[0]["t"] - start, 1) if (attack_al and is_attack) else None,
            "time_to_named_s": round(named[0]["t"] - start, 1) if (named and is_attack) else None,
            "fp_flows": len(flagged) if not is_attack else None,
            "fp_alerts": len(al) if not is_attack else None,
            "first_alert_kind": al[0].get("kind") if al else None,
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
    """One row per scenario (aggregated over repeats: totals + mean +- sd per run)."""
    out = []
    for name in dict.fromkeys(r["scenario"] for r in results):
        rs = [r for r in results if r["scenario"] == name]
        attack = rs[0]["label"] == "attack"
        flows = sum(r["flows"] for r in rs)
        flagged = sum(r["flows_flagged"] for r in rs)
        ttds = [r["time_to_detect_s"] for r in rs if r["time_to_detect_s"] is not None]
        kinds: Counter = Counter()
        for r in rs:
            kinds.update(r["alert_kinds"])
        ttd_m, ttd_sd = mean_sd(ttds)
        pf_m, pf_sd = mean_sd([r["pct_flagged"] for r in rs])
        al_m, al_sd = mean_sd([r["alerts"] for r in rs])
        row = {
            "scenario": name,
            "set": rs[0]["set"],
            "family": rs[0]["family"],
            "label": rs[0]["label"],
            "runs": len(rs),
            "flows": flows,
            "pct_flagged": round(100.0 * flagged / flows, 1) if flows else 0.0,
            "pct_flagged_mean": pf_m, "pct_flagged_sd": pf_sd,
            **{
                f"pct_{t}": round(100.0 * sum(r[f"flagged_{t}"] for r in rs) / flows, 1)
                if flows else 0.0
                for t in TIERS
            },
            "alerts": sum(r["alerts"] for r in rs),
            "alerts_mean": al_m, "alerts_sd": al_sd,
            "alert_occurrences": sum(r["alert_occurrences"] for r in rs),
            "alert_kinds": dict(kinds),
            "expected_kinds": rs[0]["expected_kinds"],
            "detected_runs": sum(1 for r in rs if r["detected"]) if attack else None,
            "named_runs": sum(1 for r in rs if r["correctly_named"]) if attack else None,
            "median_ttd_s": _median(ttds),
            "ttd_mean_s": ttd_m, "ttd_sd_s": ttd_sd,
            "ttd_min_s": min(ttds) if ttds else None, "ttd_max_s": max(ttds) if ttds else None,
            "fp_flows": sum(r["fp_flows"] for r in rs) if not attack else None,
            "fp_alerts": sum(r["fp_alerts"] for r in rs) if not attack else None,
            "fp_alerts_mean": al_m if not attack else None, "fp_alerts_sd": al_sd if not attack else None,
            "export_lag_p50_s": _median([r["export_lag_p50_s"] for r in rs]),
            "first_alert_reason": next((r["first_alert_reason"] for r in rs if r["first_alert_reason"]), None),
        }
        out.append(row)
    return out


def summarize_sets(results: list[dict]) -> list[dict]:
    """One row per variant set: detection / naming rate (pooled and mean +- sd over repeats), FPs."""
    out = []
    for st in [s for s in SET_ORDER if any(r["set"] == s for r in results)] + sorted(
        {r["set"] for r in results} - set(SET_ORDER)
    ):
        rs = [r for r in results if r["set"] == st]
        reps = sorted({r["repeat"] for r in rs})
        attacks = [r for r in rs if r["label"] == "attack"]
        benign = [r for r in rs if r["label"] == "benign"]
        row: dict = {"set": st, "repeats": len(reps), "scenarios": len({r["scenario"] for r in rs}),
                     "runs": len(rs), "active_minutes": round(sum(r["duration_s"] for r in rs) / 60, 1)}
        if attacks:
            per_rep_det = [100.0 * sum(r["detected"] for r in attacks if r["repeat"] == k)
                           / max(1, sum(1 for r in attacks if r["repeat"] == k)) for k in reps]
            per_rep_named = [100.0 * sum(r["correctly_named"] for r in attacks if r["repeat"] == k)
                             / max(1, sum(1 for r in attacks if r["repeat"] == k)) for k in reps]
            names = sorted({r["scenario"] for r in attacks})
            dm, dsd = mean_sd(per_rep_det)
            nm, nsd = mean_sd(per_rep_named)
            row.update({
                "attack_runs": len(attacks),
                "detected_runs": sum(1 for r in attacks if r["detected"]),
                "named_runs": sum(1 for r in attacks if r["correctly_named"]),
                "detection_rate_pct": round(100.0 * sum(1 for r in attacks if r["detected"]) / len(attacks), 1),
                "named_rate_pct": round(100.0 * sum(1 for r in attacks if r["correctly_named"]) / len(attacks), 1),
                "detection_rate_mean": dm, "detection_rate_sd": dsd,
                "named_rate_mean": nm, "named_rate_sd": nsd,
                "scenarios_always_detected": sum(
                    1 for n in names if all(r["detected"] for r in attacks if r["scenario"] == n)),
                "scenarios_never_detected": sum(
                    1 for n in names if not any(r["detected"] for r in attacks if r["scenario"] == n)),
                "median_ttd_s": _median([r["time_to_detect_s"] for r in attacks]),
            })
        if benign:
            flows = sum(r["flows"] for r in benign)
            fp = sum(r["fp_flows"] for r in benign)
            fam, fasd = mean_sd([sum(r["fp_alerts"] for r in benign if r["repeat"] == k) for k in reps])
            row.update({
                "benign_runs": len(benign),
                "benign_flows": flows,
                "fp_flows": fp,
                "fp_flow_rate_pct": round(100.0 * fp / flows, 2) if flows else 0.0,
                "fp_alerts": sum(r["fp_alerts"] for r in benign),
                "fp_alerts_per_repeat_mean": fam, "fp_alerts_per_repeat_sd": fasd,
                "benign_scenarios_with_alerts": len({r["scenario"] for r in benign if r["fp_alerts"]}),
            })
        out.append(row)
    return out


def plain_english(s: dict) -> str:
    what = SCENARIOS.get(s["scenario"], (None, s["scenario"]))[1]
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
        ttd = f" first alert {s['median_ttd_s']} s after the attack started (median)" if s["median_ttd_s"] is not None else ""
        reason = f' Reason given: "{s["first_alert_reason"]}".' if s["first_alert_reason"] else ""
        named = (
            f" Correctly named ({'/'.join(s['expected_kinds'] or [])}) in {s['named_runs']}/{s['runs']}."
        )
        return (
            f"Simulated {what}. **Detected** in {s['detected_runs']}/{s['runs']} run(s);{ttd}.{named} "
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


SET_TITLES = {
    "dev": "Dev variants (used for tuning - not a fair score)",
    "test": "Held-out test variants (the honest score)",
    "benign": "Benign traffic and look-alikes (false positives)",
    "test_v2": "Blind held-out set test_v2 (built without looking at the detectors - the final score)",
    "benign_v2": "Benign household look-alikes v2 (false positives)",
}


def write_markdown(path: Path, summary: list[dict], sets: list[dict], meta: dict, results: list[dict]) -> None:
    reps = max((r["repeat"] for r in results), default=1)
    multi = len({r["repeat"] for r in results}) > 1
    lines = [
        "# CyberTron scenario benchmark",
        "",
        f"- Run: {meta['run_started']} -> {meta['run_ended']} (UTC), console `{meta['console']}`, "
        f"flow source `{meta['source']}`",
        f"- Model: {meta.get('model') or 'rules only'}",
        f"- Sets: {', '.join(s['set'] for s in sets)}; repeats: {len({r['repeat'] for r in results})} "
        f"(highest repeat octet {reps}); seed base {meta.get('seed') or '-'}",
        f"- Flows outside any scenario window (warm-up, clock ticker, IPv6 chatter): {meta['background_flows']} "
        f"({meta['background_flagged']} flagged).",
        "",
        "## Summary per variant set",
        "",
        "| Set | Scenarios | Runs | Traffic time | Attack runs detected | Correctly named | Median time to detect "
        "| Benign FP flows | Benign FP alerts |",
        "|---|---:|---:|---:|---|---|---:|---|---|",
    ]
    for st in sets:
        if "attack_runs" in st:
            det = f"{st['detected_runs']}/{st['attack_runs']} ({st['detection_rate_pct']}%)"
            nam = f"{st['named_runs']}/{st['attack_runs']} ({st['named_rate_pct']}%)"
            if multi:
                det += f"; per repeat {pm(st['detection_rate_mean'], st['detection_rate_sd'], '%')}"
                nam += f"; per repeat {pm(st['named_rate_mean'], st['named_rate_sd'], '%')}"
            ttd = f"{st['median_ttd_s']} s" if st["median_ttd_s"] is not None else "-"
        else:
            det = nam = ttd = "-"
        if "benign_runs" in st:
            fpf = f"{st['fp_flows']}/{st['benign_flows']} ({st['fp_flow_rate_pct']}%)"
            fpa = f"{st['fp_alerts']}" + (
                f" (per repeat {pm(st['fp_alerts_per_repeat_mean'], st['fp_alerts_per_repeat_sd'])})" if multi else "")
        else:
            fpf = fpa = "-"
        lines.append(f"| {st['set']} | {st['scenarios']} | {st['runs']} | {st['active_minutes']} min | {det} | {nam} "
                     f"| {ttd} | {fpf} | {fpa} |")

    for st in sets:
        rows = [s for s in summary if s["set"] == st["set"]]
        lines += ["", f"## {SET_TITLES.get(st['set'], st['set'])}", ""]
        if not st["set"].startswith("benign"):
            lines += [
                "| Scenario | Detected | Correctly named (expected kind) | Time to detect | % flows flagged | rules / ml / anomaly % | Alerts (kinds) | Flows | Export lag p50 |",
                "|---|---|---|---:|---:|---|---|---:|---:|",
            ]
            for s in rows:
                ttd = pm(s["ttd_mean_s"], s["ttd_sd_s"], " s") if multi else (
                    f"{s['median_ttd_s']} s" if s["median_ttd_s"] is not None else "-")
                pf = pm(s["pct_flagged_mean"], s["pct_flagged_sd"]) if multi else str(s["pct_flagged"])
                kinds = ", ".join(f"{k} x{v}" for k, v in s["alert_kinds"].items()) or "-"
                al = f"{s['alerts']}" + (f" ({pm(s['alerts_mean'], s['alerts_sd'])}/run)" if multi else "")
                lines.append(
                    f"| {s['scenario']} | {'yes' if s['detected_runs'] else 'no'} ({s['detected_runs']}/{s['runs']}) | "
                    f"{s['named_runs']}/{s['runs']} ({'/'.join(s['expected_kinds'] or [])}) | {ttd} | {pf} | "
                    f"{s['pct_rules']} / {s['pct_ml']} / {s['pct_anomaly']} | {al} [{kinds}] | {s['flows']} | "
                    f"{fmt(s['export_lag_p50_s'])} s |"
                )
        else:
            lines += [
                "| Scenario | FP flows | % flows flagged | rules / ml / anomaly % | FP alerts (kinds) | Export lag p50 |",
                "|---|---|---:|---|---|---:|",
            ]
            for s in rows:
                kinds = ", ".join(f"{k} x{v}" for k, v in s["alert_kinds"].items()) or "-"
                fa = f"{s['fp_alerts']}" + (f" ({pm(s['fp_alerts_mean'], s['fp_alerts_sd'])}/run)" if multi else "")
                lines.append(
                    f"| {s['scenario']} | {s['fp_flows']}/{s['flows']} | {s['pct_flagged']} | "
                    f"{s['pct_rules']} / {s['pct_ml']} / {s['pct_anomaly']} | {fa} [{kinds}] | "
                    f"{fmt(s['export_lag_p50_s'])} s |"
                )
        lines += [""] + [f"- **{s['scenario']}**: {plain_english(s)}" for s in rows]

    lines += [
        "",
        "## How to read this",
        "",
        "- **Dev vs test.** Dev variants are the ones detectors may be tuned against; test variants use "
        "other rates, intervals, ports, protocols, domains and wordlists and are only for final scoring. "
        "Report the *test* numbers (with `--repeat 3`); a large dev/test gap means over-fitting.",
        "- *Detected* = at least one alert of an attack kind whose src or dst is the run's unique source "
        "alias, raised from the run's start until the alert horizon after its end. *Correctly named* = one "
        "of those alerts has the kind expected for the attack family (scan -> port_scan/network_sweep, "
        "brute force -> brute_force, flood -> dos/ddos, beaconing -> botnet, exfiltration -> exfiltration, "
        "DNS tunnel -> dns_tunnel).",
        "- *% flagged* = share of the run's flows scored `suspicious`/`malicious`, split by deciding tier.",
        "- *Time to detect* = first attack alert `created_at` minus the run start (includes the agent's 15 s "
        "nfstream idle timeout, so ~20 s is the floor). With several repeats: mean ± sd over runs.",
        "- *Benign* rows: every flagged flow and every alert is a false positive. The look-alikes "
        "(periodic, backup, dns_heavy, ssh_admin) deliberately resemble beaconing, exfiltration, DNS "
        "tunnelling and brute force.",
        "- Per-run rows: `results.csv` / `results.json` (`runs`, `summary`, `sets`). Windows: `attack_log.csv`.",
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
    names = [f'{s["scenario"]} [{s["set"]}]' for s in summary][::-1]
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
    ax.barh([f'{s["scenario"]} [{s["set"]}]' for s in attacks], vals, color="#2a78d6", height=0.6)
    xmax = max(vals + [30])
    for y, s in enumerate(attacks):
        label = (f"{s['median_ttd_s']:.0f} s ({s['detected_runs']}/{s['runs']} runs)"
                 if s["median_ttd_s"] is not None else "not detected")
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
    sets = summarize_sets(results)

    in_any = set()
    for run in runs:
        match = run_matcher(run)
        s, e = parse_ts(run["start_utc"]) - 2, parse_ts(run["end_utc"]) + a.grace
        in_any.update(id(f) for f in flows if match(f["src_ip"], f["dst_ip"]) and s <= f["t"] <= e)
    background = [f for f in flows if id(f) not in in_any]
    meta = {
        "console": a.console,
        "source": "postgres" if a.from_db else "api (newest 500 flows)",
        "agent_id": a.agent_id,
        "model": model_desc,
        "run_started": runs[0]["start_utc"],
        "run_ended": runs[-1]["end_utc"],
        "seed": runs[0].get("seed"),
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
        json.dumps({"meta": meta, "sets": sets, "summary": summary, "runs": results}, indent=2) + "\n"
    )
    write_markdown(out / "RESULTS.md", summary, sets, meta, results)
    charts = write_charts(out, summary)

    print(f"\n{'scenario':20} {'set':6} {'det':>5} {'named':>5} {'flows':>6} {'%flag':>6} {'alerts':>6} {'ttd_s':>6}")
    for s in summary:
        det = "-" if s["label"] == "benign" else f"{s['detected_runs']}/{s['runs']}"
        nam = "-" if s["label"] == "benign" else f"{s['named_runs']}/{s['runs']}"
        print(f"{s['scenario']:20} {s['set']:6} {det:>5} {nam:>5} {s['flows']:>6} {s['pct_flagged']:>6} "
              f"{s['alerts']:>6} {fmt(s['median_ttd_s']):>6}")
    for st in sets:
        bits = []
        if "attack_runs" in st:
            bits.append(f"detected {st['detected_runs']}/{st['attack_runs']} ({st['detection_rate_pct']}%), "
                        f"correctly named {st['named_runs']}/{st['attack_runs']}")
        if "benign_runs" in st:
            bits.append(f"benign FP flows {st['fp_flows']}/{st['benign_flows']}, FP alerts {st['fp_alerts']}")
        print(f"set {st['set']}: " + "; ".join(bits))
    print(f"\nwrote {out}/results.csv, results.json, RESULTS.md" + (f", {', '.join(charts)}" if charts else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
