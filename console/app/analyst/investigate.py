"""L2 investigation report, built only from the household's own rows (docs/CONTRACT.md)."""

# ruff: noqa: E501
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analyst import actions as act
from app.analyst import attack
from app.analyst.correlate import is_public
from app.models import Agent, Alert, Flow, HostEvent
from app.models.base import as_utc

PAD = timedelta(minutes=15)
MAX_TIMELINE = 200
SOURCE_IP_KINDS = {"port_scan", "network_sweep", "brute_force", "web_attack", "dos", "ddos"}
DEST_IP_KINDS = {
    "botnet", "exfiltration", "flagged_by_rule", "host_shell_outbound", "host_reverse_shell",
    "host_download_exec", "host_miner",
}  # fmt: skip
EXE_KINDS = {
    "host_tmp_exec", "host_download_exec", "host_miner", "host_reverse_shell", "host_masq_location",
}  # fmt: skip
# File paths from any OS; actions.check_path refuses what may not be moved (registry values,
# system folders), so those alerts get a "check this yourself" step instead.
FILE_KINDS = {
    "host_tmp_exec_file", "host_persistence", "host_new_suid", "host_sched_task", "host_run_key",
    "host_launch_agent", "host_launch_daemon",
}  # fmt: skip
CTRL = re.compile(r"[\x00-\x1f\x7f]")


def clean(text: object, n: int = 160) -> str:
    """Telemetry is attacker-controlled: strip control characters and cap the length."""
    s = CTRL.sub(" ", str(text))
    return s if len(s) <= n else s[: n - 1] + "…"


def _ms(dt: datetime) -> int:
    return int(as_utc(dt).timestamp() * 1000)


def _iso(dt: datetime) -> str:
    return as_utc(dt).isoformat()


def _action(kind, agent_id, params, why, technique, name: str = "") -> dict | None:
    try:
        params = act.validate(kind, params)
    except act.Unsafe:
        return None
    label, what, safe = act.wording(kind, params)
    target = params.get("path") or params.get("ip") or name or f"program {params.get('pid')}"
    aid = hashlib.sha256(
        f"{kind}|{agent_id}|{json.dumps(params, sort_keys=True)}".encode()
    ).hexdigest()
    return {
        "id": aid[:12], "kind": kind, "agent_id": agent_id, "target": clean(target), "params": params,
        "label": label, "what_it_does": what, "is_it_safe": safe, "why": why, "risk": "low",
        "technique": technique,
    }  # fmt: skip


def recommend(alerts: list[Alert], intel_ips: set[str], techniques: list[str]) -> list[dict]:
    out: dict[str, dict] = {}

    def add(a: dict | None) -> None:
        if a:
            out.setdefault(a["id"], a)

    for al in alerts:
        k, d, ag = al.kind or "", al.detail or {}, str(al.agent_id)
        tech, why = attack.technique(k), attack.info(k)[2]
        if d.get("pid") and d.get("start_ms") and al.severity != "low":
            add(
                _action(
                    "kill_process",
                    ag,
                    {"pid": d["pid"], "start_ms": d["start_ms"]},
                    why,
                    tech,
                    name=d.get("exe") or d.get("name") or "",
                )
            )
        if k in FILE_KINDS and d.get("path"):
            add(_action("quarantine_file", ag, {"path": d["path"]}, why, tech))
        if k in EXE_KINDS and d.get("exe"):
            add(_action("quarantine_file", ag, {"path": d["exe"]}, why, tech))
        ips = []
        if k in SOURCE_IP_KINDS:
            ips = [al.src_ip]
        elif k in DEST_IP_KINDS:
            ips = [al.dst_ip, *(d.get("remote_ips") or [])]
        for ip in [*ips, *intel_ips]:
            if is_public(ip):
                add(_action("block_ip", ag, {"ip": ip, "ttl_s": act.MAX_TTL_S}, why, tech))
    have = {a["technique"] for a in out.values()}
    for al in alerts:  # every technique gets at least one (possibly manual) step
        tech = attack.technique(al.kind)
        if tech in techniques and tech not in have:
            have.add(tech)
            advice = attack.info(al.kind)[4]
            add(
                {
                    "id": hashlib.sha256(f"review|{tech}".encode()).hexdigest()[:12],
                    "kind": "review", "agent_id": str(al.agent_id), "target": "", "params": {},
                    "label": "Check this yourself", "what_it_does": advice,
                    "is_it_safe": "Nothing is changed automatically.",
                    "why": attack.info(al.kind)[2], "risk": "none", "technique": tech,
                }
            )  # fmt: skip
    return list(out.values())


def _tree(nodes: dict[int, dict], seeds: set[int]) -> list[dict]:
    keep = set()
    for pid in seeds:
        for _ in range(6):  # walk up to the ancestors we know about
            if pid in nodes and pid not in keep:
                keep.add(pid)
                pid = nodes[pid].get("ppid")
            else:
                break
    out: list[dict] = []

    def walk(pid: int, depth: int) -> None:
        out.append({**nodes[pid], "depth": depth})
        for c in sorted(p for p in keep if nodes[p].get("ppid") == pid and p != pid):
            walk(c, depth + 1)

    for pid in sorted(keep):
        if nodes[pid].get("ppid") not in keep:
            walk(pid, 0)
    return out


def build(
    session: Session,
    inc: Any,
    alerts: list[Alert],
    ents: dict,
    intel_hits: list[dict],
    tri: dict,
    chain: list[dict],
) -> dict[str, Any]:
    uid, agents = inc.user_id, {str(a.id): a for a in session.scalars(
        select(Agent).where(Agent.user_id == inc.user_id))}  # fmt: skip
    mine = [a for a in inc.agent_ids if a in agents]
    lo, hi = as_utc(inc.first_seen) - PAD, as_utc(inc.last_seen) + PAD
    pids = {int(p["pid"]) for p in ents["processes"] if p.get("pid")}
    pids |= {
        int(d)
        for a in alerts
        for d in ((a.detail or {}).get("ppid"), (a.detail or {}).get("by_pid"))
        if d
    }
    paths, ips, domains = set(ents["files"]), set(ents["ips"]), set(ents["domains"])
    tl: list[dict] = [
        {"ts": _iso(a.created_at), "source": "alert", "text": clean(a.reason)} for a in alerts
    ]
    nodes: dict[int, dict] = {}
    evs = session.scalars(
        select(HostEvent)
        .where(
            HostEvent.user_id == uid,
            HostEvent.agent_id.in_([uuid.UUID(m) for m in mine]),
            HostEvent.ts.between(lo, hi),
        )
        .order_by(HostEvent.ts)
        .limit(3000)
    ).all()
    for e in evs:
        d = e.data
        if e.kind == "process":
            nodes[d.get("pid")] = {k: clean(d.get(k), 120) if k in ("name", "cmdline") else d.get(k)
                                   for k in ("pid", "ppid", "name", "cmdline", "start_ms")}  # fmt: skip
            if d.get("pid") in pids or d.get("ppid") in pids:
                tl.append({"ts": _iso(e.ts), "source": "process",
                           "text": clean(f"Program started: {d.get('name')} {d.get('cmdline') or ''}")})  # fmt: skip
        elif d.get("path") in paths or d.get("by_pid") in pids:
            tl.append({"ts": _iso(e.ts), "source": "file",
                       "text": clean(f"File {d.get('change')}: {d.get('path')}")})  # fmt: skip
    flows = session.scalars(
        select(Flow)
        .where(Flow.user_id == uid, Flow.flow_start.between(lo, hi))
        .where((Flow.dst_ip.in_(ips)) | (Flow.src_ip.in_(ips)) | (Flow.server_name.in_(domains)))
        .order_by(Flow.flow_start)
        .limit(500)
    ).all()
    sent = 0
    for f in flows:
        sent += (
            f.src2dst_bytes or f.bytes or 0 if f.dst_ip in ips and str(f.agent_id) in mine else 0
        )
        tl.append({"ts": _iso(f.flow_start), "source": "flow",
                   "text": clean(f"Connection to {f.server_name or f.dst_ip}:{f.dst_port}")})  # fmt: skip
    tl.sort(key=lambda x: x["ts"])
    tl = tl[:MAX_TIMELINE]

    tree = _tree(nodes, pids) if nodes else [
        {"pid": p["pid"], "name": clean(p.get("name") or "", 64), "depth": 0}
        for p in ents["processes"]
    ]  # fmt: skip
    first = min(alerts, key=lambda a: as_utc(a.created_at))
    entry = {
        "ts": tl[0]["ts"] if tl else _iso(first.created_at),
        "text": tl[0]["text"] if tl else clean(first.reason),
        "why": f"The earliest sign we found. {attack.info(first.kind)[2]}.",
    }
    # other household devices that touched the same IP / domain / program
    others = [a for a in agents if a not in mine]
    also: list[dict] = []
    if others and (ips or domains):
        seen = session.scalars(
            select(Flow)
            .where(
                Flow.user_id == uid,
                Flow.agent_id.in_([uuid.UUID(o) for o in others]),
                Flow.flow_start >= lo - timedelta(days=1),
            )
            .where((Flow.dst_ip.in_(ips)) | (Flow.server_name.in_(domains)))
            .limit(200)
        ).all()
        for aid in {str(f.agent_id) for f in seen}:
            also.append({"agent_id": aid, "name": clean(agents[aid].name, 64),
                         "why": "This device also contacted the same outside address."})  # fmt: skip
    exes = {p["exe"] for p in ents["processes"] if p.get("exe")}
    if others and exes:
        for e in session.scalars(
            select(HostEvent).where(HostEvent.user_id == uid, HostEvent.agent_id.in_([uuid.UUID(o) for o in others]),
                                    HostEvent.kind == "process", HostEvent.ts >= lo - timedelta(days=1)).limit(2000)
        ):  # fmt: skip
            if e.data.get("exe") in exes and str(e.agent_id) not in {a["agent_id"] for a in also}:
                also.append({"agent_id": str(e.agent_id), "name": clean(agents[str(e.agent_id)].name, 64),
                             "why": "This device ran the same program."})  # fmt: skip
    det = [a.detail or {} for a in alerts]
    impact = {
        "files": sorted(ents["files"]),
        "credentials": sorted({d["path"] for d in det if d.get("category") == "credentials"}),
        "persistence": sorted({d["path"] for d in det if d.get("category") == "persistence"}),
        "programs": sorted({clean(p.get("name") or "", 64) for p in ents["processes"] if p.get("name")}),
        "outbound_bytes": int(sent),
    }  # fmt: skip
    techniques = list(inc.attack)
    recs = recommend(
        alerts, {h["entity"] for h in intel_hits if is_public(h["entity"])}, techniques
    )
    names = ", ".join(clean(agents[a].name, 40) for a in mine) or "your network"
    n = len(alerts)
    parts = [
        f"CyberTron noticed {n} related warning sign{'s' if n != 1 else ''} on {names}.",
        f"It began with: {attack.info(first.kind)[2].lower()}.",
    ]
    if len(chain) > 1:
        parts.append(
            "Over time the activity "
            + ", then ".join(attack.TACTIC_WORDS.get(c["tactic"], c["tactic"]) for c in chain)
            + "."
        )
    if intel_hits:
        parts.append("An outside address involved is on a public list of known bad addresses.")
    if also:
        parts.append(
            f"{len(also)} other device{'s' if len(also) != 1 else ''} in your home also touched the same thing."
        )
    parts.append(
        {
            "true_positive": "We think this is a real problem, so we recommend the steps below.",
            "benign": "This looks harmless, so we handled it automatically.",
        }.get(tri["verdict"], "We are not sure, so please take a look.")
    )
    return {
        "timeline": tl, "process_tree": tree, "entry_point": entry,
        "scope": {"involved": [clean(agents[a].name, 64) for a in mine], "also_touched": also},
        "impact": impact, "attack_chain": chain, "recommended_actions": recs,
        "narrative": " ".join(parts[:6]),
        "technical": {
            "techniques": [{"id": c["technique"], "tactic": c["tactic"]} for c in chain],
            "kinds": sorted({a.kind or "" for a in alerts}), "intel_hits": intel_hits,
            "triage": tri,
        },
    }  # fmt: skip
