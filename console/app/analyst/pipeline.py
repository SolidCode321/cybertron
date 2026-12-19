"""Worker hook: correlate alerts, triage + investigate changed incidents, drive notifications."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import redis
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analyst import attack, correlate, intel, investigate, triage
from app.models import Agent, Alert, EntityFeedback, Incident
from app.models.base import as_utc

log = logging.getLogger("cybertron.analyst")

DEBOUNCE = timedelta(seconds=60)
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEVERITY_LABEL = {
    "low": "Info",
    "medium": "Worth a look",
    "high": "Important",
    "critical": "Urgent",
}
STATUS_LABEL = {
    "open": "Needs your attention", "escalated": "Needs your attention",
    "auto_closed": "Handled automatically", "resolved": "Resolved", "false_positive": "Resolved",
}  # fmt: skip
RDS: redis.Redis | None = None  # set by the worker for intel lookups


def set_redis(rds: redis.Redis | None) -> None:
    global RDS  # noqa: PLW0603
    RDS = rds


def entities(alerts: list[Alert], keys: list[str]) -> dict[str, Any]:
    ips, procs, files = set(), {}, set()
    for a in alerts:
        d = a.detail or {}
        for ip in (a.src_ip, a.dst_ip, *(d.get("remote_ips") or [])):
            if correlate.is_public(ip):
                ips.add(ip)
        if d.get("name") or d.get("exe"):
            procs[(str(a.agent_id), d.get("pid"), d.get("exe") or d.get("name"))] = {
                "agent_id": str(a.agent_id), "pid": d.get("pid"), "start_ms": d.get("start_ms"),
                "name": d.get("name"), "exe": d.get("exe"),
            }  # fmt: skip
        if d.get("path"):
            files.add(d["path"])
    domains = sorted(k[7:] for k in keys if k.startswith("domain:"))
    users = sorted({d["user"] for a in alerts if (d := a.detail or {}).get("user")})
    return {"ips": sorted(ips), "domains": domains, "processes": list(procs.values()),
            "files": sorted(files), "users": users, "keys": keys}  # fmt: skip


def incident_dict(inc: Incident, alerts: list[Alert], ents, chain, hits, fp, novel) -> dict:
    return {
        "alerts": [
            {"kind": a.kind, "tier": a.tier, "severity": a.severity, "confidence": a.confidence,
             "created_ms": int(as_utc(a.created_at).timestamp() * 1000),
             "agent_id": str(a.agent_id), "detail": a.detail or {}}
            for a in alerts
        ],
        "attack": [c["technique"] for c in chain],
        "tactics": [c["tactic"] for c in chain],
        "intel_hits": len(hits),
        "entities": {k: ents[k] for k in ("ips", "domains", "processes", "files")},
        "novel_entities": novel, "feedback_fp": fp, "agent_count": len(inc.agent_ids),
        "duration_s": (as_utc(inc.last_seen) - as_utc(inc.first_seen)).total_seconds(),
    }  # fmt: skip


def analyse(session: Session, inc: Incident) -> None:
    """(Re)build everything derived from the incident's alerts and apply the triage policy."""
    alerts = list(
        session.scalars(select(Alert).where(Alert.incident_id == inc.id).order_by(Alert.created_at))
    )
    if not alerts:
        return
    keys = list(inc.entities.get("keys", []))
    ents = entities(alerts, keys)
    chain: list[dict] = []
    for a in alerts:
        tech, tac = attack.technique(a.kind), attack.tactic(a.kind)
        if tech not in {c["technique"] for c in chain}:
            chain.append({"technique": tech, "tactic": tac, "name": attack.info(a.kind)[2]})
    hits = intel.lookup(RDS, ents["ips"], ents["domains"]) if RDS is not None else []
    ek = [k for k in keys if k.split(":", 1)[0] in ("ip", "domain", "exe", "file")]
    fp = session.scalar(
        select(func.count()).select_from(EntityFeedback).where(
            EntityFeedback.user_id == inc.user_id, EntityFeedback.entity.in_(ek)
        )
    ) if ek else 0  # fmt: skip
    known: set[str] = set()
    for other in session.scalars(
        select(Incident.entities).where(
            Incident.user_id == inc.user_id, Incident.id != inc.id,
            Incident.created_at >= datetime.now(UTC) - timedelta(days=30),
        ).limit(200)
    ):  # fmt: skip
        known |= set(other.get("keys", []))
    novel = len([k for k in ek if k not in known])
    d = incident_dict(inc, alerts, ents, chain, hits, fp, novel)
    tri = triage.triage(d)
    top = max(alerts, key=lambda a: (SEV_ORDER.get(a.severity, 0), a.confidence))
    sev = top.severity
    if tri["verdict"] == "true_positive" and sev == "high" and len(chain) >= 2:
        sev = "critical"
    agents = {
        str(a.id): a.name
        for a in session.scalars(select(Agent).where(Agent.user_id == inc.user_id))
    }
    device = agents.get(str(top.agent_id), "a device")
    title = attack.info(top.kind)[3]
    if tri["verdict"] == "true_positive" and len(chain) >= 3:
        title = f"Someone may have taken control of {device}"
    inc.entities, inc.attack = ents, [c["technique"] for c in chain]
    inc.first_seen = min(as_utc(a.created_at) for a in alerts)
    inc.last_seen = max(as_utc(a.last_seen_at or a.created_at) for a in alerts)
    inc.severity, inc.verdict, inc.confidence = sev, tri["verdict"], tri["confidence"]
    inc.title = title.replace("a device", device, 1)[:200]
    inc.report = investigate.build(session, inc, alerts, ents, hits, tri, chain)
    inc.summary = inc.report["narrative"][:600]
    if inc.status not in ("resolved", "false_positive"):
        if tri["verdict"] == "true_positive":
            inc.status = "escalated"
        elif tri["verdict"] == "benign" and not inc.pinned:
            inc.status = "auto_closed"
            inc.report["auto_closed_reason"] = "; ".join(tri["reasons"]) or "Looked harmless."
        else:
            inc.status = "open"
    inc.analysed_at, inc.dirty, inc.updated_at = datetime.now(UTC), False, datetime.now(UTC)


def sweep(session: Session, limit: int = 10) -> list[Incident]:
    """Re-analyse incidents that changed while debounced."""
    cut = datetime.now(UTC) - DEBOUNCE
    due = session.scalars(
        select(Incident).where(Incident.dirty.is_(True), Incident.analysed_at < cut).limit(limit)
    ).all()
    for inc in due:
        analyse(session, inc)
    return list(due)


def after_alerts(
    session: Session, alert_ids: list[uuid.UUID], notify: list[str] | None = None
) -> None:
    """Called by the worker after new alerts were committed. Never raises."""
    try:
        touched: dict[uuid.UUID, tuple[Incident, bool]] = {}
        for aid in alert_ids:
            alert = session.get(Alert, aid)
            if alert is not None:
                inc, created = correlate.correlate(session, alert)
                touched[inc.id] = (inc, created or touched.get(inc.id, (0, False))[1])
        session.flush()
        now = datetime.now(UTC)
        changed = sweep(session)
        for inc, created in touched.values():
            if created or inc.analysed_at is None or now - as_utc(inc.analysed_at) >= DEBOUNCE:
                analyse(session, inc)
                changed.append(inc)
        if notify is not None:
            _fix_notify(session, changed, notify)
        session.commit()
    except Exception:
        log.exception("analyst failed; alerts are unaffected")
        session.rollback()


def _fix_notify(session: Session, incidents: list[Incident], notify: list[str]) -> None:
    """Escalated incidents notify once; alerts of auto-closed incidents stay quiet."""
    closed = {
        str(i)
        for i in session.scalars(
            select(Alert.id).join(Incident, Alert.incident_id == Incident.id).where(
                Alert.id.in_([uuid.UUID(n) for n in notify]), Incident.status == "auto_closed"
            )
        )
    } if notify else set()  # fmt: skip
    notify[:] = [n for n in notify if n not in closed]
    for inc in incidents:
        if inc.status != "escalated" or inc.notified:
            continue
        inc.notified = True
        al = session.scalars(select(Alert).where(Alert.incident_id == inc.id)).all()
        if al and not any(str(a.id) in notify for a in al):
            notify.append(
                str(max(al, key=lambda a: (SEV_ORDER.get(a.severity, 0), a.confidence)).id)
            )
