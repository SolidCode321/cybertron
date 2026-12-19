"""Join alerts into incidents: same household, within 30 min, sharing an entity."""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.host import SHELLS
from app.models import Alert, Flow, Incident
from app.models.base import as_utc

WINDOW = timedelta(minutes=30)
JOINABLE = ("open", "escalated", "auto_closed")
COMMON_EXES = SHELLS | {"python", "python3", "perl", "curl", "wget", "sudo", "node"}
MAX_KEYS = 300


def is_public(ip: str | None) -> bool:
    try:
        return ipaddress.ip_address(ip or "").is_global
    except ValueError:
        return False


def alert_keys(session: Session, a: Alert) -> set[str]:
    """Entity keys of an alert: ip:/domain:/pid:/exe:/file: (process + file keys per agent)."""
    ag, d, keys = str(a.agent_id), a.detail or {}, set()
    ips = {a.src_ip, a.dst_ip, *(d.get("remote_ips") or [])}
    proc = {"pid": d.get("pid"), "exe": d.get("exe")}
    if a.flow_id is not None and (flow := session.get(Flow, a.flow_id)) is not None:
        if flow.server_name:
            keys.add(f"domain:{flow.server_name.lower()}")
        proc = flow.process or proc
    keys |= {f"ip:{i}" for i in ips if is_public(i)}
    for pid in (proc.get("pid"), d.get("ppid"), d.get("by_pid")):
        if pid:
            keys.add(f"pid:{ag}:{pid}")
    exe = proc.get("exe") or d.get("exe")
    if exe and exe.rsplit("/", 1)[-1] not in COMMON_EXES:
        keys.add(f"exe:{ag}:{exe}")
    if d.get("path"):
        keys.add(f"file:{ag}:{d['path']}")
        keys.add(f"exe:{ag}:{d['path']}")  # dropped file + program run from it: one story
    return keys


def correlate(session: Session, alert: Alert) -> tuple[Incident, bool]:
    """Attach ``alert`` to an incident (existing or new). Returns (incident, created)."""
    keys = alert_keys(session, alert)
    ts = as_utc(alert.created_at) or datetime.now(UTC)
    inc = None
    for cand in session.scalars(
        select(Incident)
        .where(
            Incident.user_id == alert.user_id,
            Incident.status.in_(JOINABLE),
            Incident.last_seen >= ts - WINDOW,
        )
        .order_by(Incident.first_seen)
    ):
        if keys & set(cand.entities.get("keys", [])):
            inc = cand
            break
    created = inc is None
    if created:
        inc = Incident(
            id=uuid.uuid4(),
            user_id=alert.user_id,
            status="open",
            severity=alert.severity,
            first_seen=ts,
            last_seen=ts,
            agent_ids=[],
            entities={"keys": []},
            attack=[],
            report={},
            title="",
            summary="",
        )
        session.add(inc)
        # No ORM relationship orders the writes: insert the incident before alerts point at it.
        session.flush([inc])
    inc.entities = {**inc.entities, "keys": sorted(keys | set(inc.entities["keys"]))[:MAX_KEYS]}
    inc.last_seen = max(as_utc(inc.last_seen), ts)
    if str(alert.agent_id) not in inc.agent_ids:
        inc.agent_ids = [*inc.agent_ids, str(alert.agent_id)]
    inc.dirty = True
    alert.incident_id = inc.id
    return inc, created
