"""Alert emails, webhooks and summary digests (docs/CONTRACT.md "Notifications").

The scoring worker pushes the id of every *new serious* alert on the Redis list
``notify:alerts`` after its commit. ``notifier_loop`` (a worker thread) pops them, posts the
household webhook (plan permitting) and emails every verified household member who wants alert
emails, at most once per household per ``THROTTLE_S``: alerts arriving meanwhile wait in
``notify:pending:<owner>`` and are summarised in the next email. The same loop sends the daily
(07:00 UTC) and weekly (Mondays 07:00 UTC) digests; Redis keys remember what was sent, so a
restart never sends twice. Nothing here may break detection: every failure is logged and
swallowed.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta

import redis
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core import mailer, plans, webhooks
from app.core.config import get_settings
from app.core.db import get_sessionmaker
from app.models import Agent, Alert, HouseholdMember, NotificationPrefs, User, Webhook
from app.models.base import as_utc

log = logging.getLogger("cybertron.notifier")

QUEUE = "notify:alerts"
OWNERS = "notify:owners"  # households with pending alert emails
HEARTBEAT = "worker:heartbeat"
THROTTLE_S = 600
MAX_BATCH = 200
DIGEST_HOUR = 7  # UTC
SILENT_AFTER = timedelta(hours=1)  # a device quiet this long is "not checking in"
LOOP_S = 5.0

# Mirrors frontend/src/copy.js `kinds[*].headline` (same wording rules: calm, never "Block").
HEADLINES = {
    "port_scan": "Port scan from {src} to {dst}",
    "network_sweep": "{src} checked many devices on your network",
    "dos": "Possible flood attack from {src} on {dst}",
    "ddos": "Possible flood attack from {src} on {dst}",
    "brute_force": "{src} kept trying passwords to log in to {dst}",
    "web_attack": "Possible attack on a website or web service on {dst}",
    "botnet": "{src} may be taking orders from {dst}",
    "dns_tunnel": "{src} made a flood of strange website-name lookups",
    "exfiltration": "{src} uploaded a large amount of data to {dst}",
    "flagged_by_rule": "Traffic you asked to be warned about: {src} talked to {dst}",
    "unusual_activity": "Unusual activity on {src}",
    "unknown": "Suspicious connection from {src} to {dst}",
}
ONE_SIDED = {"botnet", "unusual_activity", "dns_tunnel"}  # about the user's own device


def is_serious(alert: Alert) -> bool:
    """The dashboard's "serious" rule: high, or medium for a malicious verdict."""
    return alert.severity == "high" or (alert.severity == "medium" and alert.verdict == "malicious")


def heartbeat(rds: redis.Redis) -> None:
    try:
        rds.set(HEARTBEAT, int(time.time()), ex=120)
    except redis.RedisError:
        log.warning("could not write the worker heartbeat")


def enqueue_alerts(rds: redis.Redis, ids: list[str]) -> None:
    if not ids:
        return
    try:
        rds.rpush(QUEUE, *ids)
    except redis.RedisError:
        log.exception("could not queue %d alert notification(s)", len(ids))


# ---------------------------------------------------------------- wording
def _name(ip: str | None, agent: Agent | None) -> str:
    if agent is not None and ip and ip in (agent.ips or []):
        return agent.name
    try:
        private = ipaddress.ip_address(ip or "").is_private
    except ValueError:
        return "a device"
    return "a device on your network" if private else "an outside computer"


def headline(alert: Alert, agent: Agent | None) -> str:
    kind = alert.kind if alert.kind in HEADLINES else "unknown"
    device = agent.name if agent is not None else "your device"
    src = device if kind in ONE_SIDED else _name(alert.src_ip, agent)
    text = HEADLINES[kind].format(src=src, dst=_name(alert.dst_ip, agent))
    return text[:1].upper() + text[1:]


def _links() -> tuple[str, str]:
    base = get_settings().public_base
    return f"{base}/#/warnings", f"{base}/#/settings/notifications"


def _footer(why: str) -> str:
    return f"\n{why} To change that:\n{_links()[1]}\n\nCyberTron\n"


def webhook_payload(alert: Alert, agent: Agent | None) -> dict:
    return {
        "event": "alert.created",
        "alert": {
            "id": str(alert.id),
            "created_at": as_utc(alert.created_at).isoformat(),
            "severity": alert.severity,
            "kind": alert.kind or "unknown",
            "headline": headline(alert, agent),
            "device": agent.name if agent is not None else None,
        },
        "url": _links()[0],
    }


# ---------------------------------------------------------------- recipients
def _people(db: Session, user_ids: list[uuid.UUID]) -> list[tuple[User, NotificationPrefs | None]]:
    """Verified, enabled users among ``user_ids`` with their prefs (None = defaults)."""
    return list(
        db.execute(
            select(User, NotificationPrefs)
            .outerjoin(NotificationPrefs, NotificationPrefs.user_id == User.id)
            .where(
                User.id.in_(user_ids),
                User.email_verified_at.is_not(None),
                User.disabled_at.is_(None),
            )
        ).tuples()
    )


def alert_recipients(db: Session, owner_id: uuid.UUID) -> list[str]:
    owner = db.get(User, owner_id)
    if owner is None or owner.disabled_at is not None:
        return []
    ids = [
        owner_id,
        *db.scalars(select(HouseholdMember.user_id).where(HouseholdMember.owner_id == owner_id)),
    ]
    return [u.email for u, p in _people(db, ids) if p is None or p.email_alerts]


# ---------------------------------------------------------------- alert notifier
def _webhook(db: Session, alert: Alert, agent: Agent | None, failed: set) -> None:
    hook = db.get(Webhook, alert.user_id)
    owner = db.get(User, alert.user_id)
    if hook is None or not hook.enabled or owner is None or owner.disabled_at is not None:
        return
    if not plans.limits(owner.plan)["webhooks"] or owner.id in failed:
        return
    _ok, hook.last_status = webhooks.post(hook.url, hook.secret, webhook_payload(alert, agent))
    hook.last_sent_at = datetime.now(UTC)
    db.commit()
    if hook.last_status == "error":
        failed.add(owner.id)  # one dead endpoint must not delay other households' alerts


def _email_household(db: Session, owner_id: uuid.UUID, ids: list[str]) -> int:
    lines, heads = [], []
    for aid in ids:
        alert = db.get(Alert, uuid.UUID(aid))
        if alert is None or alert.user_id != owner_id:
            continue
        agent = db.get(Agent, alert.agent_id)
        when = as_utc(alert.created_at).strftime("%H:%M UTC")
        heads.append(headline(alert, agent))
        lines.append(f"- {heads[-1]} ({agent.name if agent else 'a device'}, {when})")
    if not lines:
        return 0
    warnings_url, _ = _links()
    if len(lines) == 1:
        subject = heads[0]
        intro = "CyberTron noticed something on your home network that needs a look:"
    else:
        subject = f"{len(lines)} serious warnings on your home network"
        intro = f"CyberTron noticed {len(lines)} things on your home network that need a look:"
    text = (
        f"Hello,\n\n{intro}\n\n"
        + "\n".join(lines)
        + "\n\nWhat to do next: open your warnings to see what happened and the step we"
        f" recommend.\n{warnings_url}\n"
        + _footer("You get this email because warning emails are on for your account.")
    )
    recipients = alert_recipients(db, owner_id)
    for to in recipients:
        mailer.send_email(to, f"CyberTron: {subject}", text)
    return len(recipients)


def run_notifier(sessions: sessionmaker[Session], rds: redis.Redis) -> int:
    """One notifier pass. Returns the number of alert emails handed to the mailer."""
    sent, failed = 0, set()
    with sessions() as db:
        for _ in range(MAX_BATCH):
            aid = rds.lpop(QUEUE)
            if aid is None:
                break
            try:
                alert = db.get(Alert, uuid.UUID(aid))
                if alert is None:
                    continue
                owner = str(alert.user_id)
                rds.rpush(f"notify:pending:{owner}", aid)
                rds.sadd(OWNERS, owner)
                _webhook(db, alert, db.get(Agent, alert.agent_id), failed)
            except Exception:
                db.rollback()
                log.exception("notifying alert %s failed", aid)
        for owner in rds.smembers(OWNERS):
            if not rds.set(f"notify:throttle:{owner}", 1, nx=True, ex=THROTTLE_S):
                continue  # emailed less than THROTTLE_S ago: summarised in the next one
            key = f"notify:pending:{owner}"
            ids = rds.lrange(key, 0, -1)
            rds.delete(key)
            rds.srem(OWNERS, owner)
            try:
                sent += _email_household(db, uuid.UUID(owner), ids)
            except Exception:
                db.rollback()
                log.exception("alert email for household %s failed", owner)
    return sent


# ---------------------------------------------------------------- digests
def digest_text(db: Session, owner_id: uuid.UUID, period: str, now: datetime) -> str:
    since = now - timedelta(days=1 if period == "daily" else 7)
    counts = db.execute(
        select(Agent.name, func.count(Alert.id))
        .join(Agent, Agent.id == Alert.agent_id)
        .where(Alert.user_id == owner_id, Alert.created_at >= since)
        .group_by(Agent.name)
        .order_by(Agent.name)
    ).all()
    agents = db.scalars(
        select(Agent).where(Agent.user_id == owner_id, Agent.revoked_at.is_(None))
    ).all()
    silent = [
        a for a in agents if a.last_seen_at is None or now - as_utc(a.last_seen_at) > SILENT_AFTER
    ]
    span = "day" if period == "daily" else "week"
    out = [f"Hello,\n\nHere is what CyberTron saw on your home network in the last {span}.\n"]
    if not counts and not silent:
        out.append("All quiet: no new warnings, and every device checked in. Nothing to do.\n")
    if counts:
        out.append("New warnings:")
        out += [f"- {name}: {n}" for name, n in counts]
        out.append("")
    if silent:
        out.append("Devices not checking in:")
        out += [
            f"- {a.name} (last seen {as_utc(a.last_seen_at):%d %b %Y %H:%M} UTC)"
            if a.last_seen_at
            else f"- {a.name} (never connected)"
            for a in silent
        ]
        out.append("\nIf a device is switched off on purpose, there is nothing to do.\n")
    if counts:
        out.append(f"To see what happened and what we recommend:\n{_links()[0]}")
    return "\n".join(out) + "\n" + _footer(f"You get this {period} summary because you chose it.")


def run_digest(
    sessions: sessionmaker[Session], rds: redis.Redis, now: datetime | None = None
) -> int:
    """Send due digests once per day. Returns the number handed to the mailer."""
    now = now or datetime.now(UTC)
    day = now.date().isoformat()
    if now.hour < DIGEST_HOUR or rds.exists(f"digest:pass:{day}"):
        return 0
    due = {"daily"} | ({"weekly"} if now.weekday() == 0 else set())
    sent = 0
    with sessions() as db:
        users = db.scalars(
            select(User.id).where(User.email_verified_at.is_not(None), User.disabled_at.is_(None))
        ).all()
        for user, prefs in _people(db, list(users)):
            period = prefs.digest if prefs is not None else "weekly"
            if period not in due:
                continue
            # Marked before sending: a crash may skip one digest but never sends it twice.
            if not rds.set(f"digest:sent:{user.id}:{day}", 1, nx=True, ex=8 * 86400):
                continue
            try:
                owner_id = (
                    db.scalar(
                        select(HouseholdMember.owner_id).where(HouseholdMember.user_id == user.id)
                    )
                    or user.id
                )
                owner = db.get(User, owner_id)
                if owner is None or owner.disabled_at is not None:
                    continue
                title = "daily" if period == "daily" else "weekly"
                mailer.send_email(
                    user.email,
                    f"Your CyberTron {title} summary",
                    digest_text(db, owner_id, period, now),
                )
                sent += 1
            except Exception:
                db.rollback()
                log.exception("digest for %s failed", user.id)
    rds.set(f"digest:pass:{day}", 1, ex=2 * 86400)
    return sent


def notifier_loop(stop: threading.Event, rds: redis.Redis) -> None:
    sessions = get_sessionmaker()
    while not stop.is_set():
        for step in (run_notifier, run_digest):
            try:
                step(sessions, rds)
            except Exception:
                log.exception("%s failed; will retry", step.__name__)
        stop.wait(LOOP_S)
