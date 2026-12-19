"""Incidents, one-click response and the agent's action queue (docs/CONTRACT.md Phase 4)."""

import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analyst import actions as act
from app.analyst.pipeline import SEVERITY_LABEL, STATUS_LABEL
from app.api.deps import Tenant, get_current_agent, get_tenant, require_writer
from app.core import audit, plans
from app.core.db import get_db
from app.models import Agent, Alert, EntityFeedback, Incident, ResponseAction

router = APIRouter(prefix="/incidents", tags=["incidents"])
actions_router = APIRouter(prefix="/actions", tags=["incidents"])
agent_router = APIRouter(prefix="/agent", tags=["agent"])
MAX_RESULT = 2000  # characters of an agent's result detail kept as structured data
REDELIVER = timedelta(minutes=5)  # an action pulled but never answered is offered again


def _own(db: Session, tenant: Tenant, incident_id: uuid.UUID) -> Incident:
    inc = db.scalar(
        select(Incident).where(Incident.id == incident_id, Incident.user_id == tenant.owner_id)
    )
    if inc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident not found")
    return inc


def _brief(inc: Incident, alert_count: int) -> dict[str, Any]:
    return {
        "id": str(inc.id), "status": inc.status, "status_label": STATUS_LABEL.get(inc.status),
        "severity": inc.severity, "severity_label": SEVERITY_LABEL.get(inc.severity),
        "verdict": inc.verdict, "confidence": inc.confidence, "title": inc.title,
        "summary": inc.summary, "attack": inc.attack, "first_seen": inc.first_seen,
        "last_seen": inc.last_seen, "agent_ids": inc.agent_ids, "alert_count": alert_count,
    }  # fmt: skip


def _action_out(a: ResponseAction) -> dict[str, Any]:
    label, what, safe = act.wording(a.kind, a.params)
    return {
        "id": str(a.id), "incident_id": str(a.incident_id) if a.incident_id else None,
        "agent_id": str(a.agent_id), "kind": a.kind, "params": a.params, "status": a.status,
        "label": label, "what_it_does": what, "is_it_safe": safe,
        "created_at": a.created_at, "sent_at": a.sent_at, "done_at": a.done_at, "result": a.result,
    }  # fmt: skip


@router.get("")
def list_incidents(
    status_filter: str | None = Query(None, alias="status"),
    severity: Literal["low", "medium", "high", "critical"] | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    tenant: Tenant = Depends(get_tenant),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(Incident).where(
        Incident.user_id == tenant.owner_id, Incident.last_seen >= plans.history_cutoff(tenant.plan)
    )
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    rows = db.scalars(stmt.order_by(Incident.last_seen.desc()).limit(limit).offset(offset)).all()
    counts = dict(
        db.execute(
            select(Alert.incident_id, func.count())
            .where(Alert.incident_id.in_([i.id for i in rows]))
            .group_by(Alert.incident_id)
        ).all()
    )
    return [_brief(i, counts.get(i.id, 0)) for i in rows]


@router.get("/{incident_id}")
def get_incident(
    incident_id: uuid.UUID, tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)
) -> dict:
    inc = _own(db, tenant, incident_id)
    alerts = db.scalars(
        select(Alert).where(Alert.incident_id == inc.id).order_by(Alert.created_at)
    ).all()
    acts = db.scalars(
        select(ResponseAction)
        .where(ResponseAction.incident_id == inc.id)
        .order_by(ResponseAction.created_at)
    ).all()
    entities = {k: v for k, v in inc.entities.items() if k != "keys"}
    return {
        **_brief(inc, len(alerts)), "entities": entities, "report": inc.report,
        "alerts": [
            {"id": str(a.id), "kind": a.kind, "severity": a.severity, "reason": a.reason,
             "created_at": a.created_at, "agent_id": str(a.agent_id), "occurrences": a.occurrences}
            for a in alerts
        ],
        "actions": [_action_out(a) for a in acts],
    }  # fmt: skip


class StatusBody(BaseModel):
    status: Literal["open", "resolved", "false_positive"]


@router.post("/{incident_id}/status")
def set_status(
    incident_id: uuid.UUID,
    body: StatusBody,
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
) -> dict:
    inc = _own(db, tenant, incident_id)
    inc.status, inc.updated_at = body.status, datetime.now(UTC)
    inc.pinned = body.status == "open" or inc.pinned  # a reopened incident is never auto-closed
    alert_status = {"resolved": "resolved", "false_positive": "false_positive"}.get(body.status)
    if alert_status:
        for a in db.scalars(select(Alert).where(Alert.incident_id == inc.id)):
            a.status, a.updated_at = alert_status, inc.updated_at
    if body.status == "false_positive":  # feedback: triage learns what is normal here
        have = set(
            db.scalars(select(EntityFeedback.entity).where(EntityFeedback.user_id == inc.user_id))
        )
        for k in inc.entities.get("keys", []):
            if k.split(":", 1)[0] in ("ip", "domain", "exe", "file") and k not in have:
                db.add(EntityFeedback(user_id=inc.user_id, entity=k))
    audit.record(
        db, tenant.owner_id, tenant.user.id, "incident_status", str(inc.id), request,
        status=body.status,
    )  # fmt: skip
    db.commit()
    return _brief(inc, db.scalar(select(func.count()).where(Alert.incident_id == inc.id)) or 0)


class ActionBody(BaseModel):
    action_id: str = Field(max_length=64)


def _queue(
    db: Session, tenant: Tenant, agent_id: uuid.UUID, incident_id, kind: str, params: dict
) -> ResponseAction:
    row = ResponseAction(
        user_id=tenant.owner_id, agent_id=agent_id, incident_id=incident_id, kind=kind,
        params=params, status="pending", requested_by=tenant.user.id,
    )  # fmt: skip
    db.add(row)
    return row


@router.post("/{incident_id}/actions", status_code=status.HTTP_201_CREATED)
def run_action(
    incident_id: uuid.UUID,
    body: ActionBody,
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
) -> dict:
    inc = _own(db, tenant, incident_id)
    rec = next(
        (r for r in inc.report.get("recommended_actions", []) if r["id"] == body.action_id), None
    )
    if rec is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Action not found")
    if rec["kind"] not in act.EXECUTABLE:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "This step has to be done by hand"
        )
    try:
        params = act.validate(rec["kind"], rec["params"])
    except act.Unsafe as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    agent = db.scalar(
        select(Agent).where(
            Agent.id == uuid.UUID(rec["agent_id"]), Agent.user_id == tenant.owner_id,
            Agent.revoked_at.is_(None),
        )
    )  # fmt: skip
    if agent is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "That device is not available")
    row = db.scalar(
        select(ResponseAction).where(
            ResponseAction.incident_id == inc.id, ResponseAction.agent_id == agent.id,
            ResponseAction.kind == rec["kind"], ResponseAction.params == params,
            ResponseAction.status.in_(("pending", "sent")),
        )
    )  # fmt: skip
    if row is None:
        row = _queue(db, tenant, agent.id, inc.id, rec["kind"], params)
        audit.record(
            db, tenant.owner_id, tenant.user.id, "response_action", rec["kind"], request,
            incident=str(inc.id), params=params,
        )  # fmt: skip
        db.commit()
    return _action_out(row)


@actions_router.post("/{action_id}/undo", status_code=status.HTTP_201_CREATED)
def undo_action(
    action_id: uuid.UUID,
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
) -> dict:
    a = db.scalar(
        select(ResponseAction).where(
            ResponseAction.id == action_id, ResponseAction.user_id == tenant.owner_id
        )
    )
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Action not found")
    if a.kind not in act.UNDO or a.status != "done" or (a.result or {}).get("undone"):
        raise HTTPException(status.HTTP_409_CONFLICT, "This action cannot be undone")
    undo_params = (
        {"ip": a.params["ip"]}
        if a.kind == "block_ip"
        else {"sha256": (a.result or {}).get("sha256")}
    )
    try:
        undo_params = act.validate(act.UNDO[a.kind], undo_params)
    except act.Unsafe as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    row = _queue(db, tenant, a.agent_id, a.incident_id, act.UNDO[a.kind], undo_params)
    a.result = {**(a.result or {}), "undone": True}
    audit.record(
        db, tenant.owner_id, tenant.user.id, "response_undo", act.UNDO[a.kind], request,
        undo_of=str(a.id),
    )  # fmt: skip
    db.commit()
    return _action_out(row)


# ------------------------------------------------------------------ agent side
@agent_router.get("/actions")
def pending_actions(
    agent: Agent = Depends(get_current_agent), db: Session = Depends(get_db)
) -> dict:
    now = datetime.now(UTC)
    rows = db.scalars(
        select(ResponseAction)
        .where(
            ResponseAction.agent_id == agent.id,
            ResponseAction.user_id == agent.user_id,
            (ResponseAction.status == "pending")
            | ((ResponseAction.status == "sent") & (ResponseAction.sent_at < now - REDELIVER)),
        )
        .order_by(ResponseAction.created_at)
        .limit(20)
    ).all()
    for r in rows:
        r.status, r.sent_at = "sent", now
    db.commit()
    return {"actions": [{"id": str(r.id), "kind": r.kind, "params": r.params} for r in rows]}


class ResultBody(BaseModel):
    status: Literal["done", "failed", "refused"]
    detail: str | dict | None = None


@agent_router.post("/actions/{action_id}/result")
def action_result(
    action_id: uuid.UUID,
    body: ResultBody,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
) -> dict:
    a = db.scalar(
        select(ResponseAction).where(
            ResponseAction.id == action_id, ResponseAction.agent_id == agent.id
        )
    )
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Action not found")
    if a.status not in ("pending", "sent"):
        raise HTTPException(status.HTTP_409_CONFLICT, "Result already recorded")
    detail = body.detail
    text = detail if isinstance(detail, str) else str(detail)
    sha = detail.get("sha256") if isinstance(detail, dict) else None
    # CT4-04: the agent writes "quarantined <path> as <sha>"; the path is attacker-chosen, so
    # only a fingerprint at the very end counts.
    sha = sha or (m.group(1) if (m := re.search(r"\b([0-9a-f]{64})\s*$", text)) else None)
    if not (isinstance(sha, str) and act.SHA.match(sha)):
        sha = None
    if isinstance(detail, dict) and len(text) > MAX_RESULT:  # CT4-05: agent-supplied, bounded
        detail = None
    a.status, a.done_at = body.status, datetime.now(UTC)
    a.result = {
        "detail": detail if isinstance(detail, dict) else text[:500],
        **({"sha256": sha} if sha else {}),
    }
    db.commit()
    return {"ok": True}
