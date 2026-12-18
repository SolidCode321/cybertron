"""Tier-1 rules API + alert promotion (the feedback loop). See docs/CONTRACT.md, Phase 1b.

Rule changes invalidate the rule cache of every detection engine in *this* process
immediately; the worker (separate process) picks them up within its 30 s cache TTL.
"""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.deps import Tenant, get_tenant, require_writer
from app.core import audit
from app.core.db import get_db
from app.detection.engine import invalidate_rule_caches
from app.models import Agent, Alert, Flow, Rule
from app.schemas import (
    RULE_TOO_BROAD,
    AlertOut,
    PromoteOut,
    PromoteRequest,
    RuleCreate,
    RuleOut,
    RulePatch,
    allow_rule_too_broad,
    normalize_rule_value,
)

router = APIRouter(prefix="/rules", tags=["rules"])
promote_router = APIRouter(prefix="/alerts", tags=["alerts"])


def rule_out(rule: Rule) -> RuleOut:
    return RuleOut(
        id=rule.id,
        action=rule.action,
        field=rule.field,
        value=rule.value,
        reason=rule.reason,
        source=rule.source,
        enabled=rule.enabled,
        created_at=rule.created_at,
        is_global=rule.user_id is None,
        agent_id=rule.agent_id,
    )


def _own_rule(db: Session, tenant: Tenant, rule_id: uuid.UUID) -> Rule:
    rule = db.scalar(select(Rule).where(Rule.id == rule_id, Rule.user_id == tenant.owner_id))
    if rule is None:  # also for global rules: read-only for tenants
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Rule not found")
    return rule


def _check_breadth(action: str, field: str, value: str) -> None:
    """CT3-01: an allow rule may cover one computer / small network / one site, never more."""
    if action == "allow" and allow_rule_too_broad(field, value):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, RULE_TOO_BROAD)


def _own_agent_id(db: Session, tenant: Tenant, agent_id: uuid.UUID) -> uuid.UUID:
    found = db.scalar(
        select(Agent.id).where(Agent.id == agent_id, Agent.user_id == tenant.owner_id)
    )
    if found is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Agent not found")
    return found


def _audit_rule(db: Session, tenant: Tenant, action: str, rule: Rule, request: Request) -> None:
    audit.record(
        db,
        tenant.owner_id,
        tenant.user.id,
        action,
        f"{rule.action} {rule.field}={rule.value}",
        request,
        rule_id=str(rule.id),
        enabled=rule.enabled,
    )


@router.get("", response_model=list[RuleOut])
def list_rules(tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(Rule)
        .where(or_(Rule.user_id == tenant.owner_id, Rule.user_id.is_(None)))
        .order_by(Rule.created_at.desc())
    ).all()
    return [rule_out(r) for r in rows]


@router.post("", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
def create_rule(
    body: RuleCreate,
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
):
    _check_breadth(body.action, body.field, str(body.value))
    agent_id = _own_agent_id(db, tenant, body.agent_id) if body.agent_id is not None else None
    rule = Rule(
        user_id=tenant.owner_id,
        agent_id=agent_id,
        action=body.action,
        field=body.field,
        value=str(body.value),
        reason=body.reason,
        source="manual",
        enabled=True,
    )
    db.add(rule)
    db.flush()
    _audit_rule(db, tenant, "rule_created", rule, request)
    db.commit()
    db.refresh(rule)
    invalidate_rule_caches(tenant.owner_id)
    return rule_out(rule)


@router.patch("/{rule_id}", response_model=RuleOut)
def patch_rule(
    rule_id: uuid.UUID,
    body: RulePatch,
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
):
    rule = _own_rule(db, tenant, rule_id)
    rule.enabled = body.enabled
    _audit_rule(db, tenant, "rule_updated", rule, request)
    db.commit()
    db.refresh(rule)
    invalidate_rule_caches(tenant.owner_id)
    return rule_out(rule)


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: uuid.UUID,
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
) -> Response:
    rule = _own_rule(db, tenant, rule_id)
    _audit_rule(db, tenant, "rule_deleted", rule, request)
    db.delete(rule)
    db.commit()
    invalidate_rule_caches(tenant.owner_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@promote_router.post(
    "/{alert_id}/promote", response_model=PromoteOut, status_code=status.HTTP_201_CREATED
)
def promote_alert(
    alert_id: uuid.UUID,
    body: PromoteRequest,
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
):
    """Turn an alert into a Tier-1 rule: deny = confirmed attack, allow = false positive."""
    owner_id = tenant.owner_id
    alert = db.scalar(select(Alert).where(Alert.id == alert_id, Alert.user_id == owner_id))
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")

    if body.field == "server_name":
        raw = None
        if alert.flow_id is not None:
            raw = db.scalar(
                select(Flow.server_name).where(Flow.id == alert.flow_id, Flow.user_id == owner_id)
            )
    else:
        raw = getattr(alert, body.field)
    if not raw:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"Alert has no {body.field} to promote"
        )
    try:
        value = normalize_rule_value(body.field, raw)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    _check_breadth(body.action, body.field, value)

    # Default scope: a confirmed threat is flagged on every device; a false positive is only
    # silenced on the device that raised it (docs/CONTRACT.md, Phase 1c-a).
    scope = body.scope or ("all" if body.action == "deny" else "device")
    agent_id = alert.agent_id if scope == "device" else None

    duplicate = db.scalar(
        select(Rule.id).where(
            Rule.user_id == owner_id,
            Rule.action == body.action,
            Rule.field == body.field,
            Rule.value == value,
            Rule.agent_id.is_(None) if agent_id is None else Rule.agent_id == agent_id,
            Rule.enabled.is_(True),
        )
    )
    if duplicate is not None:
        where = "all devices" if agent_id is None else "this device"
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"An enabled {body.action} rule {body.field}={value} for {where} exists",
        )

    rule = Rule(
        user_id=owner_id,
        agent_id=agent_id,
        action=body.action,
        field=body.field,
        value=value,
        reason=f"Promoted from alert {alert.id}: {alert.reason}"[:512],
        source="promoted",
        enabled=True,
    )
    db.add(rule)
    alert.status = "resolved" if body.action == "deny" else "false_positive"
    alert.updated_at = datetime.now(UTC)
    db.flush()
    _audit_rule(db, tenant, "rule_created", rule, request)
    audit.record(
        db, owner_id, tenant.user.id, "alert_updated", str(alert.id), request, status=alert.status
    )
    db.commit()
    db.refresh(rule)
    db.refresh(alert)
    invalidate_rule_caches(owner_id)
    return PromoteOut(rule=rule_out(rule), alert=AlertOut.model_validate(alert))
