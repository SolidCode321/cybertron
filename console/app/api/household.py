"""Households, plans/usage, audit log and data export (docs/CONTRACT.md "Phase 2 — SaaS")."""

import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import redis
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response
from fastapi import status as http
from fastapi.encoders import jsonable_encoder
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.agents import agent_out
from app.api.alerts import visible
from app.api.auth import claim_invite, join_household
from app.api.deps import Tenant, get_current_user, get_tenant, household_of, require_writer
from app.api.notifications import prefs_of
from app.api.rules import rule_out
from app.core import audit, mailer, plans, ratelimit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import hash_secret
from app.ingest.stream import get_redis
from app.models import (
    Agent,
    Alert,
    AuditEvent,
    EntityFeedback,
    Flow,
    HostEvent,
    HouseholdMember,
    Incident,
    Invite,
    ResponseAction,
    Rule,
    User,
    Webhook,
)
from app.schemas import (
    AlertOut,
    AuditOut,
    FlowOut,
    HouseholdInviteCreate,
    HouseholdInviteCreated,
    HouseholdInviteOut,
    HouseholdOut,
    HouseholdOwnerOut,
    JoinRequest,
    MemberOut,
    MemberPatch,
    PlanLimits,
    PlanOut,
    UsageOut,
)

router = APIRouter(tags=["household"])

HOUSEHOLD_INVITE_PREFIX = "cth_"
INVITES_PER_HOUR = 20  # emails to arbitrary addresses: capped per inviter
EXPORTS_PER_HOUR = 2
EXPORT_MAX_FLOWS = 100_000


def _count(db: Session, stmt) -> int:
    return db.scalar(stmt) or 0


def _members(db: Session, owner_id: uuid.UUID) -> list[MemberOut]:
    rows = db.execute(
        select(HouseholdMember, User.email)
        .join(User, User.id == HouseholdMember.user_id)
        .where(HouseholdMember.owner_id == owner_id)
        .order_by(HouseholdMember.created_at)
    ).all()
    return [
        MemberOut(user_id=m.user_id, email=email, role=m.role, created_at=m.created_at)
        for m, email in rows
    ]


def _household(db: Session, owner_id: uuid.UUID, role: str) -> HouseholdOut:
    owner = db.get(User, owner_id)
    assert owner is not None
    return HouseholdOut(
        owner=HouseholdOwnerOut(id=owner.id, email=owner.email),
        your_role=role,
        members=_members(db, owner_id),
        plan=owner.plan,
    )


def _pending_invites(owner_id: uuid.UUID):
    return (
        Invite.user_id == owner_id,
        Invite.role.is_not(None),
        Invite.used_at.is_(None),
        Invite.expires_at > datetime.now(UTC),
    )


@router.get("/household", response_model=HouseholdOut)
def get_household(tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)):
    return _household(db, tenant.owner_id, tenant.role)


@router.post(
    "/household/invites", response_model=HouseholdInviteCreated, status_code=http.HTTP_201_CREATED
)
def invite_member(
    body: HouseholdInviteCreate,
    request: Request,
    bg: BackgroundTasks,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
):
    ratelimit.hit(rds, "household-invite", str(tenant.user.id), INVITES_PER_HOUR, 3600)
    used = _count(
        db,
        select(func.count())
        .select_from(HouseholdMember)
        .where(HouseholdMember.owner_id == tenant.owner_id),
    ) + _count(
        db, select(func.count()).select_from(Invite).where(*_pending_invites(tenant.owner_id))
    )
    if used >= plans.limits(tenant.plan)["members"]:
        raise HTTPException(http.HTTP_402_PAYMENT_REQUIRED, "plan_member_limit")
    settings = get_settings()
    code = HOUSEHOLD_INVITE_PREFIX + secrets.token_urlsafe(16)
    invite = Invite(
        user_id=tenant.owner_id,
        code_hash=hash_secret(code),
        expires_at=datetime.now(UTC) + timedelta(days=settings.invite_ttl_days),
        email=body.email,
        role=body.role,
    )
    db.add(invite)
    audit.record(
        db, tenant.owner_id, tenant.user.id, "member_invited", body.email, request, role=body.role
    )
    db.commit()
    link = f"{settings.public_base}/#/join?code={code}"
    bg.add_task(
        mailer.send_email,
        body.email,
        "You are invited to a CyberTron household",
        f"Hello,\n\n{tenant.user.email} invited you to see their home network protection in "
        f"CyberTron. To accept, open:\n\n{link}\n\nThe invitation works for "
        f"{settings.invite_ttl_days} days. If you were not expecting it, you can ignore it.\n",
    )
    return HouseholdInviteCreated(id=invite.id, expires_at=invite.expires_at)


@router.get("/household/invites", response_model=list[HouseholdInviteOut])
def list_member_invites(tenant: Tenant = Depends(require_writer), db: Session = Depends(get_db)):
    return db.scalars(
        select(Invite).where(*_pending_invites(tenant.owner_id)).order_by(Invite.created_at.desc())
    ).all()


@router.delete("/household/invites/{invite_id}", status_code=http.HTTP_204_NO_CONTENT)
def cancel_member_invite(
    invite_id: uuid.UUID, tenant: Tenant = Depends(require_writer), db: Session = Depends(get_db)
) -> Response:
    invite = db.scalar(
        select(Invite).where(
            Invite.id == invite_id, Invite.user_id == tenant.owner_id, Invite.role.is_not(None)
        )
    )
    if invite is None:
        raise HTTPException(http.HTTP_404_NOT_FOUND, "Invite not found")
    db.delete(invite)
    db.commit()
    return Response(status_code=http.HTTP_204_NO_CONTENT)


@router.post("/household/join", response_model=HouseholdOut)
def join(
    body: JoinRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # A member of another household, or an owner with members of their own, cannot join.
    busy = db.scalar(
        select(HouseholdMember.id).where(
            or_(HouseholdMember.user_id == user.id, HouseholdMember.owner_id == user.id)
        )
    )
    if busy is not None:
        raise HTTPException(http.HTTP_409_CONFLICT, "already_member")
    invite = claim_invite(db, body.code, user.id, household_only=True)
    if invite is None:
        db.rollback()
        raise HTTPException(http.HTTP_400_BAD_REQUEST, "invalid_code")
    join_household(db, invite, user, request)
    try:
        db.commit()
    except IntegrityError:  # joined somewhere else concurrently
        db.rollback()
        raise HTTPException(http.HTTP_409_CONFLICT, "already_member") from None
    return _household(db, invite.user_id, invite.role or "viewer")


def _member(db: Session, tenant: Tenant, user_id: uuid.UUID) -> HouseholdMember:
    m = db.scalar(
        select(HouseholdMember).where(
            HouseholdMember.owner_id == tenant.owner_id, HouseholdMember.user_id == user_id
        )
    )
    if m is None:
        raise HTTPException(http.HTTP_404_NOT_FOUND, "Member not found")
    return m


def _email_of(db: Session, user_id: uuid.UUID) -> str | None:
    return db.scalar(select(User.email).where(User.id == user_id))


@router.patch("/household/members/{user_id}", response_model=MemberOut)
def change_member_role(
    user_id: uuid.UUID,
    body: MemberPatch,
    request: Request,
    tenant: Tenant = Depends(get_tenant),
    db: Session = Depends(get_db),
):
    if tenant.role != "owner":
        raise HTTPException(http.HTTP_403_FORBIDDEN, "owner_only")
    m = _member(db, tenant, user_id)
    m.role = body.role
    email = _email_of(db, user_id) or ""
    audit.record(
        db, tenant.owner_id, tenant.user.id, "member_role_changed", email, request, role=body.role
    )
    db.commit()
    return MemberOut(user_id=m.user_id, email=email, role=m.role, created_at=m.created_at)


@router.delete("/household/members/{user_id}", status_code=http.HTTP_204_NO_CONTENT)
def remove_member(
    user_id: uuid.UUID,
    request: Request,
    tenant: Tenant = Depends(get_tenant),
    db: Session = Depends(get_db),
) -> Response:
    m = _member(db, tenant, user_id)
    if user_id != tenant.user.id:  # anyone may leave; removing others needs a writer
        if not tenant.writer:
            raise HTTPException(http.HTTP_403_FORBIDDEN, "read_only")
        if tenant.role == "admin" and m.role == "admin":
            raise HTTPException(http.HTTP_403_FORBIDDEN, "owner_only")
    audit.record(
        db, tenant.owner_id, tenant.user.id, "member_removed", _email_of(db, user_id), request
    )
    db.delete(m)
    db.commit()
    return Response(status_code=http.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------- plans / usage
@router.get("/plans", response_model=list[PlanOut])
def list_plans() -> list[PlanOut]:
    return [PlanOut(plan=name, **limits) for name, limits in plans.PLANS.items()]


@router.get("/usage", response_model=UsageOut)
def usage(tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)) -> UsageOut:
    now = datetime.now(UTC)
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    lim = plans.limits(tenant.plan)

    def flows_since(t: datetime) -> int:
        return _count(
            db,
            select(func.count())
            .select_from(Flow)
            .where(Flow.user_id == tenant.owner_id, Flow.received_at >= t),
        )

    return UsageOut(
        plan=tenant.plan,
        limits=PlanLimits(**{k: lim[k] for k in PlanLimits.model_fields}),
        devices=_count(
            db,
            select(func.count())
            .select_from(Agent)
            .where(Agent.user_id == tenant.owner_id, Agent.revoked_at.is_(None)),
        ),
        members=_count(
            db,
            select(func.count())
            .select_from(HouseholdMember)
            .where(HouseholdMember.owner_id == tenant.owner_id),
        ),
        flows_today=flows_since(midnight),
        flows_30d=flows_since(now - timedelta(days=30)),
    )


# ---------------------------------------------------------------- audit log
def _audit_rows(db: Session, owner_id: uuid.UUID, limit: int, before: datetime | None = None):
    stmt = (
        select(AuditEvent, User.email)
        .outerjoin(User, User.id == AuditEvent.actor_id)
        .where(AuditEvent.owner_id == owner_id)
    )
    if before is not None:
        stmt = stmt.where(AuditEvent.created_at < before)
    rows = db.execute(stmt.order_by(AuditEvent.created_at.desc()).limit(limit)).all()
    return [
        AuditOut(
            id=e.id,
            created_at=e.created_at,
            action=e.action,
            actor_id=e.actor_id,
            actor_email=email,
            target=e.target,
            ip=e.ip,
            meta=e.meta,
        )
        for e, email in rows
    ]


@router.get("/audit", response_model=list[AuditOut])
def list_audit(
    limit: int = Query(100, ge=1, le=500),
    before: datetime | None = None,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
):
    return _audit_rows(db, tenant.owner_id, limit, before)


# ---------------------------------------------------------------- GDPR export
def _dump(row, *skip: str) -> dict:
    """Every column of a row as JSON types."""
    return jsonable_encoder(
        {c.key: getattr(row, c.key) for c in row.__table__.columns if c.key not in skip}
    )


@router.get("/account/export")
def export_account(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> Response:
    ratelimit.hit(rds, "export", str(user.id), EXPORTS_PER_HOUR, 3600)
    owner_id, role = household_of(db, user.id)
    data: dict = {
        "exported_at": datetime.now(UTC).isoformat(),
        "profile": {
            "id": str(user.id),
            "email": user.email,
            "display_name": user.display_name,
            "created_at": user.created_at.isoformat(),
            "email_verified": user.email_verified_at is not None,
            "totp_enabled": user.totp_enabled,
            "google_account_id": user.google_sub,
            "plan": user.plan,
        },
        "membership": None if role == "owner" else {"owner_id": str(owner_id), "role": role},
        "notification_prefs": prefs_of(db, user.id).model_dump(),
    }
    if role != "owner":
        mine = select(AuditEvent).where(AuditEvent.actor_id == user.id)
        data["my_activity"] = [_dump(e, "owner_id") for e in db.scalars(mine)]
    if role == "owner":
        cutoff = plans.history_cutoff(user.plan)
        agents = db.scalars(select(Agent).where(Agent.user_id == user.id)).all()
        rules = db.scalars(select(Rule).where(Rule.user_id == user.id)).all()
        alerts = db.scalars(select(Alert).where(Alert.user_id == user.id, visible(user.plan))).all()
        flows = db.scalars(
            select(Flow)
            .where(Flow.user_id == user.id, Flow.received_at >= cutoff)
            .order_by(Flow.received_at.desc(), Flow.id.desc())
            .limit(EXPORT_MAX_FLOWS)
        ).all()
        data["household"] = {
            "members": [m.model_dump(mode="json") for m in _members(db, user.id)],
            "devices": [agent_out(a).model_dump(mode="json") for a in agents],
            "rules": [rule_out(r).model_dump(mode="json", by_alias=True) for r in rules],
            "alerts": [AlertOut.model_validate(a).model_dump(mode="json") for a in alerts],
            "audit": [
                a.model_dump(mode="json") for a in _audit_rows(db, user.id, EXPORT_MAX_FLOWS)
            ],
            "flows": [
                FlowOut.model_validate(f).model_dump(mode="json")
                | {"src_mac": f.src_mac, "process": f.process}
                for f in flows
            ],
            "programs_and_files": [
                _dump(e)
                for e in db.scalars(
                    select(HostEvent)
                    .where(HostEvent.user_id == user.id, HostEvent.received_at >= cutoff)
                    .order_by(HostEvent.received_at.desc(), HostEvent.id.desc())
                    .limit(EXPORT_MAX_FLOWS)
                )
            ],
            "incidents": [
                _dump(i)
                for i in db.scalars(
                    select(Incident).where(
                        Incident.user_id == user.id, Incident.last_seen >= cutoff
                    )
                )
            ],
            "actions": [
                _dump(a)
                for a in db.scalars(select(ResponseAction).where(ResponseAction.user_id == user.id))
            ],
            "marked_as_fine": list(
                db.scalars(select(EntityFeedback.entity).where(EntityFeedback.user_id == user.id))
            ),
            "webhook_url": db.scalar(select(Webhook.url).where(Webhook.owner_id == user.id)),
        }
    audit.record(db, owner_id, user.id, "data_exported", None, request)
    db.commit()
    return Response(
        json.dumps(data),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="cybertron-export.json"'},
    )
