"""Operator endpoints (docs/CONTRACT.md "Admin"). Anyone but an admin gets a plain 404."""

import uuid
from datetime import UTC, datetime, timedelta

import redis
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import bearer, get_current_claims
from app.core import audit
from app.core.db import get_db
from app.ingest.stream import get_redis
from app.models import Agent, Flow, HouseholdMember, User
from app.schemas import AdminHouseholdOut, AdminHouseholdPatch

router = APIRouter(prefix="/admin", tags=["admin"], include_in_schema=False)


def require_admin(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> User:
    try:
        user, _ = get_current_claims(request, creds, db, rds)
    except HTTPException:
        user = None
    if user is None or not user.is_admin:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")
    return user


def _rows(db: Session, *where) -> list[AdminHouseholdOut]:
    since = datetime.now(UTC) - timedelta(hours=24)
    devices = (
        select(func.count())
        .select_from(Agent)
        .where(Agent.user_id == User.id, Agent.revoked_at.is_(None))
        .scalar_subquery()
    )
    members = (
        select(func.count())
        .select_from(HouseholdMember)
        .where(HouseholdMember.owner_id == User.id)
        .scalar_subquery()
    )
    flows = (
        select(func.count())
        .select_from(Flow)
        .where(Flow.user_id == User.id, Flow.received_at >= since)
        .scalar_subquery()
    )
    rows = db.execute(
        select(User, devices, members, flows)
        .where(*where)
        .order_by(User.created_at.desc())
        .limit(200)
    ).all()
    return [
        AdminHouseholdOut(
            owner_id=u.id,
            email=u.email,
            plan=u.plan,
            devices=d or 0,
            members=m or 0,
            flows_24h=f or 0,
            created_at=u.created_at,
            disabled=u.disabled_at is not None,
        )
        for u, d, m, f in rows
    ]


@router.get("/households", response_model=list[AdminHouseholdOut])
def list_households(
    q: str | None = Query(None, max_length=320),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    # Members of another household have no household of their own to manage.
    where = [User.id.not_in(select(HouseholdMember.user_id))]
    if q:
        where.append(User.email.contains(q.strip().lower(), autoescape=True))
    return _rows(db, *where)


@router.patch("/households/{owner_id}", response_model=AdminHouseholdOut)
def patch_household(
    owner_id: uuid.UUID,
    body: AdminHouseholdPatch,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    owner = db.get(User, owner_id)
    if owner is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")
    if body.plan is not None and body.plan != owner.plan:
        audit.record(
            db,
            owner.id,
            admin.id,
            "plan_changed",
            owner.email,
            request,
            old=owner.plan,
            new=body.plan,
        )
        owner.plan = body.plan
    if body.disabled is not None and body.disabled != (owner.disabled_at is not None):
        owner.disabled_at = datetime.now(UTC) if body.disabled else None
        action = "account_disabled" if body.disabled else "account_enabled"
        audit.record(db, owner.id, admin.id, action, owner.email, request)
    db.commit()
    return _rows(db, User.id == owner.id)[0]
