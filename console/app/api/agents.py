import uuid
from datetime import UTC, datetime, timedelta

import redis
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.deps import get_current_agent, get_current_user
from app.baseline import baseline_view
from app.core import ratelimit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import AGENT_KEY_PREFIX, ENROLL_PREFIX, hash_secret, new_secret
from app.ingest.stream import get_redis
from app.models import Agent, DeviceBaseline, EnrollmentToken, User
from app.models.base import as_utc
from app.schemas import (
    AgentOut,
    BaselineOut,
    EnrollmentTokenOut,
    EnrollRequest,
    EnrollResponse,
    HeartbeatOut,
    HeartbeatRequest,
)

router = APIRouter(prefix="/agents", tags=["agents"])

ONLINE_WINDOW = timedelta(seconds=120)
KEY_PREFIX_LEN = 12  # "ctk_" + 8 chars, safe to display


def install_command(public_base: str, token: str) -> str:
    return (
        f"curl -fsSL {public_base}/install.sh | sudo bash -s -- "
        f"--console {public_base} --token {token}"
    )


def agent_out(
    agent: Agent, now: datetime | None = None, baseline: BaselineOut | None = None
) -> AgentOut:
    now = now or datetime.now(UTC)
    last_seen = as_utc(agent.last_seen_at)
    online = agent.revoked_at is None and last_seen is not None and now - last_seen <= ONLINE_WINDOW
    return AgentOut(
        id=agent.id,
        name=agent.name,
        hostname=agent.hostname,
        os=agent.os,
        agent_version=agent.agent_version,
        key_prefix=agent.key_prefix,
        created_at=agent.created_at,
        last_seen_at=agent.last_seen_at,
        revoked_at=agent.revoked_at,
        online=online,
        ips=list(agent.ips or []),
        baseline=baseline or BaselineOut(**baseline_view(None, get_settings().baseline_min_flows)),
    )


@router.post(
    "/enrollment-tokens", response_model=EnrollmentTokenOut, status_code=status.HTTP_201_CREATED
)
def create_enrollment_token(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> EnrollmentTokenOut:
    settings = get_settings()
    token = new_secret(ENROLL_PREFIX)
    expires_at = datetime.now(UTC) + timedelta(minutes=settings.enroll_token_ttl_minutes)
    db.add(EnrollmentToken(user_id=user.id, token_hash=hash_secret(token), expires_at=expires_at))
    db.commit()
    return EnrollmentTokenOut(
        token=token,
        expires_at=expires_at,
        install_command=install_command(settings.public_base, token),
    )


@router.post("/enroll", response_model=EnrollResponse, status_code=status.HTTP_201_CREATED)
def enroll(
    body: EnrollRequest,
    request: Request,
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> EnrollResponse:
    ratelimit.hit(
        rds,
        "enroll",
        ratelimit.client_ip(request),
        get_settings().rate_limit_enroll_per_hour,
        3600,
    )
    now = datetime.now(UTC)
    token_hash = hash_secret(body.token)
    # Atomic single-use claim: only one concurrent request can flip used_at from NULL.
    claimed = db.execute(
        update(EnrollmentToken)
        .where(
            EnrollmentToken.token_hash == token_hash,
            EnrollmentToken.used_at.is_(None),
            EnrollmentToken.expires_at > now,
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "Invalid, already used or expired enrollment token"
        )
    token = db.scalar(select(EnrollmentToken).where(EnrollmentToken.token_hash == token_hash))
    assert token is not None

    api_key = new_secret(AGENT_KEY_PREFIX)
    agent = Agent(
        user_id=token.user_id,
        name=body.name,
        hostname=body.hostname,
        os=body.os,
        agent_version=body.agent_version,
        key_hash=hash_secret(api_key),
        key_prefix=api_key[:KEY_PREFIX_LEN],
    )
    db.add(agent)
    db.flush()
    token.agent_id = agent.id
    db.commit()
    return EnrollResponse(
        agent_id=agent.id,
        api_key=api_key,
        ingest_url=f"{get_settings().public_base}/api/v1/ingest/batch",
    )


@router.post("/heartbeat", response_model=HeartbeatOut)
def heartbeat(
    body: HeartbeatRequest,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
) -> HeartbeatOut:
    """Agent self-report: interface IPs + host metadata. Omitted optional fields are kept."""
    agent.ips = body.ips
    if body.hostname is not None:
        agent.hostname = body.hostname
    if body.os is not None:
        agent.os = body.os
    if body.agent_version is not None:
        agent.agent_version = body.agent_version
    agent.last_seen_at = datetime.now(UTC)
    db.commit()
    return HeartbeatOut(ok=True)


@router.get("", response_model=list[AgentOut])
def list_agents(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> list[AgentOut]:
    agents = db.scalars(
        select(Agent).where(Agent.user_id == user.id).order_by(Agent.created_at.desc())
    ).all()
    min_flows = get_settings().baseline_min_flows
    baselines = {
        row.agent_id: row
        for row in db.execute(
            select(
                DeviceBaseline.agent_id,
                DeviceBaseline.status,
                DeviceBaseline.eligible_flows,
                DeviceBaseline.trained_at,
                DeviceBaseline.version,
            ).where(DeviceBaseline.user_id == user.id)
        ).all()
    }
    now = datetime.now(UTC)
    return [
        agent_out(a, now, BaselineOut(**baseline_view(baselines.get(a.id), min_flows)))
        for a in agents
    ]


@router.delete("/{agent_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_agent(
    agent_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    agent = db.scalar(select(Agent).where(Agent.id == agent_id, Agent.user_id == user.id))
    if agent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Agent not found")
    if agent.revoked_at is None:
        agent.revoked_at = datetime.now(UTC)
        db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
