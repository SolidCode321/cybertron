import uuid
from datetime import UTC, datetime, timedelta

import redis
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.api.deps import Tenant, get_current_agent, get_tenant, require_writer
from app.baseline import baseline_view
from app.core import audit, plans, ratelimit, revdns
from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import AGENT_KEY_PREFIX, ENROLL_PREFIX, hash_secret, new_secret
from app.host_schemas import ProcessOut, WebsiteOut
from app.ingest.stream import get_redis
from app.models import Agent, DeviceBaseline, EnrollmentToken, Flow, HostEvent, User
from app.models.base import as_utc
from app.retention import erase_agent
from app.schemas import (
    AgentOut,
    AgentPatch,
    BaselineOut,
    EnrollmentTokenOut,
    EnrollRequest,
    EnrollResponse,
    HeartbeatOut,
    HeartbeatRequest,
)

router = APIRouter(prefix="/agents", tags=["agents"])

ONLINE_WINDOW = timedelta(seconds=180)  # 3 agent heartbeats (60 s each)
KEY_PREFIX_LEN = 12  # "ctk_" + 8 chars, safe to display


def install_command(public_base: str, token: str) -> str:
    return (
        f"curl -fsSL {public_base}/install.sh | sudo bash -s -- "
        f"--console {public_base} --token {token}"
    )


def install_commands(public_base: str, token: str) -> dict[str, str]:
    """One-liners per OS for the "Add a device" dialog (macOS uses the same install.sh)."""
    unix = install_command(public_base, token)
    windows = (
        "[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; "
        f"& ([scriptblock]::Create((irm {public_base}/install.ps1))) "
        f"-Console {public_base} -Token {token}"
    )
    return {"linux": unix, "macos": unix, "windows": windows}


def app_downloads(folder: str) -> dict[str, str]:
    if not folder:
        return {}
    base = folder.rstrip("/")
    return {"macos": f"{base}/CyberTron.dmg", "windows": f"{base}/CyberTron-Setup.exe"}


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
        capture=dict(agent.capture or {}),
        baseline=baseline or BaselineOut(**baseline_view(None, get_settings().baseline_min_flows)),
    )


def _device_limit_reached(db: Session, owner_id: uuid.UUID) -> bool:
    plan = db.scalar(select(User.plan).where(User.id == owner_id)) or "free"
    active = db.scalar(
        select(func.count())
        .select_from(Agent)
        .where(Agent.user_id == owner_id, Agent.revoked_at.is_(None))
    )
    return (active or 0) >= plans.limits(plan)["devices"]


def _plan_device_limit() -> HTTPException:
    return HTTPException(status.HTTP_402_PAYMENT_REQUIRED, "plan_device_limit")


@router.post(
    "/enrollment-tokens", response_model=EnrollmentTokenOut, status_code=status.HTTP_201_CREATED
)
def create_enrollment_token(
    tenant: Tenant = Depends(require_writer), db: Session = Depends(get_db)
) -> EnrollmentTokenOut:
    settings = get_settings()
    if _device_limit_reached(db, tenant.owner_id):
        raise _plan_device_limit()
    token = new_secret(ENROLL_PREFIX)
    expires_at = datetime.now(UTC) + timedelta(minutes=settings.enroll_token_ttl_minutes)
    db.add(
        EnrollmentToken(
            user_id=tenant.owner_id, token_hash=hash_secret(token), expires_at=expires_at
        )
    )
    db.commit()
    return EnrollmentTokenOut(
        token=token,
        expires_at=expires_at,
        install_command=install_command(settings.public_base, token),
        install_commands=install_commands(settings.public_base, token),
        app_downloads=app_downloads(settings.desktop_app_url),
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
    # Checked again here: several tokens made under the limit must not add devices beyond it.
    if _device_limit_reached(db, token.user_id):
        db.rollback()  # the token stays usable once a device is removed
        raise _plan_device_limit()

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
    audit.record(db, token.user_id, None, "device_added", agent.name, request)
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
    if body.capture is not None:
        agent.capture = body.capture.model_dump(exclude_none=True)
    agent.last_seen_at = datetime.now(UTC)
    db.commit()
    return HeartbeatOut(ok=True)


@router.post("/unenroll", status_code=status.HTTP_204_NO_CONTENT)
def unenroll(
    request: Request, agent: Agent = Depends(get_current_agent), db: Session = Depends(get_db)
) -> Response:
    """Called by the uninstaller with the agent's own key: this device stops being protected."""
    agent.revoked_at = datetime.now(UTC)
    audit.record(db, agent.user_id, None, "device_removed", agent.name, request)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def _baseline_rows(db: Session, owner_id: uuid.UUID, agent_id: uuid.UUID | None = None):
    stmt = select(
        DeviceBaseline.agent_id,
        DeviceBaseline.status,
        DeviceBaseline.eligible_flows,
        DeviceBaseline.trained_at,
        DeviceBaseline.version,
    ).where(DeviceBaseline.user_id == owner_id)
    if agent_id is not None:
        stmt = stmt.where(DeviceBaseline.agent_id == agent_id)
    return {row.agent_id: row for row in db.execute(stmt).all()}


@router.get("", response_model=list[AgentOut])
def list_agents(
    tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)
) -> list[AgentOut]:
    agents = db.scalars(
        select(Agent).where(Agent.user_id == tenant.owner_id).order_by(Agent.created_at.desc())
    ).all()
    min_flows = get_settings().baseline_min_flows
    baselines = _baseline_rows(db, tenant.owner_id)
    now = datetime.now(UTC)
    return [
        agent_out(a, now, BaselineOut(**baseline_view(baselines.get(a.id), min_flows)))
        for a in agents
    ]


def _own_agent(db: Session, tenant: Tenant, agent_id: uuid.UUID) -> Agent:
    agent = db.scalar(select(Agent).where(Agent.id == agent_id, Agent.user_id == tenant.owner_id))
    if agent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Agent not found")
    return agent


@router.patch("/{agent_id}", response_model=AgentOut)
def rename_agent(
    agent_id: uuid.UUID,
    body: AgentPatch,
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
) -> AgentOut:
    agent = _own_agent(db, tenant, agent_id)
    old_name, agent.name = agent.name, body.name
    audit.record(
        db, tenant.owner_id, tenant.user.id, "device_renamed", body.name, request, old=old_name
    )
    db.commit()
    row = _baseline_rows(db, tenant.owner_id, agent.id).get(agent.id)
    return agent_out(
        agent, baseline=BaselineOut(**baseline_view(row, get_settings().baseline_min_flows))
    )


@router.delete("/{agent_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_agent(
    agent_id: uuid.UUID,
    request: Request,
    erase: bool = False,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
) -> Response:
    """Stop accepting data from this device; ``erase`` also deletes everything it ever sent."""
    agent = _own_agent(db, tenant, agent_id)
    if erase:
        audit.record(db, tenant.owner_id, tenant.user.id, "device_erased", agent.name, request)
        erase_agent(db, agent.id)
        db.commit()
    elif agent.revoked_at is None:
        agent.revoked_at = datetime.now(UTC)
        audit.record(db, tenant.owner_id, tenant.user.id, "device_removed", agent.name, request)
        db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{agent_id}/processes", response_model=list[ProcessOut])
def list_processes(
    agent_id: uuid.UUID,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=10_000),
    tenant: Tenant = Depends(get_tenant),
    db: Session = Depends(get_db),
) -> list[ProcessOut]:
    """Latest observation of each process seen in the last 24 h, newest first."""
    _own_agent(db, tenant, agent_id)
    rows = db.scalars(
        select(HostEvent)
        .where(
            HostEvent.user_id == tenant.owner_id,
            HostEvent.agent_id == agent_id,
            HostEvent.kind == "process",
            HostEvent.ts >= datetime.now(UTC) - timedelta(hours=24),
        )
        .order_by(HostEvent.ts.desc())
        .limit(5000)  # shortcut: dedupe in Python over the latest 5000 rows
    )
    seen: set[tuple] = set()
    out: list[ProcessOut] = []
    for r in rows:
        d = r.data
        ident = (d.get("pid"), d.get("start_ms"))
        if ident in seen:
            continue
        seen.add(ident)
        out.append(
            ProcessOut(
                id=r.id,
                ts=int(as_utc(r.ts).timestamp() * 1000),
                connections=len(d.get("connections") or []),
                verdict=r.verdict,
                **{
                    k: d.get(k)
                    for k in ProcessOut.model_fields
                    if k in d and k not in ("id", "ts", "connections", "verdict")
                },
            )
        )
    return out[offset : offset + limit]


WEB_PORTS = (80, 443, 8080, 8443)


@router.get("/{agent_id}/websites", response_model=list[WebsiteOut])
def list_websites(
    agent_id: uuid.UUID,
    hours: int = Query(24, ge=1, le=168),
    limit: int = Query(50, ge=1, le=200),
    tenant: Tenant = Depends(get_tenant),
    db: Session = Depends(get_db),
) -> list[WebsiteOut]:
    """Websites this device talked to in the last ``hours``, busiest first. The name is the TLS
    server name (SNI) the device asked for; connections that carried none (QUIC/HTTP3, plain IP)
    are grouped by address and reverse-DNS resolved on the console, best-effort."""
    _own_agent(db, tenant, agent_id)
    since = datetime.now(UTC) - timedelta(hours=hours)
    scope = (Flow.user_id == tenant.owner_id, Flow.agent_id == agent_id, Flow.flow_start >= since)

    cols = (func.count(), func.max(Flow.flow_end), func.sum(Flow.bytes))
    named = db.execute(
        select(Flow.server_name, *cols)
        .where(*scope, Flow.server_name.is_not(None))
        .group_by(Flow.server_name)
    ).all()
    ip_rows = db.execute(
        select(Flow.dst_ip, *cols)
        .where(*scope, Flow.server_name.is_(None), Flow.dst_port.in_(WEB_PORTS))
        .group_by(Flow.dst_ip)
        .order_by(func.count().desc())
        .limit(40)  # only the busiest IP-only destinations are worth a DNS lookup
    ).all()
    names = revdns.resolve([r[0] for r in ip_rows])

    agg: dict[str, dict] = {}

    def add(host: str, hits: int, last, nbytes, resolved: bool) -> None:
        e = agg.setdefault(host, dict(host=host, hits=0, last_ms=0, bytes=0, resolved=resolved))
        e["hits"] += int(hits)
        e["bytes"] += int(nbytes or 0)
        if last is not None:
            e["last_ms"] = max(e["last_ms"], int(as_utc(last).timestamp() * 1000))

    for sn, hits, last, nbytes in named:
        add(sn, hits, last, nbytes, False)
    for ip, hits, last, nbytes in ip_rows:
        host = names.get(ip, ip)
        add(host, hits, last, nbytes, host != ip)

    items = sorted(agg.values(), key=lambda e: e["hits"], reverse=True)[:limit]
    return [WebsiteOut(**e) for e in items]
