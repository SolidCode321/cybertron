import logging
from datetime import UTC, datetime, timedelta

import redis
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_agent
from app.core import ratelimit
from app.core.config import get_settings
from app.core.db import get_db
from app.host_schemas import HostBatch
from app.ingest.stream import get_redis, publish_flows, publish_host
from app.models import Agent
from app.models.base import as_utc
from app.schemas import FlowRecord, IngestAccepted, IngestBatch

log = logging.getLogger("cybertron.ingest")

router = APIRouter(prefix="/ingest", tags=["ingest"])

# Avoid a DB write per batch for chatty agents; "online" uses a 120 s window anyway.
LAST_SEEN_RESOLUTION = timedelta(seconds=10)
MAX_HOST_BODY = 1024 * 1024


def _ingest_budget(
    request: Request,
    agent: Agent = Depends(get_current_agent),
    redis_client=Depends(get_redis),
) -> None:
    """CT4-01: per-agent byte budget per minute; the agent keeps data and retries on 429."""
    cost = int(request.headers.get("content-length") or MAX_HOST_BODY)
    limit = get_settings().ingest_bytes_per_minute
    ratelimit.hit(redis_client, "ingest-bytes", str(agent.id), limit, 60, cost=cost)


def _accept(
    flows: list[FlowRecord], agent: Agent, db: Session, redis_client, publish=publish_flows
) -> IngestAccepted:
    payload = [f.model_dump(exclude_none=True) for f in flows]
    try:
        publish(redis_client, agent.user_id, agent.id, payload)
    except Exception as exc:  # redis.RedisError, connection errors, ...
        # CT3-03: Redis runs with --maxmemory + noeviction, so a full ingest buffer refuses
        # the write ("OOM command not allowed ...") instead of silently dropping flows. The
        # agent keeps the batch in its local buffer and retries on 503.
        if isinstance(exc, redis.exceptions.OutOfMemoryError):
            log.warning("ingest buffer full (Redis maxmemory reached); asking agent to retry")
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Ingest queue unavailable, retry later",
            headers={"Retry-After": "30"},
        ) from exc
    now = datetime.now(UTC)
    last_seen = as_utc(agent.last_seen_at)
    if last_seen is None or now - last_seen >= LAST_SEEN_RESOLUTION:
        agent.last_seen_at = now
        db.commit()
    return IngestAccepted(accepted=len(payload))


@router.post(
    "",
    response_model=IngestAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(_ingest_budget)],
)
def ingest_one(
    flow: FlowRecord,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
    redis_client=Depends(get_redis),
) -> IngestAccepted:
    return _accept([flow], agent, db, redis_client)


@router.post(
    "/batch",
    response_model=IngestAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(_ingest_budget)],
)
def ingest_batch(
    batch: IngestBatch,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
    redis_client=Depends(get_redis),
) -> IngestAccepted:
    return _accept(batch.flows, agent, db, redis_client)


def _host_size_limit(request: Request) -> None:
    # shortcut: trusts Content-Length (the reverse proxy caps chunked bodies), fine for now.
    if int(request.headers.get("content-length") or 0) > MAX_HOST_BODY:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Batch too large")


@router.post(
    "/host",
    response_model=IngestAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(_host_size_limit), Depends(_ingest_budget)],
)
def ingest_host(
    batch: HostBatch,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
    redis_client=Depends(get_redis),
) -> IngestAccepted:
    return _accept(batch.events, agent, db, redis_client, publish=publish_host)
