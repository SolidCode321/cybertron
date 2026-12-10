from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_agent
from app.core.db import get_db
from app.ingest.stream import get_redis, publish_flows
from app.models import Agent
from app.models.base import as_utc
from app.schemas import FlowRecord, IngestAccepted, IngestBatch

router = APIRouter(prefix="/ingest", tags=["ingest"])

# Avoid a DB write per batch for chatty agents; "online" uses a 120 s window anyway.
LAST_SEEN_RESOLUTION = timedelta(seconds=10)


def _accept(flows: list[FlowRecord], agent: Agent, db: Session, redis_client) -> IngestAccepted:
    payload = [f.model_dump(exclude_none=True) for f in flows]
    try:
        publish_flows(redis_client, agent.user_id, agent.id, payload)
    except Exception as exc:  # redis.RedisError, connection errors, ...
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "Ingest queue unavailable, retry later"
        ) from exc
    now = datetime.now(UTC)
    last_seen = as_utc(agent.last_seen_at)
    if last_seen is None or now - last_seen >= LAST_SEEN_RESOLUTION:
        agent.last_seen_at = now
        db.commit()
    return IngestAccepted(accepted=len(payload))


@router.post("", response_model=IngestAccepted, status_code=status.HTTP_202_ACCEPTED)
def ingest_one(
    flow: FlowRecord,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
    redis_client=Depends(get_redis),
) -> IngestAccepted:
    return _accept([flow], agent, db, redis_client)


@router.post("/batch", response_model=IngestAccepted, status_code=status.HTTP_202_ACCEPTED)
def ingest_batch(
    batch: IngestBatch,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
    redis_client=Depends(get_redis),
) -> IngestAccepted:
    return _accept(batch.flows, agent, db, redis_client)
