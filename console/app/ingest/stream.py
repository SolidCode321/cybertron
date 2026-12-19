"""Redis Streams plumbing for the ingest pipeline (API producer side)."""

import json
import uuid
from collections.abc import Sequence
from functools import lru_cache

import redis

from app.core.config import get_settings


@lru_cache
def _client_for(url: str) -> redis.Redis:
    return redis.Redis.from_url(
        url, decode_responses=True, socket_connect_timeout=3, socket_timeout=5
    )


def get_redis() -> redis.Redis:
    """FastAPI dependency / helper returning a shared Redis client (str responses)."""
    return _client_for(get_settings().redis_url)


def publish_flows(
    client: redis.Redis,
    user_id: uuid.UUID,
    agent_id: uuid.UUID,
    flows: Sequence[dict],
) -> str:
    """XADD one message carrying a batch of flow records. Returns the entry id."""
    settings = get_settings()
    return client.xadd(
        settings.flow_stream,
        {
            "user_id": str(user_id),
            "agent_id": str(agent_id),
            # allow_nan=False: non-finite numbers are not JSON and would poison the worker (CT-01).
            "flows": json.dumps(list(flows), separators=(",", ":"), allow_nan=False),
        },
        maxlen=settings.flow_stream_maxlen,
        approximate=True,
    )


def publish_host(
    client: redis.Redis, user_id: uuid.UUID, agent_id: uuid.UUID, events: Sequence[dict]
) -> str:
    settings = get_settings()
    return client.xadd(
        settings.host_stream,
        {
            "user_id": str(user_id),
            "agent_id": str(agent_id),
            "events": json.dumps(list(events), separators=(",", ":"), allow_nan=False),
        },
        maxlen=settings.flow_stream_maxlen,
        approximate=True,
    )
