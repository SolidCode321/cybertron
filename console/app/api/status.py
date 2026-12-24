"""Public ``GET /status`` (docs/CONTRACT.md "Status"): component health only, no tenant data."""

import time
from datetime import UTC, datetime

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.detection.models import ModelBundle, get_model_bundle
from app.ingest.stream import get_redis

router = APIRouter(tags=["status"])

CACHE_S = 10.0
HEARTBEAT_MAX_AGE_S = 120
_cache: dict = {}  # {"at": monotonic, "body": dict}; per process


def _check(fn) -> bool:
    try:
        return bool(fn())
    except Exception:  # noqa: BLE001 - any failure means "down"
        return False


@router.get("/privacy-info")
def privacy_info() -> dict:
    """Operator details for the public privacy notice (set in deploy/.env)."""
    s = get_settings()
    return {
        "controller": s.controller_name,
        "email": s.privacy_email,
        "region": s.hosting_region,
        "email_provider": s.email_provider,
        "google": bool(s.google_client_id),
    }


@router.get("/status")
def public_status(
    db: Session = Depends(get_db),
    rds=Depends(get_redis),
    bundle: ModelBundle = Depends(get_model_bundle),
) -> dict:
    if _cache and time.monotonic() - _cache["at"] < CACHE_S:
        return _cache["body"]
    database = _check(lambda: db.execute(text("SELECT 1")))
    if not database:
        db.rollback()
    queue = _check(rds.ping)
    beat = _check(lambda: time.time() - float(rds.get("worker:heartbeat")) < HEARTBEAT_MAX_AGE_S)
    ok = {
        "api": True,
        "database": database,
        "queue": queue,
        "worker": beat,
        "detection_model": bundle.loaded,
    }
    status = "down" if not (database and queue) else "ok" if all(ok.values()) else "degraded"
    body = {
        "status": status,
        "components": {k: "ok" if v else "down" for k, v in ok.items()},
        "model_version": bundle.info().get("model_version"),
        "checked_at": datetime.now(UTC).isoformat(),
    }
    _cache.update(at=time.monotonic(), body=body)
    return body
