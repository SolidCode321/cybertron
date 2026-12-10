from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.ingest.stream import get_redis

router = APIRouter(tags=["health"])


@router.get("/health")
def health(db: Session = Depends(get_db), redis_client=Depends(get_redis)) -> JSONResponse:
    db_ok = redis_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:  # noqa: BLE001 - any failure means "down"
        db.rollback()
    try:
        redis_ok = bool(redis_client.ping())
    except Exception:  # noqa: BLE001
        redis_ok = False
    ok = db_ok and redis_ok
    return JSONResponse(
        status_code=200 if ok else 503,
        content={"status": "ok" if ok else "degraded", "db": db_ok, "redis": redis_ok},
    )
