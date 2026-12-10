import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.db import get_db
from app.models import Flow, User
from app.schemas import FlowOut

router = APIRouter(prefix="/flows", tags=["flows"])


@router.get("", response_model=list[FlowOut])
def list_flows(
    limit: int = Query(100, ge=1, le=500),
    agent_id: uuid.UUID | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Flow]:
    stmt = select(Flow).where(Flow.user_id == user.id)
    if agent_id is not None:
        stmt = stmt.where(Flow.agent_id == agent_id)
    stmt = stmt.order_by(Flow.flow_start.desc(), Flow.id.desc()).limit(limit)
    return list(db.scalars(stmt).all())
