from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.agents import ONLINE_WINDOW
from app.api.deps import get_current_user
from app.core.db import get_db
from app.models import Agent, Alert, Flow, User
from app.schemas import StatsOut

router = APIRouter(prefix="/stats", tags=["stats"])


@router.get("", response_model=StatsOut)
def stats(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> StatsOut:
    now = datetime.now(UTC)
    active = (Agent.user_id == user.id, Agent.revoked_at.is_(None))
    agents = db.scalar(select(func.count()).select_from(Agent).where(*active)) or 0
    online = (
        db.scalar(
            select(func.count())
            .select_from(Agent)
            .where(*active, Agent.last_seen_at >= now - ONLINE_WINDOW)
        )
        or 0
    )
    flows_24h = (
        db.scalar(
            select(func.count())
            .select_from(Flow)
            .where(Flow.user_id == user.id, Flow.received_at >= now - timedelta(hours=24))
        )
        or 0
    )
    alerts_open = (
        db.scalar(
            select(func.count())
            .select_from(Alert)
            .where(Alert.user_id == user.id, Alert.status == "open")
        )
        or 0
    )
    return StatsOut(
        agents=agents, agents_online=online, flows_24h=flows_24h, alerts_open=alerts_open
    )
