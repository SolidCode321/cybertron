import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.db import get_db
from app.models import Alert, User
from app.schemas import AlertOut, AlertPatch, AlertStatus

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertOut])
def list_alerts(
    status_filter: AlertStatus | None = Query(None, alias="status"),
    limit: int = Query(100, ge=1, le=500),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Alert]:
    stmt = select(Alert).where(Alert.user_id == user.id)
    if status_filter is not None:
        stmt = stmt.where(Alert.status == status_filter)
    # Most recently *active* first: an ongoing attack (aggregation v2) stays at the top.
    stmt = stmt.order_by(
        func.coalesce(Alert.last_seen_at, Alert.created_at).desc(), Alert.created_at.desc()
    ).limit(limit)
    return list(db.scalars(stmt).all())


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(
    alert_id: uuid.UUID,
    body: AlertPatch,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Alert:
    alert = db.scalar(select(Alert).where(Alert.id == alert_id, Alert.user_id == user.id))
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    alert.status = body.status
    alert.updated_at = datetime.now(UTC)
    db.commit()
    db.refresh(alert)
    return alert
