import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import Tenant, get_tenant, require_writer
from app.core import audit, plans
from app.core.db import get_db
from app.detection.host import mark_normal
from app.models import Alert
from app.schemas import AlertOut, AlertPatch, AlertStatus

router = APIRouter(prefix="/alerts", tags=["alerts"])


def visible(plan: str):
    """Alerts active within the plan's history window."""
    return func.coalesce(Alert.last_seen_at, Alert.created_at) >= plans.history_cutoff(plan)


@router.get("", response_model=list[AlertOut])
def list_alerts(
    status_filter: AlertStatus | None = Query(None, alias="status"),
    limit: int = Query(100, ge=1, le=500),
    tenant: Tenant = Depends(get_tenant),
    db: Session = Depends(get_db),
) -> list[Alert]:
    stmt = select(Alert).where(Alert.user_id == tenant.owner_id, visible(tenant.plan))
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
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
) -> Alert:
    alert = db.scalar(select(Alert).where(Alert.id == alert_id, Alert.user_id == tenant.owner_id))
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    alert.status = body.status
    alert.updated_at = datetime.now(UTC)
    audit.record(
        db,
        tenant.owner_id,
        tenant.user.id,
        "alert_updated",
        str(alert.id),
        request,
        status=body.status,
    )
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/{alert_id}/mark-normal", response_model=AlertOut)
def mark_alert_normal(
    alert_id: uuid.UUID,
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
) -> Alert:
    """host_baseline alerts: teach the device's baseline that this program is normal."""
    alert = db.scalar(select(Alert).where(Alert.id == alert_id, Alert.user_id == tenant.owner_id))
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    if alert.tier != "host_baseline" or not alert.detail:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Not a new-program alert")
    now = datetime.now(UTC)
    mark_normal(db, alert.agent_id, alert.detail, now)
    alert.status = "false_positive"
    alert.updated_at = now
    audit.record(db, tenant.owner_id, tenant.user.id, "alert_marked_normal", str(alert.id), request)
    db.commit()
    db.refresh(alert)
    return alert
