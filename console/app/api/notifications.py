"""Notification preferences (per person) and the household webhook (docs/CONTRACT.md
"Notifications")."""

import secrets
from datetime import UTC, datetime
from urllib.parse import urlsplit

import redis
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi import status as http
from sqlalchemy.orm import Session

from app.api.deps import Tenant, get_current_user, get_tenant, require_writer
from app.core import audit, plans, ratelimit, webhooks
from app.core.config import get_settings
from app.core.db import get_db
from app.ingest.stream import get_redis
from app.models import NotificationPrefs, User, Webhook
from app.schemas import NotificationPrefsIO, WebhookCreated, WebhookIn, WebhookOut

router = APIRouter(tags=["notifications"])

WEBHOOK_SECRET_PREFIX = "whsec_"  # noqa: S105 - a prefix, not a secret


def prefs_of(db: Session, user_id) -> NotificationPrefsIO:
    row = db.get(NotificationPrefs, user_id)
    if row is None:
        return NotificationPrefsIO()
    return NotificationPrefsIO(email_alerts=row.email_alerts, digest=row.digest)


@router.get("/notifications", response_model=NotificationPrefsIO)
def get_prefs(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return prefs_of(db, user.id)


@router.put("/notifications", response_model=NotificationPrefsIO)
def put_prefs(
    body: NotificationPrefsIO,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = db.get(NotificationPrefs, user.id) or NotificationPrefs(user_id=user.id)
    row.email_alerts, row.digest = body.email_alerts, body.digest
    db.add(row)
    db.commit()
    return body


def _plan_allows(tenant: Tenant) -> None:
    if not plans.limits(tenant.plan)["webhooks"]:
        raise HTTPException(http.HTTP_402_PAYMENT_REQUIRED, "plan_feature")


@router.get("/notifications/webhook", response_model=WebhookOut)
def get_webhook(tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)):
    hook = db.get(Webhook, tenant.owner_id)
    if hook is None:
        return WebhookOut(url=None, enabled=False, last_status=None, last_sent_at=None)
    return WebhookOut(
        url=hook.url,
        enabled=hook.enabled,
        last_status=hook.last_status,
        last_sent_at=hook.last_sent_at,
    )


@router.put("/notifications/webhook", response_model=WebhookCreated)
def put_webhook(
    body: WebhookIn,
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
):
    _plan_allows(tenant)
    url = body.url.strip()
    try:
        webhooks.check_url(url)
    except webhooks.UnsafeURL as exc:
        raise HTTPException(http.HTTP_400_BAD_REQUEST, "invalid_webhook_url") from exc
    secret = WEBHOOK_SECRET_PREFIX + secrets.token_urlsafe(32)
    hook = db.get(Webhook, tenant.owner_id) or Webhook(owner_id=tenant.owner_id)
    hook.url, hook.secret, hook.enabled = url, secret, True
    hook.last_status = hook.last_sent_at = None
    db.add(hook)
    audit.record(
        db, tenant.owner_id, tenant.user.id, "webhook_set", urlsplit(url).hostname, request
    )
    db.commit()
    return WebhookCreated(url=url, secret=secret)


@router.delete("/notifications/webhook", status_code=http.HTTP_204_NO_CONTENT)
def delete_webhook(
    request: Request,
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
) -> Response:
    hook = db.get(Webhook, tenant.owner_id)
    if hook is not None:
        db.delete(hook)
        audit.record(db, tenant.owner_id, tenant.user.id, "webhook_removed", None, request)
        db.commit()
    return Response(status_code=http.HTTP_204_NO_CONTENT)


@router.post("/notifications/webhook/test")
def test_webhook(
    tenant: Tenant = Depends(require_writer),
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> dict:
    _plan_allows(tenant)
    hook = db.get(Webhook, tenant.owner_id)
    if hook is None:
        raise HTTPException(http.HTTP_404_NOT_FOUND, "no_webhook")
    ratelimit.hit(rds, "webhook-test", str(tenant.owner_id), 5, 60)
    url, secret = hook.url, hook.secret
    db.commit()  # don't hold a pooled DB connection while waiting on someone else's server
    payload = {"event": "webhook.test", "url": f"{get_settings().public_base}/#/warnings"}
    ok, status_ = webhooks.post(url, secret, payload)
    hook = db.get(Webhook, tenant.owner_id)
    if hook is None:
        return {"ok": ok, "status": status_}
    hook.last_status, hook.last_sent_at = status_, datetime.now(UTC)
    db.commit()
    return {"ok": ok, "status": status_}
