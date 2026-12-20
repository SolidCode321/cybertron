import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Tenant, get_tenant
from app.core import plans, revdns
from app.core.db import get_db
from app.models import Flow
from app.schemas import FlowOut

router = APIRouter(prefix="/flows", tags=["flows"])


@router.get("", response_model=list[FlowOut])
def list_flows(
    limit: int = Query(100, ge=1, le=500),
    agent_id: uuid.UUID | None = None,
    tenant: Tenant = Depends(get_tenant),
    db: Session = Depends(get_db),
) -> list[FlowOut]:
    stmt = select(Flow).where(
        Flow.user_id == tenant.owner_id, Flow.received_at >= plans.history_cutoff(tenant.plan)
    )
    if agent_id is not None:
        stmt = stmt.where(Flow.agent_id == agent_id)
    stmt = stmt.order_by(Flow.flow_start.desc(), Flow.id.desc()).limit(limit)
    flows = list(db.scalars(stmt).all())

    # Put a name on web flows that carried no TLS SNI (QUIC/HTTP3, plain IP), so Activity shows
    # a website instead of a bare address. Reverse DNS is cached, so repeated polls are cheap.
    WEB = {80, 443, 8080, 8443}
    need = {f.dst_ip for f in flows if not f.server_name and f.dst_port in WEB}
    names = revdns.resolve(list(need)[:40]) if need else {}
    out = []
    for f in flows:
        o = FlowOut.model_validate(f)
        if not o.server_name:
            o.resolved_host = names.get(f.dst_ip)
        out.append(o)
    return out
