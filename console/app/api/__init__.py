from fastapi import APIRouter

from app.api import (
    admin,
    agents,
    alerts,
    auth,
    console_info,
    flows,
    google,
    health,
    household,
    incidents,
    ingest,
    model,
    notifications,
    rules,
    stats,
    status,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(google.router)
api_router.include_router(agents.router)
api_router.include_router(ingest.router)
api_router.include_router(flows.router)
api_router.include_router(alerts.router)
api_router.include_router(stats.router)
api_router.include_router(rules.router)
api_router.include_router(rules.promote_router)
api_router.include_router(model.router)
api_router.include_router(console_info.router)
api_router.include_router(household.router)
api_router.include_router(admin.router)
api_router.include_router(notifications.router)
api_router.include_router(status.router)
api_router.include_router(incidents.router)
api_router.include_router(incidents.actions_router)
api_router.include_router(incidents.agent_router)
