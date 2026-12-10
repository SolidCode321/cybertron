from fastapi import APIRouter

from app.api import agents, alerts, auth, flows, health, ingest, model, rules, stats

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(agents.router)
api_router.include_router(ingest.router)
api_router.include_router(flows.router)
api_router.include_router(alerts.router)
api_router.include_router(stats.router)
api_router.include_router(rules.router)
api_router.include_router(rules.promote_router)
api_router.include_router(model.router)
