from fastapi import APIRouter

from app.api.v1 import (
    agents,
    audit,
    auth,
    dashboard,
    firewall,
    health,
    memory,
    permissions,
    provenance,
    scenarios,
    settings,
    threats,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(dashboard.router)
api_router.include_router(agents.router)
api_router.include_router(permissions.router)
api_router.include_router(provenance.router)
api_router.include_router(firewall.router)
api_router.include_router(threats.router)
api_router.include_router(memory.router)
api_router.include_router(audit.router)
api_router.include_router(settings.router)
api_router.include_router(scenarios.router)
