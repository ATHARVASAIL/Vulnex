from fastapi import APIRouter

from app.api.v1 import (
    ai,
    assessments,
    assets,
    attack_graph,
    auth,
    collaboration,
    dashboard,
    dedup,
    evidence,
    health,
    imports,
    reports,
    risk,
    users,
    vulnerabilities,
    workspaces,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health.router)  # unauthenticated: liveness/readiness only
api_router.include_router(auth.router)  # login is public; everything else requires a session
api_router.include_router(workspaces.router)
api_router.include_router(dashboard.router)
api_router.include_router(assessments.router)
api_router.include_router(users.router)
api_router.include_router(assets.router)
api_router.include_router(vulnerabilities.router)
api_router.include_router(imports.router)
api_router.include_router(dedup.router)
api_router.include_router(attack_graph.router)
api_router.include_router(ai.router)
api_router.include_router(risk.router)
api_router.include_router(evidence.router)
api_router.include_router(reports.router)
api_router.include_router(collaboration.router)
