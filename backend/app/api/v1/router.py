"""API v1 路由汇总。"""
from __future__ import annotations

from fastapi import APIRouter

from app.api.v1 import (
    ai, alerts, audit, auth, chat, config, dashboard, devices, edge, inspections,
    ioc, lba, log_sources, patrols, policies, system, tasks, threat_domains, trace,
)

api_router = APIRouter(prefix="/api/v1")

api_router.include_router(auth.router)
api_router.include_router(alerts.router)
api_router.include_router(ioc.router)
api_router.include_router(devices.router)
api_router.include_router(policies.router)
api_router.include_router(tasks.router)
api_router.include_router(audit.router)
api_router.include_router(dashboard.router)
api_router.include_router(inspections.router)
api_router.include_router(ai.router)
api_router.include_router(patrols.router)
api_router.include_router(log_sources.router)
api_router.include_router(threat_domains.router)
api_router.include_router(trace.router)
api_router.include_router(lba.router)
api_router.include_router(edge.router)
api_router.include_router(chat.router)
api_router.include_router(system.router)
api_router.include_router(config.router)
