"""Liveness and readiness checks (unauthenticated, no sensitive detail)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from app.api.deps import Container, get_container

router = APIRouter(tags=["health"])


@router.get("/health/live")
async def live() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/health/ready")
async def ready(c: Container = Depends(get_container)) -> JSONResponse:
    checks = {
        "database": c.db.ping(),
        "openobserve": await c.openobserve.health(),
        "llm_provider": bool(c.router.enabled),
    }
    ok = all(checks.values())
    return JSONResponse(
        status_code=200 if ok else 503,
        content={"status": "ready" if ok else "not_ready", "checks": checks},
    )
