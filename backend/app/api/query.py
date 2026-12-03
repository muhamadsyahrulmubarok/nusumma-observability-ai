"""Query preview/execute and discovery endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query

from app.api.deps import Container, get_container, get_principal
from app.schemas.api import (
    QueryExecuteRequest,
    QueryExecuteResponse,
    QueryPreviewRequest,
    QueryPreviewResponse,
)
from app.security.authorization import Principal

router = APIRouter(prefix="/api/v1", tags=["query"])


@router.get("/me")
async def me(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
    return {
        "user_id": principal.user_id,
        "groups": list(principal.groups),
        "is_admin": principal.is_admin,
        "organizations": principal.organizations,
    }


@router.get("/streams")
async def streams(
    organization: str | None = Query(None),
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    org = c.authorizer.resolve_organization(principal, organization)
    items = await c.schemas.authorized_streams(principal, org)
    return {"organization": org, "streams": [{"telemetry_type": t, "stream": n} for t, n in items]}


@router.post("/query/preview", response_model=QueryPreviewResponse)
async def preview(
    req: QueryPreviewRequest,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> QueryPreviewResponse:
    """Generate (from a question) or validate (from SQL) a query without running it."""
    return await c.orchestrator.preview(principal, req)


@router.post("/query/execute", response_model=QueryExecuteResponse)
async def execute(
    req: QueryExecuteRequest,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> QueryExecuteResponse:
    """Execute a query previously returned by /query/preview for the same user."""
    return await c.orchestrator.execute_preview(principal, req.query_id)
