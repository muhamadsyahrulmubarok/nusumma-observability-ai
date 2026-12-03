"""Administrator-only endpoints: provider management and audit review."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import Container, get_container, get_principal
from app.providers.base import LLMMessage, ProviderError
from app.schemas.api import SetDefaultProviderRequest
from app.security.authorization import Principal
from app.storage.audit import AuditEvent

router = APIRouter(prefix="/api/v1", tags=["admin"])


@router.get("/providers")
async def list_providers(
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> list[dict[str, Any]]:
    c.authorizer.require_admin(principal)
    return c.router.describe()


@router.put("/providers/default")
async def set_default_provider(
    req: SetDefaultProviderRequest,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> list[dict[str, Any]]:
    c.authorizer.require_admin(principal)
    previous = c.router.default_name()
    c.router.set_default(req.provider)
    c.audit.record(AuditEvent(
        user_id=principal.user_id, action="provider_default_changed", status="success",
        provider=req.provider, detail=f"{previous} -> {req.provider}",
    ))
    return c.router.describe()


@router.post("/providers/{name}/test")
async def test_provider(
    name: str,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    """Minimal live request to check the provider/model is reachable (consumes a few tokens)."""
    c.authorizer.require_admin(principal)
    provider = c.router._providers.get(name)  # noqa: SLF001
    if provider is None:
        raise HTTPException(404, f"Provider '{name}' is not enabled.")
    try:
        resp = await provider.generate(
            'Reply with the JSON object {"ok": true}.', [LLMMessage("user", "health check")]
        )
        ok, detail, latency = True, None, resp.latency_ms
    except ProviderError as e:
        ok, detail, latency = False, str(e), None
    c.audit.record(AuditEvent(
        user_id=principal.user_id, action="provider_test", status="success" if ok else "failed",
        provider=name, model=provider.model, detail=detail,
    ))
    return {"provider": name, "model": provider.model, "ok": ok, "latency_ms": latency, "error": detail}


@router.get("/audit")
async def list_audit(
    limit: int = Query(100, ge=1, le=1000),
    user_id: str | None = None,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> list[dict[str, Any]]:
    c.authorizer.require_admin(principal)
    return c.audit.list(limit, user_id)
