"""Incidents, monitoring status and the OpenObserve alert webhook."""

from __future__ import annotations

import hmac
from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query

from app.api.deps import Container, get_container, get_principal
from app.monitoring.notifier import NotifyError
from app.security.authorization import Principal
from app.storage.audit import AuditEvent

router = APIRouter(prefix="/api/v1", tags=["incidents"])

LIST_FIELDS = (
    "id", "organization", "source", "kind", "status", "severity", "title", "stream_type", "stream",
    "service", "signal", "first_seen", "last_seen", "occurrences", "rca_status", "resolved_at",
)


def _monitor(c: Container):
    if c.monitor is None:
        raise HTTPException(status_code=404, detail="Monitoring is not configured.")
    return c.monitor


def _summary(inc: dict[str, Any]) -> dict[str, Any]:
    out = {k: inc.get(k) for k in LIST_FIELDS}
    rca = inc.get("rca") or {}
    out["root_cause"] = rca.get("root_cause") or None
    out["confidence"] = rca.get("confidence")
    return out


def _visible(c: Container, principal: Principal, iid: str) -> dict[str, Any]:
    monitor = _monitor(c)
    inc = c.incidents.get(iid)
    if inc is None or not monitor.can_view(principal, inc):
        raise HTTPException(status_code=404, detail="Incident not found.")
    return inc


@router.get("/incidents")
async def list_incidents(
    status: str | None = Query(None, pattern="^(open|resolved)$"),
    limit: int = Query(50, ge=1, le=200),
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> list[dict[str, Any]]:
    monitor = _monitor(c)
    rows = c.incidents.list(principal.organizations, status=status, limit=limit * 2)
    return [_summary(i) for i in rows if monitor.can_view(principal, i)][:limit]


@router.get("/incidents/{incident_id}")
async def get_incident(
    incident_id: str,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    inc = _visible(c, principal, incident_id)
    # The panel shows the analysis only; the queries and raw rows behind it stay server-side.
    for field in ("key", "quiet_checks", "evidence", "streams_used"):
        inc.pop(field, None)
    return inc


@router.post("/incidents/{incident_id}/resolve")
async def resolve_incident(
    incident_id: str,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    inc = _visible(c, principal, incident_id)
    changed = c.incidents.resolve(incident_id, principal.user_id)
    c.audit.record(AuditEvent(
        user_id=principal.user_id, action="incident_resolve", organization=inc["organization"],
        status="success" if changed else "noop", detail=incident_id,
    ))
    return {"id": incident_id, "status": "resolved"}


@router.post("/incidents/{incident_id}/investigate")
async def reinvestigate(
    incident_id: str,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    c.authorizer.require_admin(principal)
    inc = _visible(c, principal, incident_id)
    monitor = _monitor(c)
    c.incidents.set_rca(incident_id, "pending")
    monitor._spawn(monitor.investigate(incident_id))
    c.audit.record(AuditEvent(
        user_id=principal.user_id, action="incident_reinvestigate", organization=inc["organization"],
        status="success", detail=incident_id,
    ))
    return {"id": incident_id, "rca_status": "pending"}


@router.get("/monitoring/status")
async def monitoring_status(
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    if c.monitor is None:
        return {"enabled": False}
    return c.monitor.status(principal)


@router.post("/monitoring/run")
async def monitoring_run(
    wait: bool = Query(False, description="Wait for the investigations it starts"),
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    c.authorizer.require_admin(principal)
    monitor = _monitor(c)
    result = await monitor.run_once()
    if wait:
        await monitor.wait_idle()
    c.audit.record(AuditEvent(user_id=principal.user_id, action="monitoring_run", status="success"))
    return {**result, "checks": monitor.status(principal)["checks"]}


@router.post("/monitoring/test-notification")
async def test_notification(
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    c.authorizer.require_admin(principal)
    monitor = _monitor(c)
    if not monitor.notifier.enabled:
        raise HTTPException(status_code=409, detail="Telegram notifications are not configured.")
    try:
        await monitor.notifier.send(monitor.notifier.t["test"], force=True)
    except NotifyError as e:
        raise HTTPException(status_code=502, detail=str(e)) from e
    return {"sent": True}


@router.post("/incidents/webhook/openobserve", status_code=202)
async def openobserve_webhook(
    payload: dict[str, Any] = Body(...),
    token: str | None = Query(None, max_length=256),
    x_obs_ai_webhook_token: str | None = Header(None, max_length=256),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    """Receives OpenObserve alert notifications. Authenticated by a shared secret, not a user session."""
    monitor = _monitor(c)
    expected = c.settings.monitoring.webhook_token
    given = x_obs_ai_webhook_token or token or ""
    if not expected or not hmac.compare_digest(given.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid webhook token.")
    result = await monitor.handle_alert(payload)
    c.audit.record(AuditEvent(
        user_id="openobserve-alert", action="alert_webhook",
        organization=str(payload.get("org_name") or "") or None,
        status=result["status"], detail=str(result.get("incident_id") or ""),
    ))
    return result
