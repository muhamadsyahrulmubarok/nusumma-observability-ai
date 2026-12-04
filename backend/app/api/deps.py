"""Shared dependencies and the application service container."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request

from app.agents.orchestrator import NotExecutable, Orchestrator, PreviewNotFound
from app.agents.planner import PlannerFailed
from app.config import Settings
from app.providers.base import ProviderError
from app.providers.router import ProviderRouter
from app.security.authentication import AuthenticationError, Authenticator
from app.security.authorization import AuthorizationError, Authorizer, Principal
from app.security.query_guard import QueryRejected
from app.security.rate_limit import RateLimited
from app.storage.audit import AuditStore
from app.storage.conversations import ConversationNotFound, ConversationStore
from app.storage.incidents import IncidentStore
from app.storage.db import Database
from app.storage.kv import SettingsStore
from app.tools.openobserve_client import OpenObserveClient, OpenObserveError
from app.tools.schema_discovery import SchemaRegistry


@dataclass
class Container:
    settings: Settings
    db: Database
    authenticator: Authenticator
    authorizer: Authorizer
    openobserve: OpenObserveClient
    schemas: SchemaRegistry
    router: ProviderRouter
    orchestrator: Orchestrator
    conversations: ConversationStore
    audit: AuditStore
    settings_store: SettingsStore
    incidents: IncidentStore | None = None
    monitor: Any = None  # MonitorService when monitoring or the alert webhook is configured


def get_container(request: Request) -> Container:
    return request.app.state.container


async def get_principal(request: Request) -> Principal:
    c: Container = request.app.state.container
    try:
        identity = await c.authenticator.authenticate(request)
    except AuthenticationError as e:
        raise HTTPException(status_code=401, detail=str(e)) from e
    return c.authorizer.principal_for(identity.user_id, identity.groups, identity.organizations)


DOMAIN_EXCEPTIONS: tuple[type[Exception], ...] = (
    AuthorizationError, RateLimited, ConversationNotFound, PreviewNotFound, QueryRejected,
    NotExecutable, PlannerFailed, ProviderError, OpenObserveError, ValueError,
)


def error_status(exc: Exception) -> tuple[int, str, dict[str, str]]:
    """Map domain exceptions to (HTTP status, safe message, headers)."""
    if isinstance(exc, HTTPException):
        return exc.status_code, str(exc.detail), dict(exc.headers or {})
    if isinstance(exc, AuthorizationError):
        return 403, str(exc), {}
    if isinstance(exc, RateLimited):
        return 429, "Rate limit exceeded. Please wait before sending more requests.", {
            "Retry-After": str(exc.retry_after)
        }
    if isinstance(exc, ConversationNotFound):
        return 404, "Conversation not found.", {}
    if isinstance(exc, PreviewNotFound):
        return 404, "Query preview not found or expired.", {}
    if isinstance(exc, QueryRejected):
        return 422, f"Query rejected: {exc.reason}", {}
    if isinstance(exc, NotExecutable):
        return 422, exc.message, {}
    if isinstance(exc, PlannerFailed):
        return 422, f"Could not build a valid query: {exc.last_error or exc}", {}
    if isinstance(exc, ProviderError):
        return 502, "The AI provider is currently unavailable.", {}
    if isinstance(exc, OpenObserveError):
        return 502, str(exc), {}
    if isinstance(exc, ValueError):
        return 422, str(exc)[:500], {}
    return 500, "Internal server error.", {}
