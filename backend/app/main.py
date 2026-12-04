"""FastAPI application factory for Observability AI."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.agents.analyst import Analyst
from app.agents.orchestrator import Orchestrator
from app.agents.planner import Planner
from app.agents.rca import RCAAnalyst
from app.api import chat, health, incidents, providers, query
from app.api.deps import DOMAIN_EXCEPTIONS, Container, error_status
from app.config import Settings, load_settings
from app.providers.base import LLMProvider
from app.providers.router import ProviderRouter
from app.security.authentication import Authenticator
from app.security.authorization import Authorizer
from app.security.query_guard import QueryGuard
from app.security.rate_limit import RateLimiter
from app.security.redaction import Redactor
from app.storage.audit import AuditStore
from app.storage.conversations import ConversationStore
from app.storage.db import Database
from app.storage.incidents import IncidentStore
from app.monitoring.notifier import Notifier
from app.monitoring.service import MonitorService
from app.storage.kv import PreviewStore, SettingsStore
from app.tools.compiler import PlanCompiler
from app.tools.promql import PromQLCompiler, PromQLGuard
from app.tools.openobserve_client import OpenObserveClient
from app.tools.schema_discovery import SchemaRegistry

log = logging.getLogger("obs_ai")


def build_container(
    settings: Settings,
    openobserve_transport: httpx.AsyncBaseTransport | None = None,
    llm_providers: dict[str, LLMProvider] | None = None,
    notify_transport: httpx.AsyncBaseTransport | None = None,
) -> Container:
    db = Database(settings.storage.sqlite_path)
    settings_store = SettingsStore(db)
    authorizer = Authorizer(settings.authorization)
    oo = OpenObserveClient(settings.openobserve, transport=openobserve_transport)
    schemas = SchemaRegistry(oo, authorizer, settings.openobserve.schema_cache_ttl_seconds)
    router = ProviderRouter(
        settings.ai,
        get_setting=settings_store.get,
        set_setting=settings_store.set,
        providers=llm_providers,
    )
    conversations = ConversationStore(db)
    audit = AuditStore(db, settings.storage.store_question_text)
    redactor = Redactor(settings.data_protection)
    orchestrator = Orchestrator(
        settings=settings,
        authorizer=authorizer,
        schemas=schemas,
        guard=QueryGuard(settings.query),
        compiler=PlanCompiler(settings.query.default_limit, settings.query.max_limit),
        promql_compiler=PromQLCompiler(settings.query),
        promql_guard=PromQLGuard(settings.query),
        openobserve=oo,
        planner=Planner(router, settings.ai.max_plan_attempts),
        analyst=Analyst(router),
        redactor=redactor,
        conversations=conversations,
        audit=audit,
        previews=PreviewStore(db, settings.query.preview_ttl_seconds),
        rate_limiter=RateLimiter(settings.rate_limit),
    )
    incident_store = IncidentStore(db)
    monitor = None
    if settings.monitoring.enabled or settings.monitoring.webhook_token:
        monitor = MonitorService(
            settings=settings, authorizer=authorizer, schemas=schemas, orchestrator=orchestrator,
            rca=RCAAnalyst(router), incidents=incident_store,
            notifier=Notifier(settings.notifications, redactor, settings.monitoring.language, notify_transport),
            audit=audit, settings_store=settings_store,
        )
    return Container(
        settings=settings, db=db, authenticator=Authenticator(settings.auth, oo), authorizer=authorizer,
        openobserve=oo, schemas=schemas, router=router, orchestrator=orchestrator,
        conversations=conversations, audit=audit, settings_store=settings_store,
        incidents=incident_store, monitor=monitor,
    )


async def _retention_loop(c: Container, interval_seconds: float = 6 * 3600) -> None:
    while True:
        try:
            n_conv = c.conversations.purge_older_than(c.settings.storage.conversation_retention_days)
            n_audit = c.audit.purge_older_than(c.settings.storage.audit_retention_days)
            n_inc = c.incidents.purge_older_than(c.settings.monitoring.incident_retention_days) if c.incidents else 0
            if n_conv or n_audit or n_inc:
                log.info("retention purge: %d conversations, %d audit events, %d incidents", n_conv, n_audit, n_inc)
        except Exception:  # noqa: BLE001
            log.exception("retention purge failed")
        await asyncio.sleep(interval_seconds)


def create_app(
    settings: Settings | None = None,
    *,
    openobserve_transport: httpx.AsyncBaseTransport | None = None,
    llm_providers: dict[str, LLMProvider] | None = None,
    notify_transport: httpx.AsyncBaseTransport | None = None,
    start_monitor: bool = True,
) -> FastAPI:
    settings = settings or load_settings()
    container = build_container(settings, openobserve_transport, llm_providers, notify_transport)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        tasks = [asyncio.create_task(_retention_loop(container))]
        monitor = container.monitor
        if monitor is not None and settings.monitoring.enabled and start_monitor:
            log.info("monitoring enabled for %s every %ss", settings.monitoring.organizations,
                     settings.monitoring.interval_seconds)
            tasks.append(asyncio.create_task(monitor.loop()))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            if monitor is not None:
                await monitor.aclose()
                await monitor.notifier.aclose()
            await container.openobserve.aclose()
            await container.router.aclose()
            container.db.close()

    docs = settings.server.expose_api_docs
    app = FastAPI(
        title="Observability AI",
        version="0.1.0",
        root_path=settings.server.root_path,
        lifespan=lifespan,
        docs_url="/docs" if docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    app.state.container = container

    if settings.server.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.server.cors_origins,
            allow_methods=["GET", "POST", "PUT", "DELETE"],
            allow_headers=["Authorization", "Content-Type", settings.auth.openobserve.csrf_header],
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; frame-ancestors 'self'",
        )
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    async def domain_errors(_request: Request, exc: Exception) -> JSONResponse:
        status, detail, headers = error_status(exc)
        return JSONResponse(status_code=status, content={"detail": detail}, headers=headers)

    for exc_type in DOMAIN_EXCEPTIONS:
        app.add_exception_handler(exc_type, domain_errors)

    @app.exception_handler(RequestValidationError)
    async def validation_errors(_request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [
            {"loc": e.get("loc"), "msg": e.get("msg")} for e in exc.errors()[:10]
        ]
        return JSONResponse(status_code=422, content={"detail": errors})

    for r in (health.router, chat.router, query.router, providers.router, incidents.router):
        app.include_router(r)

    ui_dir = Path(settings.server.ui_dir)
    if not ui_dir.is_absolute():
        ui_dir = (Path(__file__).resolve().parent.parent / ui_dir).resolve()
    if settings.server.serve_ui and ui_dir.is_dir():
        app.mount("/ui", StaticFiles(directory=ui_dir, html=True), name="ui")

        @app.get("/", include_in_schema=False)
        async def root() -> RedirectResponse:
            return RedirectResponse(url="ui/")

    return app


def _configure_logging() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def app_factory() -> FastAPI:
    """Entry point for ``uvicorn app.main:app_factory --factory``."""
    _configure_logging()
    return create_app()
