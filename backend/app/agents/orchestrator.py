"""Coordinates one investigation: authorize → discover → plan → validate →
execute → minimize/redact → analyze → respond, with an audit record for each
request.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from zoneinfo import ZoneInfo

from app.agents.analyst import Analyst
from app.agents.planner import Planner, PlannerFailed
from app.config import Settings
from app.providers.base import LLMResponse, ProviderError
from app.schemas.api import (
    Analysis,
    ChatRequest,
    ChatResponse,
    Evidence,
    QueryExecuteResponse,
    QueryInfo,
    QueryPreviewRequest,
    QueryPreviewResponse,
    ResultTable,
)
from app.schemas.plan import CompiledQuery, QueryPlan, TimeRange
from app.security.authorization import AuthorizationError, Authorizer, Principal
from app.security.query_guard import QueryGuard, QueryRejected
from app.security.rate_limit import RateLimiter
from app.security.redaction import Redactor
from app.storage.audit import AuditEvent, AuditStore
from app.storage.conversations import ConversationStore
from app.storage.kv import PreviewStore
from app.tools.compiler import PlanCompiler, PlanValidationError
from app.tools.openobserve_client import OpenObserveClient, OpenObserveError, SearchResult
from app.tools.schema_discovery import SchemaRegistry, StreamSchema
from app.tools.time_range import TimeRangeError, resolve_time_range

log = logging.getLogger("nusumma.orchestrator")

Emit = Callable[[str, dict[str, Any]], Awaitable[None]]


async def _noop(_event: str, _data: dict[str, Any]) -> None:
    return None


class PreviewNotFound(Exception):
    pass


class NotExecutable(Exception):
    """The question cannot be turned into a query (clarification needed / unsupported)."""

    def __init__(self, status: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _columns(rows: list[dict[str, Any]]) -> list[str]:
    cols: dict[str, None] = {}
    for row in rows:
        for key in row:
            cols.setdefault(key, None)
    return list(cols)


class Orchestrator:
    def __init__(
        self,
        settings: Settings,
        authorizer: Authorizer,
        schemas: SchemaRegistry,
        guard: QueryGuard,
        compiler: PlanCompiler,
        openobserve: OpenObserveClient,
        planner: Planner,
        analyst: Analyst,
        redactor: Redactor,
        conversations: ConversationStore,
        audit: AuditStore,
        previews: PreviewStore,
        rate_limiter: RateLimiter,
    ) -> None:
        self.s = settings
        self.authorizer = authorizer
        self.schemas = schemas
        self.guard = guard
        self.compiler = compiler
        self.oo = openobserve
        self.planner = planner
        self.analyst = analyst
        self.redactor = redactor
        self.conversations = conversations
        self.audit = audit
        self.previews = previews
        self.rate_limiter = rate_limiter

    # ------------------------------------------------------------------ chat

    async def chat(self, principal: Principal, req: ChatRequest, emit: Emit | None = None) -> ChatResponse:
        emit = emit or _noop
        t0 = time.monotonic()
        org = self.authorizer.resolve_organization(principal, req.context.organization)
        self.rate_limiter.hit(principal.user_id, org)
        conv_id = self.conversations.get_or_create(
            req.conversation_id, principal.user_id, org, title=req.message.strip()[:80]
        )
        history = self._history(conv_id)
        self.conversations.add_message(conv_id, "user", {"text": req.message})
        audit = AuditEvent(user_id=principal.user_id, action="chat", organization=org, question=req.message)

        try:
            response = await self._chat(principal, org, conv_id, req, history, emit, audit)
        except PlannerFailed as e:
            audit.detail = f"planner: {e.last_error}"
            response = ChatResponse(
                conversation_id=conv_id,
                status="failed",
                answer="I could not build a valid query for this question from the available "
                "streams and fields. Try naming the application, stream or field more specifically.",
                limitations=[f"Last validation error: {e.last_error}"] if e.last_error else [],
            )
        except QueryRejected as e:
            audit.detail = f"guard: {e.reason}"
            response = ChatResponse(
                conversation_id=conv_id, status="rejected",
                answer=f"The generated query was rejected by the query guard: {e.reason}",
            )
        except ProviderError as e:
            audit.detail = str(e)
            response = ChatResponse(
                conversation_id=conv_id, status="failed",
                answer="The AI provider is currently unavailable. Please try again later.",
            )
        except OpenObserveError as e:
            audit.detail = str(e)
            response = ChatResponse(
                conversation_id=conv_id, status="failed",
                answer=f"OpenObserve could not be queried: {e}",
            )
        except AuthorizationError as e:
            audit.detail = str(e)
            response = ChatResponse(conversation_id=conv_id, status="rejected", answer=str(e))
        except Exception:  # noqa: BLE001 - must always answer and audit
            log.exception("Unexpected error during chat")
            audit.detail = "internal error"
            response = ChatResponse(
                conversation_id=conv_id, status="failed",
                answer="An internal error occurred. The incident has been logged.",
            )

        stored = response.model_dump(exclude={"result"})
        stored["text"] = response.answer
        response.message_id = self.conversations.add_message(conv_id, "assistant", stored)
        audit.status = response.status
        audit.duration_ms = int((time.monotonic() - t0) * 1000)
        audit.provider = audit.provider or response.provider
        audit.model = audit.model or response.model
        self.audit.record(audit)
        return response

    async def _chat(
        self,
        principal: Principal,
        org: str,
        conv_id: str,
        req: ChatRequest,
        history: list[dict[str, Any]],
        emit: Emit,
        audit: AuditEvent,
    ) -> ChatResponse:
        context = req.context.model_dump(exclude={"organization"})
        plan, compiled, plan_resp = await self._plan_question(
            principal, org, req.message, context, history, emit
        )
        audit.provider, audit.model = plan_resp.provider, plan_resp.model
        base = {"conversation_id": conv_id, "provider": plan_resp.provider, "model": plan_resp.model}

        if compiled is None:
            status = "clarification_needed" if plan.action == "clarify" else "unsupported"
            return ChatResponse(
                **base, status=status,
                answer=plan.message or "This question cannot be answered with the available telemetry.",
            )

        audit.query, audit.query_type, audit.streams = compiled.sql, f"sql:{compiled.stream_type}", compiled.streams
        await emit("plan", {"intent": plan.intent, "stream": plan.stream, "reasoning": plan.reasoning})
        await emit("query", {"sql": compiled.sql, "time_range": compiled.time_range_label, "streams": compiled.streams})
        await emit("status", {"stage": "executing", "message": "Running query in OpenObserve"})

        query_info = QueryInfo(
            telemetry_type=compiled.stream_type, organization=org, streams=compiled.streams,
            query=compiled.sql, time_range=compiled.time_range_label, status="success",
            notes=compiled.guard_notes,
        )
        try:
            result = await self._execute(compiled)
        except OpenObserveError as e:
            query_info.status, query_info.error = "failed", str(e)
            audit.detail = str(e)
            return ChatResponse(
                **base, status="failed", answer=f"The query failed in OpenObserve: {e}",
                queries=[query_info], evidence=Evidence(time_range=compiled.time_range_label),
            )

        hits = result.hits
        query_info.duration_ms, query_info.rows_returned = result.duration_ms, len(hits)
        audit.rows_returned = len(hits)

        dp = self.s.data_protection
        llm_rows, llm_stats = self.redactor.redact_rows(hits, dp.max_rows_to_llm, dp.max_value_chars)
        table = self._ui_table(hits)
        audit.policy = {"llm_redaction": llm_stats.as_dict(), "llm_redaction_rules": llm_stats.rules}

        limitations: list[str] = []
        if len(hits) >= compiled.limit:
            limitations.append(f"The result reached the row limit ({compiled.limit}); more matching rows may exist.")
        if llm_stats.rows_dropped:
            limitations.append(f"Only the first {len(llm_rows)} of {len(hits)} rows were sent for AI analysis.")
        if llm_stats.fields_masked or llm_stats.values_masked:
            limitations.append("Some values were masked by the data-protection policy before analysis.")

        evidence = Evidence(
            time_range=compiled.time_range_label, queries_executed=1,
            rows_returned=len(hits), rows_sent_to_llm=len(llm_rows),
        )

        if not hits:
            return ChatResponse(
                **base, status="completed",
                answer=f"No matching records were found in '{', '.join(compiled.streams)}' "
                f"for {compiled.time_range_label}.",
                analysis=Analysis(
                    observations=["The query returned 0 rows."],
                    confidence="high",
                ),
                evidence=evidence, queries=[query_info], result=table,
                visualization={"type": "table"},
                limitations=limitations + [
                    "An empty result can also mean the filter values or field names do not match the data."
                ],
                follow_up_questions=["Widen the time range?", "Remove one of the filters?"],
            )

        await emit("status", {"stage": "analyzing", "message": "Analyzing results"})
        out, an_resp = await self.analyst.analyze(
            req.message,
            {"intent": plan.intent, "stream": plan.stream, "sql": compiled.sql, "time_range": compiled.time_range_label},
            {
                "rows_returned": len(hits),
                "rows_in_payload": len(llm_rows),
                "row_limit": compiled.limit,
                "columns": _columns(hits),
                "query_duration_ms": result.duration_ms,
            },
            llm_rows,
        )
        if out is None:
            return ChatResponse(
                **base, status="completed",
                answer=f"The query returned {len(hits)} rows (shown below). "
                "The AI analysis could not be produced in a valid format.",
                evidence=evidence, queries=[query_info], result=table,
                visualization=compiled.visualization, limitations=limitations,
            )
        base.update(provider=an_resp.provider, model=an_resp.model)
        return ChatResponse(
            **base, status="completed",
            answer=out.answer,
            analysis=Analysis(
                observations=out.observations, interpretations=out.interpretations,
                recommendations=out.recommendations, confidence=out.confidence,
            ),
            evidence=evidence, queries=[query_info], result=table,
            visualization=compiled.visualization,
            limitations=limitations + out.limitations,
            follow_up_questions=out.follow_up_questions[:3],
        )

    # --------------------------------------------------------- preview/execute

    async def preview(self, principal: Principal, req: QueryPreviewRequest) -> QueryPreviewResponse:
        org = self.authorizer.resolve_organization(principal, req.organization)
        self.rate_limiter.hit(principal.user_id, org)
        if bool(req.question) == bool(req.sql):
            raise ValueError("Provide exactly one of 'question' or 'sql'.")
        audit = AuditEvent(user_id=principal.user_id, action="query_preview", organization=org, question=req.question)
        try:
            if req.sql:
                compiled = await self._compile_sql(principal, org, req.sql, req.stream_type, req.time_range)
            else:
                plan, compiled, resp = await self._plan_question(
                    principal, org, req.question or "", {"time_range": None}, [], _noop,
                    time_range_override=req.time_range,
                )
                audit.provider, audit.model = resp.provider, resp.model
                if compiled is None:
                    raise NotExecutable(plan.action, plan.message or "Question cannot be turned into a query.")
            audit.query, audit.query_type, audit.streams = compiled.sql, f"sql:{compiled.stream_type}", compiled.streams
            audit.status = "success"
        except Exception as e:
            audit.status, audit.detail = "rejected", str(e)[:500]
            raise
        finally:
            self.audit.record(audit)

        qid = self.previews.put(principal.user_id, compiled.model_dump())
        return QueryPreviewResponse(
            query_id=qid, organization=org, stream_type=compiled.stream_type, streams=compiled.streams,
            sql=compiled.sql, time_range=compiled.time_range_label, limit=compiled.limit,
            notes=compiled.guard_notes, expires_in_seconds=self.s.query.preview_ttl_seconds,
        )

    async def execute_preview(self, principal: Principal, query_id: str) -> QueryExecuteResponse:
        payload = self.previews.get(query_id, principal.user_id)
        if payload is None:
            raise PreviewNotFound(query_id)
        compiled = CompiledQuery.model_validate(payload)
        org = compiled.organization
        audit = AuditEvent(
            user_id=principal.user_id, action="query_execute", organization=org,
            query=compiled.sql, query_type=f"sql:{compiled.stream_type}", streams=compiled.streams,
        )
        t0 = time.monotonic()
        try:
            # Permissions may have changed since the preview: re-check everything.
            self.authorizer.resolve_organization(principal, org)
            self.rate_limiter.hit(principal.user_id, org)
            allowed = await self._allowed_names(principal, org, compiled.stream_type)
            self.guard.validate(compiled.sql, allowed)
            result = await self._execute(compiled)
            audit.status, audit.rows_returned = "success", len(result.hits)
        except Exception as e:
            audit.status, audit.detail = "failed", str(e)[:500]
            raise
        finally:
            audit.duration_ms = int((time.monotonic() - t0) * 1000)
            self.audit.record(audit)

        table = self._ui_table(result.hits)
        return QueryExecuteResponse(
            query=QueryInfo(
                telemetry_type=compiled.stream_type, organization=org, streams=compiled.streams,
                query=compiled.sql, time_range=compiled.time_range_label, status="success",
                duration_ms=result.duration_ms, rows_returned=len(result.hits), notes=compiled.guard_notes,
            ),
            result=table,
        )

    # ---------------------------------------------------------------- helpers

    def _history(self, conv_id: str) -> list[dict[str, Any]]:
        turns = self.conversations.recent_turns(conv_id, self.s.ai.history_turns * 2)
        history = []
        for t in turns:
            if t["role"] == "user":
                history.append({"role": "user", "question": t.get("text", "")})
            else:
                q = (t.get("queries") or [{}])[0]
                history.append({
                    "role": "assistant",
                    "answer": (t.get("text") or "")[:600],
                    "stream": (q.get("streams") or [None])[0],
                    "sql": q.get("query"),
                    "time_range": q.get("time_range"),
                })
        return history

    async def _plan_question(
        self,
        principal: Principal,
        org: str,
        question: str,
        context: dict[str, Any],
        history: list[dict[str, Any]],
        emit: Emit,
        time_range_override: TimeRange | None = None,
    ) -> tuple[QueryPlan, CompiledQuery | None, LLMResponse]:
        await emit("status", {"stage": "discovering_schema", "message": "Discovering authorized streams"})
        streams = await self.schemas.authorized_streams(principal, org)
        if not streams:
            raise AuthorizationError(f"You have no queryable streams in organization '{org}'.")
        catalog = await self._candidate_schemas(principal, org, question, context, streams)
        by_key = {(s.stream_type, s.name): s for s in catalog}

        async def validate(plan: QueryPlan) -> CompiledQuery:
            if time_range_override is not None:
                plan.time_range = time_range_override
            elif plan.time_range is None and context.get("time_range"):
                plan.time_range = TimeRange(relative=context["time_range"])
            return await self._compile_plan(principal, org, plan, by_key)

        await emit("status", {"stage": "planning", "message": "Planning the query"})
        tz = ZoneInfo(self.s.query.timezone)
        now_label = datetime.now(timezone.utc).astimezone(tz).isoformat(timespec="seconds")
        return await self.planner.plan(
            question, catalog, history, context, now_label, self.s.query.max_fields_per_stream, validate
        )

    async def _candidate_schemas(
        self,
        principal: Principal,
        org: str,
        question: str,
        context: dict[str, Any],
        streams: list[tuple[str, str]],
    ) -> list[StreamSchema]:
        limit = self.s.query.max_streams_in_prompt
        if context.get("stream"):
            chosen = [s for s in streams if s[1] == context["stream"]]
            if not chosen:
                raise AuthorizationError(f"Stream '{context['stream']}' is not in your authorized scope.")
        elif len(streams) <= limit:
            chosen = streams
        else:
            app = (context.get("application") or "").lower()
            matching = [s for s in streams if app and app in s[1].lower()]
            if 0 < len(matching) <= limit:
                chosen = matching
            else:
                chosen, _ = await self.planner.select_streams(question, context, streams, limit)
                if not chosen:
                    chosen = (matching or streams)[:limit]
        return list(
            await asyncio.gather(*(self.schemas.get_schema(principal, org, t, n) for t, n in chosen))
        )

    async def _allowed_names(self, principal: Principal, org: str, stream_type: str) -> set[str]:
        return {n for t, n in await self.schemas.authorized_streams(principal, org) if t == stream_type}

    async def _compile_plan(
        self,
        principal: Principal,
        org: str,
        plan: QueryPlan,
        by_key: dict[tuple[str, str], StreamSchema],
    ) -> CompiledQuery:
        if not plan.stream:
            raise PlanValidationError("The plan must name a stream.")
        schema = by_key.get((plan.telemetry_type, plan.stream))
        if schema is None:
            raise PlanValidationError(
                f"Stream '{plan.stream}' ({plan.telemetry_type}) is not one of the available streams."
            )
        try:
            start_us, end_us, label = resolve_time_range(plan.time_range, self.s.query)
        except TimeRangeError as e:
            raise PlanValidationError(str(e)) from e
        sql, _, visualization = self.compiler.compile(plan, schema)
        allowed = await self._allowed_names(principal, org, plan.telemetry_type)
        guarded = self.guard.validate(sql, allowed)
        return CompiledQuery(
            organization=org, stream_type=plan.telemetry_type, streams=guarded.tables,
            sql=guarded.sql, start_us=start_us, end_us=end_us, time_range_label=label,
            limit=guarded.limit, guard_notes=guarded.notes, visualization=visualization,
        )

    async def _compile_sql(
        self,
        principal: Principal,
        org: str,
        sql: str,
        stream_type: str,
        time_range: TimeRange | None,
    ) -> CompiledQuery:
        if stream_type not in self.authorizer.allowed_stream_types(principal, org):
            raise AuthorizationError(f"You are not authorized to query {stream_type} in '{org}'.")
        allowed = await self._allowed_names(principal, org, stream_type)
        guarded = self.guard.validate(sql, allowed)
        start_us, end_us, label = resolve_time_range(time_range, self.s.query)
        return CompiledQuery(
            organization=org, stream_type=stream_type, streams=guarded.tables, sql=guarded.sql,  # type: ignore[arg-type]
            start_us=start_us, end_us=end_us, time_range_label=label, limit=guarded.limit,
            guard_notes=guarded.notes,
        )

    async def _execute(self, compiled: CompiledQuery) -> SearchResult:
        return await self.oo.search(
            compiled.organization, compiled.stream_type, compiled.sql,
            compiled.start_us, compiled.end_us, size=compiled.limit,
        )

    def _ui_table(self, hits: list[dict[str, Any]]) -> ResultTable:
        dp = self.s.data_protection
        if dp.redact_ui_results:
            rows, _ = self.redactor.redact_rows(hits, dp.max_rows_to_ui, dp.max_value_chars * 4)
        else:
            rows = hits[: dp.max_rows_to_ui]
        return ResultTable(
            columns=_columns(hits), rows=rows, total=len(hits), truncated=len(hits) > len(rows)
        )
