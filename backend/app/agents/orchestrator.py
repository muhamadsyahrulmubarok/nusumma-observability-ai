"""Coordinates one investigation: authorize → discover → plan → validate →
execute → minimize/redact → analyze → respond, with an audit record for each
request.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from dataclasses import dataclass, field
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
from app.schemas.plan import CompiledQuery, Investigation, QueryPlan, TimeRange
from app.security.authorization import AuthorizationError, Authorizer, Principal
from app.security.query_guard import QueryGuard, QueryRejected
from app.security.rate_limit import RateLimiter
from app.security.redaction import Redactor
from app.storage.audit import AuditEvent, AuditStore
from app.storage.conversations import ConversationStore
from app.storage.kv import PreviewStore
from app.tools.compiler import PlanCompiler, PlanValidationError, quote_ident, quote_literal
from app.tools.openobserve_client import OpenObserveClient, OpenObserveError
from app.tools.promql import PromQLCompiler, PromQLGuard, choose_step
from app.tools.results import correlate, prom_rows, trace_rows
from app.tools.schema_discovery import SchemaRegistry, StreamSchema
from app.tools.time_range import TimeRangeError, resolve_time_range

log = logging.getLogger("obs_ai.orchestrator")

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


_TRACE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
TRACE_FIELDS = (
    "trace_id", "span_id", "reference_parent_span_id", "service_name", "operation_name",
    "start_time", "end_time", "duration", "span_status", "span_kind",
)
TRACE_DEFAULT_RANGE = "last_24_hours"


@dataclass
class Executed:
    """One query's outcome, already shaped for the UI and the analyst."""

    compiled: CompiledQuery
    info: QueryInfo
    rows: list[dict[str, Any]] = field(default_factory=list)  # raw, before redaction
    analyst_rows: list[dict[str, Any]] = field(default_factory=list)  # raw, before redaction
    summary: dict[str, Any] | None = None
    notes: list[str] = field(default_factory=list)
    duration_ms: int = 0

    @property
    def failed(self) -> bool:
        return self.info.status != "success"


@dataclass
class PreparedResults:
    tables: list[ResultTable] = field(default_factory=list)
    analyst_results: list[dict[str, Any]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    redaction: dict[str, int] = field(default_factory=dict)
    rules: set[str] = field(default_factory=set)
    rows_to_llm: int = 0


def _range_label(start_us: int, end_us: int, tz_name: str) -> str:
    tz = ZoneInfo(tz_name)
    fmt = "%Y-%m-%d %H:%M"
    start = datetime.fromtimestamp(start_us / 1e6, tz).strftime(fmt)
    end = datetime.fromtimestamp(end_us / 1e6, tz).strftime(fmt)
    return f"{start} – {end} {tz_name}"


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
        promql_compiler: PromQLCompiler,
        promql_guard: PromQLGuard,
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
        self.promql_compiler = promql_compiler
        self.promql_guard = promql_guard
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

        stored = response.model_dump(exclude={"result", "results"})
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
        inv, compiled, plan_resp = await self._plan_question(
            principal, org, req.message, context, history, emit
        )
        audit.provider, audit.model = plan_resp.provider, plan_resp.model
        base = {"conversation_id": conv_id, "provider": plan_resp.provider, "model": plan_resp.model}

        if compiled is None:
            status = "clarification_needed" if inv.action == "clarify" else "unsupported"
            return ChatResponse(
                **base, status=status,
                answer=inv.message or "This question cannot be answered with the available telemetry.",
            )

        audit.query = "\n\n".join(f"[{c.language}:{c.stream_type}] {c.query}" for c in compiled)
        audit.query_type = ",".join(dict.fromkeys(f"{c.language}:{c.stream_type}" for c in compiled))
        audit.streams = sorted({s for c in compiled for s in c.streams})
        await emit("plan", {
            "intent": inv.intent, "reasoning": inv.reasoning,
            "queries": [{"title": c.title, "method": c.kind, "streams": c.streams} for c in compiled],
        })
        for c in compiled:
            await emit("query", {
                "sql": c.query, "query": c.query, "language": c.language, "title": c.title,
                "time_range": c.time_range_label, "streams": c.streams,
            })
        await emit("status", {"stage": "executing", "message": "Running queries in OpenObserve"})

        executed = list(await asyncio.gather(*(self._run(c) for c in compiled)))
        queries = [e.info for e in executed]
        audit.rows_returned = sum(e.info.rows_returned or 0 for e in executed)

        prepared = self.prepare_results(executed)
        tables, analyst_results, limitations = prepared.tables, prepared.analyst_results, prepared.limitations
        rows_to_llm = prepared.rows_to_llm
        redaction, rules = prepared.redaction, prepared.rules
        audit.policy = {"llm_redaction": redaction, "llm_redaction_rules": sorted(rules)}
        limitations.extend(inv.missing_telemetry)

        correlation = correlate(
            [{"title": t.title or f"query {i + 1}", "rows": t.rows} for i, t in enumerate(tables)]
        ) if len(tables) > 1 else {}
        evidence = Evidence(
            time_range=compiled[0].time_range_label, queries_executed=len(executed),
            rows_returned=sum(e.info.rows_returned or 0 for e in executed),
            rows_sent_to_llm=rows_to_llm, correlation=correlation,
        )
        common = {
            **base, "evidence": evidence, "queries": queries, "results": tables, "result": tables[0],
            "visualization": compiled[0].visualization if len(compiled) == 1 else {"type": "table"},
        }

        if all(e.failed for e in executed):
            audit.detail = "; ".join(str(e.info.error) for e in executed)[:500]
            return ChatResponse(
                **common, status="failed",
                answer="The query failed in OpenObserve: " + "; ".join(str(e.info.error) for e in executed),
                limitations=limitations,
            )
        if not any(e.rows for e in executed):
            streams = ", ".join(sorted({s for c in compiled for s in c.streams}))
            return ChatResponse(
                **common, status="completed",
                answer=f"No matching records were found in '{streams}' for {compiled[0].time_range_label}.",
                analysis=Analysis(observations=["The queries returned 0 rows."], confidence="high"),
                limitations=limitations + [
                    "An empty result can also mean the filter values or field/label names do not match the data."
                ],
                follow_up_questions=["Widen the time range?", "Remove one of the filters?"],
            )

        await emit("status", {"stage": "analyzing", "message": "Analyzing results"})
        out, an_resp = await self.analyst.analyze(
            req.message,
            {"intent": inv.intent, "reasoning": inv.reasoning},
            analyst_results,
            correlation,
            [n for n in limitations if n.startswith("No ") or "failed" in n] + inv.missing_telemetry,
        )
        if out is None:
            return ChatResponse(
                **common, status="completed",
                answer=f"The queries returned {evidence.rows_returned} rows (shown below). "
                "The AI analysis could not be produced in a valid format.",
                limitations=limitations,
            )
        common.update(provider=an_resp.provider, model=an_resp.model)
        return ChatResponse(
            **common, status="completed",
            answer=out.answer,
            analysis=Analysis(
                observations=out.observations, interpretations=out.interpretations,
                recommendations=out.recommendations, confidence=out.confidence,
            ),
            limitations=limitations + out.limitations,
            follow_up_questions=out.follow_up_questions[:3],
        )

    # ------------------------------------------------- shared result handling

    def prepare_results(self, executed: list[Executed]) -> "PreparedResults":
        """Shape executed queries for the UI and (redacted) for the LLM."""
        dp = self.s.data_protection
        per_query_llm = max(10, dp.max_rows_to_llm // max(1, len(executed)))
        out = PreparedResults()
        for e in executed:
            c = e.compiled
            label = c.title or ", ".join(c.streams)
            out.tables.append(self._ui_table(e.rows, title=c.title, method=c.kind, summary=e.summary))
            out.limitations.extend(f"{label}: {n}" for n in e.notes)
            if e.failed:
                out.limitations.append(f"{label}: the query failed ({e.info.error}).")
                continue
            if not e.rows:
                out.limitations.append(
                    f"No {c.stream_type} data found for {label} ({', '.join(c.streams)}) in {c.time_range_label}."
                )
            if c.kind == "sql" and len(e.rows) >= c.limit:
                out.limitations.append(
                    f"{label}: the result reached the row limit ({c.limit}); more rows may exist."
                )
            llm_rows, stats = self.redactor.redact_rows(e.analyst_rows, per_query_llm, dp.max_value_chars)
            summary = self.redactor.redact_obj(e.summary, stats, dp.max_value_chars) if e.summary else None
            for k, v in stats.as_dict().items():
                out.redaction[k] = out.redaction.get(k, 0) + v
            out.rules.update(stats.rules)
            if stats.rows_dropped:
                out.limitations.append(
                    f"{label}: only {len(llm_rows)} of {len(e.analyst_rows)} rows were sent for AI analysis."
                )
            if stats.fields_masked or stats.values_masked:
                out.limitations.append(
                    f"{label}: some values were masked by the data-protection policy before analysis."
                )
            out.rows_to_llm += len(llm_rows)
            out.analyst_results.append({
                "title": label,
                "method": c.kind,
                "telemetry_type": c.stream_type,
                "streams": c.streams,
                "query": c.query,
                "time_range": c.time_range_label,
                "metadata": {
                    "rows_returned": e.info.rows_returned,
                    "rows_in_payload": len(llm_rows),
                    "row_limit": c.limit,
                    "columns": _columns(e.rows),
                    "query_duration_ms": e.duration_ms,
                    **({"step_seconds": c.step_seconds} if c.step_seconds else {}),
                },
                **({"trace_summary": summary} if summary else {}),
                "rows": llm_rows,
            })
        return out

    async def investigate(
        self,
        principal: Principal,
        org: str,
        question: str,
        context: dict[str, Any],
        time_range: TimeRange,
    ) -> tuple[Investigation, list[Executed], LLMResponse]:
        """Plan and run queries for a background investigation (no conversation)."""
        ctx = {"time_range": None, **context}
        inv, compiled, resp = await self._plan_question(
            principal, org, question, ctx, [], _noop, time_range_override=time_range,
        )
        if not compiled:
            return inv, [], resp
        executed = list(await asyncio.gather(*(self._run(c) for c in compiled)))
        return inv, executed, resp

    async def run_plan(self, principal: Principal, org: str, plan: QueryPlan) -> Executed:
        """Compile, guard and run one code-built plan (used for follow-up steps)."""
        schema = await self.schemas.get_schema(principal, org, plan.telemetry_type, plan.stream or "")
        compiled = await self._compile_plan(principal, org, plan, {(schema.stream_type, schema.name): schema})
        return await self._run(compiled)

    async def run_sql(
        self, principal: Principal, org: str, stream_type: str, sql: str, start_us: int, end_us: int,
        title: str | None = None,
    ) -> Executed:
        """Guard and run code-built SQL against the principal's scope (detectors, follow-ups)."""
        allowed = await self._allowed_names(principal, org, stream_type)
        guarded = self.guard.validate(sql, allowed)
        compiled = CompiledQuery(
            organization=org, stream_type=stream_type, streams=guarded.tables,  # type: ignore[arg-type]
            query=guarded.sql, start_us=start_us, end_us=end_us, limit=guarded.limit,
            time_range_label=_range_label(start_us, end_us, self.s.query.timezone),
            guard_notes=guarded.notes, title=title,
        )
        return await self._run(compiled)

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
                inv, all_compiled, resp = await self._plan_question(
                    principal, org, req.question or "", {"time_range": None}, [], _noop,
                    time_range_override=req.time_range,
                )
                audit.provider, audit.model = resp.provider, resp.model
                if not all_compiled:
                    raise NotExecutable(inv.action, inv.message or "Question cannot be turned into a query.")
                compiled = all_compiled[0]
            audit.query, audit.query_type = compiled.query, f"{compiled.language}:{compiled.stream_type}"
            audit.streams = compiled.streams
            audit.status = "success"
        except Exception as e:
            audit.status, audit.detail = "rejected", str(e)[:500]
            raise
        finally:
            self.audit.record(audit)

        qid = self.previews.put(principal.user_id, compiled.model_dump())
        return QueryPreviewResponse(
            query_id=qid, organization=org, stream_type=compiled.stream_type, streams=compiled.streams,
            language=compiled.language, sql=compiled.query, time_range=compiled.time_range_label,
            limit=compiled.limit, notes=compiled.guard_notes, expires_in_seconds=self.s.query.preview_ttl_seconds,
        )

    async def execute_preview(self, principal: Principal, query_id: str) -> QueryExecuteResponse:
        payload = self.previews.get(query_id, principal.user_id)
        if payload is None:
            raise PreviewNotFound(query_id)
        compiled = CompiledQuery.model_validate(payload)
        org = compiled.organization
        audit = AuditEvent(
            user_id=principal.user_id, action="query_execute", organization=org,
            query=compiled.query, query_type=f"{compiled.language}:{compiled.stream_type}", streams=compiled.streams,
        )
        t0 = time.monotonic()
        try:
            # Permissions may have changed since the preview: re-check everything.
            self.authorizer.resolve_organization(principal, org)
            self.rate_limiter.hit(principal.user_id, org)
            allowed = await self._allowed_names(principal, org, compiled.stream_type)
            if compiled.language == "promql":
                self.promql_guard.validate(compiled.query, allowed)
            else:
                self.guard.validate(compiled.query, allowed)
            executed = await self._run(compiled, raise_errors=True)
            audit.status, audit.rows_returned = "success", len(executed.rows)
        except Exception as e:
            audit.status, audit.detail = "failed", str(e)[:500]
            raise
        finally:
            audit.duration_ms = int((time.monotonic() - t0) * 1000)
            self.audit.record(audit)

        return QueryExecuteResponse(
            query=executed.info,
            result=self._ui_table(executed.rows, title=compiled.title, method=compiled.kind, summary=executed.summary),
        )

    # ---------------------------------------------------------------- helpers

    def _history(self, conv_id: str) -> list[dict[str, Any]]:
        turns = self.conversations.recent_turns(conv_id, self.s.ai.history_turns * 2)
        history = []
        for t in turns:
            if t["role"] == "user":
                history.append({"role": "user", "question": t.get("text", "")})
            else:
                history.append({
                    "role": "assistant",
                    "answer": (t.get("text") or "")[:600],
                    "queries": [
                        {
                            "method": q.get("method", "sql"),
                            "telemetry_type": q.get("telemetry_type"),
                            "stream": (q.get("streams") or [None])[0],
                            "query": q.get("query"),
                            "time_range": q.get("time_range"),
                        }
                        for q in (t.get("queries") or [])[:3]
                    ],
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
    ) -> tuple[Investigation, list[CompiledQuery] | None, LLMResponse]:
        await emit("status", {"stage": "discovering_schema", "message": "Discovering authorized streams"})
        streams = await self.schemas.authorized_streams(principal, org)
        if not streams:
            raise AuthorizationError(f"You have no queryable streams in organization '{org}'.")
        catalog = await self._candidate_schemas(principal, org, question, context, streams)
        by_key = {(s.stream_type, s.name): s for s in catalog}
        max_queries = max(1, self.s.query.max_queries_per_question)

        async def validate(inv: Investigation) -> list[CompiledQuery]:
            if len(inv.queries) > max_queries:
                raise PlanValidationError(f"Use at most {max_queries} queries.")
            out = []
            for i, plan in enumerate(inv.queries):
                if time_range_override is not None:
                    plan.time_range = time_range_override
                elif plan.time_range is None and context.get("time_range"):
                    plan.time_range = TimeRange(relative=context["time_range"])
                try:
                    out.append(await self._compile_plan(principal, org, plan, by_key))
                except PlanValidationError as e:
                    prefix = f"queries[{i}]: " if len(inv.queries) > 1 else ""
                    raise PlanValidationError(f"{prefix}{e}") from e
            return out

        await emit("status", {"stage": "planning", "message": "Planning the query"})
        tz = ZoneInfo(self.s.query.timezone)
        now_label = datetime.now(timezone.utc).astimezone(tz).isoformat(timespec="seconds")
        return await self.planner.plan(
            question, catalog, history, context, now_label, self.s.query.max_fields_per_stream, validate,
            max_queries=max_queries,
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
            # The page's stream comes first, but cross-signal questions may still need others.
            rest = [s for s in streams if s not in chosen]
            if rest and len(streams) <= limit:
                chosen = chosen + rest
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
        if plan.method == "promql" and plan.telemetry_type != "metrics":
            raise PlanValidationError("method 'promql' is only for metrics streams.")
        if plan.method == "trace" and plan.telemetry_type != "traces":
            raise PlanValidationError("method 'trace' is only for traces streams.")
        schema = by_key.get((plan.telemetry_type, plan.stream))
        if schema is None:
            raise PlanValidationError(
                f"Stream '{plan.stream}' ({plan.telemetry_type}) is not one of the available streams."
            )
        time_range = plan.time_range
        if plan.method == "trace" and time_range is None:
            time_range = TimeRange(relative=TRACE_DEFAULT_RANGE)
        try:
            start_us, end_us, label = resolve_time_range(time_range, self.s.query)
        except TimeRangeError as e:
            raise PlanValidationError(str(e)) from e
        allowed = await self._allowed_names(principal, org, plan.telemetry_type)
        common = {
            "organization": org, "stream_type": plan.telemetry_type, "kind": plan.method,
            "title": (plan.title or plan.intent or "").replace("_", " ")[:120] or None,
            "start_us": start_us, "end_us": end_us, "time_range_label": label,
        }

        if plan.method == "promql":
            query = self.promql_compiler.compile(plan, schema)
            guarded_prom = self.promql_guard.validate(query, allowed)
            instant = bool(plan.promql and plan.promql.query_type == "instant")
            step = None if instant else choose_step((end_us - start_us) // 1_000_000, self.s.query.promql_max_points)
            return CompiledQuery(
                **common, streams=guarded_prom.metrics, language="promql", query=guarded_prom.query,
                step_seconds=step, instant=instant, limit=self.s.query.promql_max_series,
                guard_notes=guarded_prom.notes,
                visualization={"type": "table"},
            )

        if plan.method == "trace":
            trace_id = (plan.trace_id or "").strip()
            if not _TRACE_ID.match(trace_id):
                raise PlanValidationError("method 'trace' needs a valid trace_id.")
            if "trace_id" not in schema.fields:
                raise PlanValidationError(f"Stream '{schema.name}' has no trace_id field.")
            cols = ", ".join(quote_ident(f) for f in TRACE_FIELDS if f in schema.fields)
            order = quote_ident("start_time") if "start_time" in schema.fields else quote_ident("_timestamp")
            sql = (
                f"SELECT {cols} FROM {quote_ident(schema.name)} "
                f"WHERE {quote_ident('trace_id')} = {quote_literal(trace_id)} "
                f"ORDER BY {order} ASC LIMIT {self.s.query.max_trace_spans}"
            )
            guarded = self.guard.validate(sql, allowed)
            return CompiledQuery(
                **common, streams=guarded.tables, query=guarded.sql, trace_id=trace_id,
                limit=guarded.limit, guard_notes=guarded.notes, visualization={"type": "table"},
            )

        sql, _, visualization = self.compiler.compile(plan, schema)
        guarded = self.guard.validate(sql, allowed)
        return CompiledQuery(
            **common, streams=guarded.tables, query=guarded.sql,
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
            organization=org, stream_type=stream_type, streams=guarded.tables, query=guarded.sql,  # type: ignore[arg-type]
            start_us=start_us, end_us=end_us, time_range_label=label, limit=guarded.limit,
            guard_notes=guarded.notes,
        )

    async def _run(self, compiled: CompiledQuery, raise_errors: bool = False) -> Executed:
        """Execute one compiled query; OpenObserve errors become a failed result."""
        info = QueryInfo(
            telemetry_type=compiled.stream_type, organization=compiled.organization,
            streams=compiled.streams, query=compiled.query, time_range=compiled.time_range_label,
            status="success", notes=compiled.guard_notes, language=compiled.language,
            method=compiled.kind, title=compiled.title,
        )
        tz = ZoneInfo(self.s.query.timezone)
        try:
            if compiled.language == "promql":
                prom = await self.oo.promql(
                    compiled.organization, compiled.query,
                    compiled.start_us // 1_000_000, compiled.end_us // 1_000_000,
                    None if compiled.instant else compiled.step_seconds,
                )
                rows, analyst_rows, notes = prom_rows(
                    prom, compiled.streams[0] if compiled.streams else "", tz, self.s.query.promql_max_series
                )
                info.duration_ms, info.rows_returned = prom.duration_ms, len(prom.result)
                return Executed(compiled, info, rows, analyst_rows, None, notes, prom.duration_ms)

            result = await self.oo.search(
                compiled.organization, compiled.stream_type, compiled.query,
                compiled.start_us, compiled.end_us, size=compiled.limit,
            )
            info.duration_ms, info.rows_returned = result.duration_ms, len(result.hits)
            if compiled.kind == "trace":
                spans, summary = trace_rows(result.hits, tz)
                notes = []
                if len(result.hits) >= compiled.limit:
                    notes.append(f"The trace has more than {compiled.limit} spans; only the first were analyzed.")
                return Executed(compiled, info, spans, spans, summary or None, notes, result.duration_ms)
            return Executed(compiled, info, result.hits, result.hits, None, [], result.duration_ms)
        except OpenObserveError as e:
            if raise_errors:
                raise
            info.status, info.error = "failed", str(e)
            return Executed(compiled, info)

    def _ui_table(
        self,
        hits: list[dict[str, Any]],
        title: str | None = None,
        method: str = "sql",
        summary: dict[str, Any] | None = None,
    ) -> ResultTable:
        dp = self.s.data_protection
        if dp.redact_ui_results:
            rows, _ = self.redactor.redact_rows(hits, dp.max_rows_to_ui, dp.max_value_chars * 4)
            if summary:
                summary = self.redactor.redact_obj(summary, max_chars=dp.max_value_chars * 4)
        else:
            rows = hits[: dp.max_rows_to_ui]
        return ResultTable(
            title=title, method=method, summary=summary,  # type: ignore[arg-type]
            columns=_columns(hits), rows=rows, total=len(hits), truncated=len(hits) > len(rows),
        )
