"""LLM-driven structured query planning."""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, TypeVar

from pydantic import ValidationError

from app.providers.base import LLMMessage, LLMResponse, parse_json_object
from app.providers.router import ProviderRouter
from app.schemas.plan import QueryPlan
from app.tools.compiler import PlanValidationError
from app.tools.schema_discovery import StreamSchema

T = TypeVar("T")

PLANNER_SYSTEM = """\
You are the query planner of Nusumma Observability AI, an assistant for an \
OpenObserve telemetry platform (logs, metrics, traces).

Turn the user's question into ONE structured query plan as a JSON object. \
You do not write SQL; the backend compiles your plan.

Strict rules:
- Use ONLY streams and fields listed in "available_streams". Never invent \
stream or field names. Field names are case-sensitive.
- If the question cannot be answered with the available streams/fields, \
return action "unsupported" with a short "message" explaining what is missing.
- If the question is ambiguous in a way that changes the query (e.g. which \
application or stream), return action "clarify" with a concrete question in \
"message". Prefer reasonable defaults over asking when possible.
- "_timestamp" is the event time in microseconds. The time window is given \
by "time_range", never as a filter on _timestamp.
- For counts/averages/percentiles/top-N use "metrics" (+ optional \
"dimensions"). For trends over time use "time_bucket". For listing raw \
events use "select_fields" (no metrics) and sort by "_timestamp" desc.
- Keep "limit" small (<= 100) unless the user asks for more.
- Use conversation_history to resolve follow-up questions.

JSON schema (omit fields you do not need):
{
  "action": "query" | "clarify" | "unsupported",
  "message": string (for clarify/unsupported),
  "intent": short snake_case description,
  "telemetry_type": "logs" | "metrics" | "traces",
  "stream": exact stream name,
  "time_range": {"relative": "last_15_minutes" | "last_N_hours" | "last_N_days" | "today" | "yesterday"}
                | {"start": ISO-8601, "end": ISO-8601},
  "filters": [{"field": name, "op": "eq|neq|gt|gte|lt|lte|contains|in|not_in|is_null|not_null", "value": any}],
  "dimensions": [field names to group by],
  "metrics": [{"function": "count|count_distinct|sum|avg|min|max|percentile", "field": name (optional for count), "percentile": 95, "alias": snake_case}],
  "time_bucket": {"interval": "1 minute" | "5 minutes" | "1 hour" | "1 day"},
  "select_fields": [field names],
  "sort": [{"field": dimension, metric alias, or field, "direction": "asc|desc"}],
  "limit": integer,
  "reasoning": one sentence on why this stream/fields were chosen
}
"""

SELECTOR_SYSTEM = """\
You select which telemetry streams are relevant to a question. Return JSON \
{"streams": [{"telemetry_type": ..., "stream": ...}]} with at most %d entries, \
using only names from the provided list, most relevant first.
"""


class PlannerFailed(Exception):
    def __init__(self, message: str, last_error: str | None = None) -> None:
        super().__init__(message)
        self.last_error = last_error


class Planner:
    def __init__(self, router: ProviderRouter, max_attempts: int) -> None:
        self._router = router
        self._max_attempts = max(1, max_attempts)

    async def select_streams(
        self,
        question: str,
        context: dict[str, Any],
        streams: list[tuple[str, str]],
        max_streams: int,
    ) -> tuple[list[tuple[str, str]], LLMResponse]:
        provider = self._router.for_task("query_planning")
        payload = {
            "question": question,
            "context": context,
            "streams": [{"telemetry_type": t, "stream": s} for t, s in streams],
        }
        resp = await provider.generate(
            SELECTOR_SYSTEM % max_streams,
            [LLMMessage("user", json.dumps(payload, ensure_ascii=False))],
        )
        allowed = set(streams)
        chosen: list[tuple[str, str]] = []
        try:
            for item in parse_json_object(resp.text).get("streams", []):
                key = (str(item.get("telemetry_type")), str(item.get("stream")))
                if key in allowed and key not in chosen:
                    chosen.append(key)
        except (ValueError, AttributeError):
            pass
        return chosen[:max_streams], resp

    async def plan(
        self,
        question: str,
        catalog: list[StreamSchema],
        history: list[dict[str, Any]],
        context: dict[str, Any],
        now_label: str,
        max_fields: int,
        validate: Callable[[QueryPlan], Awaitable[T]],
    ) -> tuple[QueryPlan, T | None, LLMResponse]:
        provider = self._router.for_task("query_planning")
        payload = {
            "current_time": now_label,
            "question": question,
            "user_context": {k: v for k, v in context.items() if v},
            "conversation_history": history,
            "available_streams": [s.to_prompt(max_fields) for s in catalog],
        }
        messages = [LLMMessage("user", json.dumps(payload, ensure_ascii=False, default=str))]
        last_error: str | None = None
        resp: LLMResponse | None = None

        for _ in range(self._max_attempts):
            resp = await provider.generate(PLANNER_SYSTEM, messages)
            try:
                plan = QueryPlan.model_validate(parse_json_object(resp.text))
                if plan.action != "query":
                    return plan, None, resp
                compiled = await validate(plan)
                return plan, compiled, resp
            except (ValueError, ValidationError, PlanValidationError) as e:
                last_error = _short_error(e)
            messages = [
                *messages,
                LLMMessage("assistant", resp.text[:4000]),
                LLMMessage(
                    "user",
                    f"The plan was rejected: {last_error}\n"
                    "Return a corrected JSON plan using only the listed streams and fields.",
                ),
            ]
        raise PlannerFailed("Could not produce a valid query plan.", last_error)


def _short_error(e: Exception) -> str:
    if isinstance(e, ValidationError):
        parts = [f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in e.errors()[:5]]
        return "; ".join(parts)
    return str(e)[:500]
