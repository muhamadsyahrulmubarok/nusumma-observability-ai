"""LLM-driven structured query planning."""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, TypeVar

from pydantic import ValidationError

from app.providers.base import LLMMessage, LLMResponse, parse_json_object
from app.providers.router import ProviderRouter
from app.schemas.plan import Investigation
from app.tools.compiler import PlanValidationError
from app.tools.schema_discovery import StreamSchema

T = TypeVar("T")

PLANNER_SYSTEM = """\
You are the query planner of Observability AI, an assistant for an \
OpenObserve telemetry platform (logs, metrics, traces).

Turn the user's question into a structured investigation plan (JSON). You do \
not write SQL or PromQL; the backend compiles your plan.

Strict rules:
- Use ONLY streams, fields and labels listed in "available_streams". Never \
invent names. Names are case-sensitive.
- If the question cannot be answered with the available streams, return \
action "unsupported" with a short "message" saying which signal is missing \
(for example "there is no traces stream for service X").
- If the question is ambiguous in a way that changes the query, return action \
"clarify" with a concrete question in "message". Prefer reasonable defaults.
- The time window is given by "time_range", never as a filter on a time field.
- Use conversation_history to resolve follow-up questions.

Choosing the method for each query:
- logs: method "sql". For counts/averages/percentiles/top-N use "metrics" (+ \
optional "dimensions"); for trends use "time_bucket"; for raw events use \
"select_fields" (no metrics) sorted by "_timestamp" desc.
- metrics: prefer method "promql". Each metric is its own stream; its fields \
other than _timestamp/value are labels. Use "metric_type" when present:
  * counter (often *_total): function "rate" (per second) or "increase", \
window like "5m", usually aggregation "sum" by a label;
  * gauge: function "none" or "avg_over_time"/"max_over_time";
  * histogram (*_bucket): set "quantile" (e.g. 0.95) and optional "by"; the \
backend builds histogram_quantile(sum by (le, ...) (rate(...))).
  Use query_type "instant" for a single current value, "range" for a trend.
- traces: method "sql" for aggregations over spans (fields include \
service_name, operation_name, span_status = 'ERROR' for errors, duration in \
MICROSECONDS, start_time/end_time in NANOSECONDS, trace_id). Method "trace" \
with "trace_id" fetches one complete trace (all spans, durations, errors).
- Cross-signal questions ("why is X slow", "correlate errors with latency", \
"what happened at 10:00") may use up to %(max_queries)d queries, e.g. a logs \
error trend + a latency metric + the slowest traces, over the same time_range. \
Use one query when one is enough. Give every query a short "title".
- If a signal the question needs does not exist, still run the queries you \
can and list what is missing in "missing_telemetry".
- Keep "limit" small (<= 100) unless the user asks for more.

JSON (omit fields you do not need):
{
  "action": "query" | "clarify" | "unsupported",
  "message": string (for clarify/unsupported),
  "intent": short snake_case description,
  "reasoning": one sentence on why these streams/methods were chosen,
  "time_range": {"relative": "last_15_minutes" | "last_N_hours" | "last_N_days" | "today" | "yesterday"}
                | {"start": ISO-8601, "end": ISO-8601},
  "missing_telemetry": [string],
  "queries": [
    {
      "title": short human label,
      "method": "sql" | "promql" | "trace",
      "telemetry_type": "logs" | "metrics" | "traces",
      "stream": exact stream (for promql: the metric stream),
      "time_range": optional per-query override,

      // method "sql":
      "filters": [{"field": name, "op": "eq|neq|gt|gte|lt|lte|contains|in|not_in|is_null|not_null", "value": any}],
      "dimensions": [field names to group by],
      "metrics": [{"function": "count|count_distinct|sum|avg|min|max|percentile", "field": name (optional for count), "percentile": 95, "alias": snake_case}],
      "time_bucket": {"interval": "1 minute" | "5 minutes" | "1 hour" | "1 day"},
      "select_fields": [field names],
      "sort": [{"field": dimension, metric alias, or field, "direction": "asc|desc"}],
      "limit": integer,

      // method "promql":
      "promql": {
        "matchers": [{"label": name, "op": "eq|neq|regex|not_regex", "value": string}],
        "function": "none|rate|irate|increase|delta|deriv|avg_over_time|max_over_time|min_over_time|sum_over_time|count_over_time",
        "window": "5m",
        "aggregation": "none|sum|avg|max|min|count",
        "by": [label names],
        "quantile": 0.95,
        "topk": integer,
        "query_type": "range" | "instant"
      },

      // method "trace":
      "trace_id": string
    }
  ]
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
        validate: Callable[[Investigation], Awaitable[T]],
        max_queries: int = 3,
    ) -> tuple[Investigation, T | None, LLMResponse]:
        provider = self._router.for_task("query_planning")
        payload = {
            "current_time": now_label,
            "question": question,
            "user_context": {k: v for k, v in context.items() if v},
            "conversation_history": history,
            "available_streams": [s.to_prompt(max_fields) for s in catalog],
        }
        system = PLANNER_SYSTEM % {"max_queries": max_queries}
        messages = [LLMMessage("user", json.dumps(payload, ensure_ascii=False, default=str))]
        last_error: str | None = None
        resp: LLMResponse | None = None

        for _ in range(self._max_attempts):
            resp = await provider.generate(system, messages)
            try:
                inv = Investigation.from_llm(parse_json_object(resp.text))
                if inv.action != "query":
                    return inv, None, resp
                compiled = await validate(inv)
                return inv, compiled, resp
            except (ValueError, ValidationError, PlanValidationError) as e:
                last_error = _short_error(e)
            messages = [
                *messages,
                LLMMessage("assistant", resp.text[:4000]),
                LLMMessage(
                    "user",
                    f"The plan was rejected: {last_error}\n"
                    "Return a corrected JSON plan using only the listed streams, fields and labels.",
                ),
            ]
        raise PlannerFailed("Could not produce a valid query plan.", last_error)


def _short_error(e: Exception) -> str:
    if isinstance(e, ValidationError):
        parts = [f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in e.errors()[:5]]
        return "; ".join(parts)
    return str(e)[:500]
