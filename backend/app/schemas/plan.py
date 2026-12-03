"""Structured query plan returned by the LLM.

The LLM never produces SQL directly on the main path: it produces this plan,
which the backend validates against the discovered schema and compiles into
SQL deterministically.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.config import StreamType

FilterOp = Literal[
    "eq", "neq", "gt", "gte", "lt", "lte", "contains", "in", "not_in", "is_null", "not_null"
]
MetricFunction = Literal["count", "count_distinct", "sum", "avg", "min", "max", "percentile"]


class TimeRange(BaseModel):
    # e.g. "last_15_minutes", "last_24_hours", "last_7_days", "today", "yesterday"
    relative: str | None = None
    start: datetime | None = None
    end: datetime | None = None


class Filter(BaseModel):
    field: str
    op: FilterOp
    value: Any = None


class Metric(BaseModel):
    function: MetricFunction
    field: str | None = None
    percentile: float | None = None
    alias: str | None = None

    @field_validator("percentile")
    @classmethod
    def _check_percentile(cls, v: float | None) -> float | None:
        if v is None:
            return v
        if 1 < v <= 100:  # accept 95 as well as 0.95
            v = v / 100
        if not 0 < v < 1:
            raise ValueError("percentile must be between 0 and 100 (exclusive)")
        return v


class Sort(BaseModel):
    field: str
    direction: Literal["asc", "desc"] = "desc"


class TimeBucket(BaseModel):
    # e.g. "1 minute", "5 minutes", "1 hour", "1 day"
    interval: str


QueryMethod = Literal["sql", "promql", "trace"]
LabelOp = Literal["eq", "neq", "regex", "not_regex"]
RangeFunction = Literal[
    "none", "rate", "irate", "increase", "delta", "deriv",
    "avg_over_time", "max_over_time", "min_over_time", "sum_over_time", "count_over_time",
]
VectorAggregation = Literal["none", "sum", "avg", "max", "min", "count"]


class LabelMatcher(BaseModel):
    label: str
    op: LabelOp = "eq"
    value: str


class PromQLSpec(BaseModel):
    """Structured PromQL; the metric is ``QueryPlan.stream`` (one stream per metric)."""

    matchers: list[LabelMatcher] = Field(default_factory=list)
    function: RangeFunction = "none"
    # Range-vector window for ``function``, e.g. "5m", "1h".
    window: str | None = None
    aggregation: VectorAggregation = "none"
    by: list[str] = Field(default_factory=list)
    # histogram_quantile over a *_bucket metric, e.g. 0.95.
    quantile: float | None = None
    topk: int | None = None
    query_type: Literal["range", "instant"] = "range"

    @field_validator("quantile")
    @classmethod
    def _check_quantile(cls, v: float | None) -> float | None:
        if v is None:
            return v
        if 1 < v <= 100:
            v = v / 100
        if not 0 < v < 1:
            raise ValueError("quantile must be between 0 and 1 (exclusive)")
        return v


class QueryPlan(BaseModel):
    intent: str = "query"
    # "query" plans are executed; "clarify" asks the user a question; "unsupported" explains why not.
    action: Literal["query", "clarify", "unsupported"] = "query"
    message: str | None = None
    # sql: OpenObserve SQL search; promql: metrics via PromQL; trace: spans of one trace_id.
    method: QueryMethod = "sql"
    title: str | None = None
    telemetry_type: StreamType = "logs"
    stream: str | None = None
    promql: PromQLSpec | None = None
    trace_id: str | None = None
    time_range: TimeRange | None = None
    filters: list[Filter] = Field(default_factory=list)
    dimensions: list[str] = Field(default_factory=list)
    metrics: list[Metric] = Field(default_factory=list)
    time_bucket: TimeBucket | None = None
    select_fields: list[str] = Field(default_factory=list)
    sort: list[Sort] = Field(default_factory=list)
    limit: int | None = None
    reasoning: str | None = None

    @field_validator("sort", mode="before")
    @classmethod
    def _sort_as_list(cls, v: Any) -> Any:
        # The architecture document shows sort as a single object; accept both.
        if isinstance(v, dict):
            return [v]
        return v


class Investigation(BaseModel):
    """What the planner returns: one or more sub-queries answering one question."""

    action: Literal["query", "clarify", "unsupported"] = "query"
    message: str | None = None
    intent: str = "query"
    reasoning: str | None = None
    queries: list[QueryPlan] = Field(default_factory=list)
    # Signals the question needs that the available streams do not have.
    missing_telemetry: list[str] = Field(default_factory=list)

    @classmethod
    def from_llm(cls, data: dict[str, Any]) -> "Investigation":
        if not isinstance(data, dict):
            raise ValueError("The plan must be a JSON object.")
        if "queries" not in data:
            single = QueryPlan.model_validate(data)
            return cls(
                action=single.action, message=single.message, intent=single.intent,
                reasoning=single.reasoning, queries=[single] if single.action == "query" else [],
            )
        inv = cls.model_validate(data)
        shared = data.get("time_range")
        for q in inv.queries:
            if q.time_range is None and shared:
                q.time_range = TimeRange.model_validate(shared)
        if inv.action == "query" and not inv.queries:
            raise ValueError("queries: at least one query is required")
        return inv

    @property
    def primary(self) -> QueryPlan | None:
        return self.queries[0] if self.queries else None


class CompiledQuery(BaseModel):
    """A validated, executable query bound to an organization and time range."""

    organization: str
    stream_type: StreamType
    streams: list[str]
    language: Literal["sql", "promql"] = "sql"
    kind: QueryMethod = "sql"
    title: str | None = None
    query: str
    step_seconds: int | None = None
    instant: bool = False
    trace_id: str | None = None
    start_us: int
    end_us: int
    time_range_label: str
    limit: int
    guard_notes: list[str] = Field(default_factory=list)
    visualization: dict[str, Any] = Field(default_factory=lambda: {"type": "table"})
