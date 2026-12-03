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


class QueryPlan(BaseModel):
    intent: str
    # "query" plans are executed; "clarify" asks the user a question; "unsupported" explains why not.
    action: Literal["query", "clarify", "unsupported"] = "query"
    message: str | None = None
    telemetry_type: StreamType = "logs"
    stream: str | None = None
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


class CompiledQuery(BaseModel):
    """A validated, executable query bound to an organization and time range."""

    organization: str
    stream_type: StreamType
    streams: list[str]
    sql: str
    start_us: int
    end_us: int
    time_range_label: str
    limit: int
    guard_notes: list[str] = Field(default_factory=list)
    visualization: dict[str, Any] = Field(default_factory=lambda: {"type": "table"})
