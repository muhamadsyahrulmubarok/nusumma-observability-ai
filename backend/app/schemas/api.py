"""Request/response models of the public AI backend API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.config import StreamType
from app.schemas.plan import TimeRange


class ChatContext(BaseModel):
    organization: str | None = None
    application: str | None = None
    stream: str | None = None
    # Either a relative keyword ("today", "last_24_hours") or omitted.
    time_range: str | None = None


class ChatRequest(BaseModel):
    conversation_id: str | None = None
    message: str = Field(min_length=1, max_length=4000)
    context: ChatContext = Field(default_factory=ChatContext)


class QueryInfo(BaseModel):
    telemetry_type: StreamType
    language: Literal["sql", "promql"] = "sql"
    method: Literal["sql", "promql", "trace"] = "sql"
    title: str | None = None
    organization: str
    streams: list[str]
    query: str
    time_range: str
    status: Literal["success", "failed", "rejected"]
    duration_ms: int | None = None
    rows_returned: int | None = None
    error: str | None = None
    notes: list[str] = Field(default_factory=list)


class Evidence(BaseModel):
    time_range: str | None = None
    queries_executed: int = 0
    rows_returned: int = 0
    rows_sent_to_llm: int = 0
    # Cross-query links (shared services/hosts/trace ids, peak times) when 2+ queries ran.
    correlation: dict[str, Any] = Field(default_factory=dict)


class Analysis(BaseModel):
    observations: list[str] = Field(default_factory=list)
    interpretations: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    confidence: Literal["low", "medium", "high"] = "low"


class ResultTable(BaseModel):
    title: str | None = None
    method: Literal["sql", "promql", "trace"] = "sql"
    # Trace reconstruction: root, duration, services, error and slowest spans.
    summary: dict[str, Any] | None = None
    columns: list[str] = Field(default_factory=list)
    rows: list[dict[str, Any]] = Field(default_factory=list)
    total: int = 0
    truncated: bool = False


class ChatResponse(BaseModel):
    conversation_id: str
    message_id: str | None = None
    status: Literal["completed", "clarification_needed", "unsupported", "rejected", "failed"]
    answer: str
    analysis: Analysis = Field(default_factory=Analysis)
    evidence: Evidence = Field(default_factory=Evidence)
    queries: list[QueryInfo] = Field(default_factory=list)
    # First query's result (kept for older clients); ``results`` has one entry per query.
    result: ResultTable | None = None
    results: list[ResultTable] = Field(default_factory=list)
    visualization: dict[str, Any] = Field(default_factory=lambda: {"type": "none"})
    limitations: list[str] = Field(default_factory=list)
    follow_up_questions: list[str] = Field(default_factory=list)
    provider: str | None = None
    model: str | None = None


class QueryPreviewRequest(BaseModel):
    organization: str | None = None
    # Provide exactly one of: question (planned by the LLM) or sql (validated as-is).
    question: str | None = Field(default=None, max_length=4000)
    sql: str | None = Field(default=None, max_length=8000)
    stream_type: StreamType = "logs"
    time_range: TimeRange | None = None


class QueryPreviewResponse(BaseModel):
    query_id: str
    organization: str
    stream_type: StreamType
    streams: list[str]
    language: Literal["sql", "promql"] = "sql"
    # The query text (named ``sql`` for backward compatibility; PromQL when language is promql).
    sql: str
    time_range: str
    limit: int
    notes: list[str] = Field(default_factory=list)
    expires_in_seconds: int


class QueryExecuteRequest(BaseModel):
    query_id: str


class QueryExecuteResponse(BaseModel):
    query: QueryInfo
    result: ResultTable
    redaction: dict[str, int] = Field(default_factory=dict)


class SetDefaultProviderRequest(BaseModel):
    provider: str
