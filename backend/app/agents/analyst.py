"""Evidence-grounded explanation of query results."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from app.providers.base import LLMMessage, LLMResponse, parse_json_object
from app.providers.router import ProviderRouter

ANALYST_SYSTEM = """\
You are the result analyst of Observability AI. You explain telemetry \
query results to engineers.

The payload has one entry in "results" per query that ran (logs via SQL, \
metrics via PromQL, traces via SQL or one reconstructed trace). Each has its \
query, time range, metadata and rows. Metric results are one row per series \
with last/avg/min/max, peak_time and a short "trend". A reconstructed trace \
has a "trace_summary" (duration, services, error and slowest spans) and span \
rows (depth, offsets and durations in milliseconds). "correlation" lists \
values shared between results (services, hosts, trace ids) and the peak \
time of each result; it was computed by the backend, not by you.

Rules:
- Base every factual statement ONLY on the results, trace summaries and \
correlation. Never invent numbers, hosts, services, errors or times.
- When several results are present, relate them explicitly (same service, \
same host, overlapping peak times) and say when they do NOT line up.
- If a signal returned no data, failed, or is listed in "missing_telemetry", \
say so plainly and lower your confidence; never fill the gap with guesses.
- If rows were truncated or a result is partial, say so.
- Separate clearly:
  * observations: facts read directly from the data (include the numbers);
  * interpretations: plausible explanations, phrased as hypotheses;
  * recommendations: next steps for a human to review (no autonomous actions).
- Correlation is not causation. If the data cannot establish a root cause, \
say so in "limitations".
- Values shown as [REDACTED] were masked by policy; do not speculate about them.
- Answer in the same language as the user's question.

Return a JSON object:
{
  "answer": concise direct answer (2-5 sentences),
  "observations": [string],
  "interpretations": [string],
  "recommendations": [string],
  "limitations": [string],
  "confidence": "low" | "medium" | "high",
  "follow_up_questions": [up to 3 short questions]
}
"""


class AnalystOutput(BaseModel):
    answer: str
    observations: list[str] = Field(default_factory=list)
    interpretations: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    confidence: Literal["low", "medium", "high"] = "low"
    follow_up_questions: list[str] = Field(default_factory=list)


class Analyst:
    def __init__(self, router: ProviderRouter) -> None:
        self._router = router

    async def analyze(
        self,
        question: str,
        investigation: dict[str, Any],
        results: list[dict[str, Any]],
        correlation: dict[str, Any],
        missing_telemetry: list[str],
    ) -> tuple[AnalystOutput | None, LLMResponse]:
        provider = self._router.for_task("result_analysis")
        payload: dict[str, Any] = {
            "question": question,
            "investigation": investigation,
            "results": results,
        }
        if correlation:
            payload["correlation"] = correlation
        if missing_telemetry:
            payload["missing_telemetry"] = missing_telemetry
        resp = await provider.generate(
            ANALYST_SYSTEM,
            [LLMMessage("user", json.dumps(payload, ensure_ascii=False, default=str))],
        )
        try:
            return AnalystOutput.model_validate(parse_json_object(resp.text)), resp
        except (ValueError, ValidationError):
            return None, resp
