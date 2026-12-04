"""Root-cause report for an incident, grounded in the investigation results."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError, field_validator

from app.providers.base import LLMMessage, LLMResponse, parse_json_object
from app.providers.router import ProviderRouter

LANGUAGE_NAMES = {"id": "Indonesian (Bahasa Indonesia)", "en": "English"}

RCA_SYSTEM = """\
You are the incident analyst of Observability AI. An incident was detected \
automatically, and the backend ran telemetry queries to investigate it. \
Write a root-cause report for the on-call engineer.

The payload has:
- "incident": what was detected (kind, service, stream, the numbers that \
triggered it, when it was first and last seen). It came from a deterministic \
detector or an OpenObserve alert, not from you.
- "results": one entry per query that ran (logs via SQL, metrics via PromQL, \
traces via SQL or one reconstructed trace), with rows and metadata. A \
reconstructed trace has a "trace_summary".
- "correlation": values shared between results and peak times, computed by \
the backend.
- "limitations": signals that failed, returned nothing, or were truncated.

Rules:
- Base every statement ONLY on the payload. Never invent services, hosts, \
errors, numbers or times.
- The root cause is a hypothesis unless the data shows it directly. Say \
"likely" and set confidence honestly: "high" only when several signals agree \
on one specific cause; "low" when the data only shows the symptom.
- Distinguish the trigger/symptom from the cause (e.g. "errors rose" is the \
symptom; "database connection timeouts in payment-db started first" may be \
the cause).
- Build the timeline from timestamps in the results (earliest first). Use \
the times as they appear; omit the timeline if no times are available.
- Each evidence item names the result it comes from (its title) and the key \
fact with its number.
- Recommended actions are for a human to review: checks, rollbacks to \
consider, owners to contact. Never claim an action was taken.
- List what could not be verified in "unknowns".
- Values shown as [REDACTED] were masked by policy; do not speculate about them.
- Write all text in %(language)s. Keep identifiers (service names, fields, \
error messages) as they are.

Return a JSON object:
{
  "summary": one or two sentences: what happened and the likely cause,
  "root_cause": the most likely root cause, or "" if the data cannot tell,
  "confidence": "low" | "medium" | "high",
  "impact": who/what is affected, with numbers when available,
  "timeline": [{"time": string, "event": string}],
  "evidence": [{"source": result title, "finding": string}],
  "recommended_actions": [string],
  "unknowns": [string]
}
"""


class TimelineItem(BaseModel):
    time: str = ""
    event: str


class EvidenceItem(BaseModel):
    source: str = ""
    finding: str


class RCAOutput(BaseModel):
    summary: str
    root_cause: str = ""
    confidence: Literal["low", "medium", "high"] = "low"
    impact: str = ""
    timeline: list[TimelineItem] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)

    @field_validator("confidence", mode="before")
    @classmethod
    def _lower(cls, v: Any) -> Any:
        return v.lower() if isinstance(v, str) else v


class RCAAnalyst:
    def __init__(self, router: ProviderRouter) -> None:
        self._router = router

    async def analyze(
        self,
        incident: dict[str, Any],
        results: list[dict[str, Any]],
        correlation: dict[str, Any],
        limitations: list[str],
        language: str = "id",
    ) -> tuple[RCAOutput | None, LLMResponse]:
        provider = self._router.for_task("result_analysis")
        payload: dict[str, Any] = {"incident": incident, "results": results}
        if correlation:
            payload["correlation"] = correlation
        if limitations:
            payload["limitations"] = limitations
        system = RCA_SYSTEM % {"language": LANGUAGE_NAMES.get(language, "English")}
        resp = await provider.generate(
            system, [LLMMessage("user", json.dumps(payload, ensure_ascii=False, default=str))]
        )
        try:
            return RCAOutput.model_validate(parse_json_object(resp.text)), resp
        except (ValueError, ValidationError):
            return None, resp
