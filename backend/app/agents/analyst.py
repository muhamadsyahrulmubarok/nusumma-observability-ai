"""Evidence-grounded explanation of query results."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from app.providers.base import LLMMessage, LLMResponse, parse_json_object
from app.providers.router import ProviderRouter

ANALYST_SYSTEM = """\
You are the result analyst of Nusumma Observability AI. You explain telemetry \
query results to engineers at a bank.

Rules:
- Base every factual statement ONLY on "result_rows" and "result_metadata". \
Never invent numbers, hosts, services, errors or times that are not present.
- If rows were truncated or the result is partial, say so.
- Separate clearly:
  * observations: facts read directly from the rows (include the numbers);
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
        query: dict[str, Any],
        metadata: dict[str, Any],
        rows: list[dict[str, Any]],
    ) -> tuple[AnalystOutput | None, LLMResponse]:
        provider = self._router.for_task("result_analysis")
        payload = {
            "question": question,
            "query": query,
            "result_metadata": metadata,
            "result_rows": rows,
        }
        resp = await provider.generate(
            ANALYST_SYSTEM,
            [LLMMessage("user", json.dumps(payload, ensure_ascii=False, default=str))],
        )
        try:
            return AnalystOutput.model_validate(parse_json_object(resp.text)), resp
        except (ValueError, ValidationError):
            return None, resp
