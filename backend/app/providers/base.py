"""Provider-agnostic LLM interface.

Provider SDK details, request bodies and response formats stay inside each
adapter. Adapters call provider REST APIs with httpx so the backend has no
vendor SDK dependencies and every request goes through the same timeout,
retry and error-sanitizing logic.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Literal, Protocol

import httpx

from app.config import ProviderSettings


class ProviderError(Exception):
    """Controlled error from an LLM provider (never contains credentials)."""

    def __init__(self, provider: str, message: str, retryable: bool = False) -> None:
        super().__init__(f"{provider}: {message}")
        self.provider = provider
        self.retryable = retryable


@dataclass
class LLMMessage:
    role: Literal["user", "assistant"]
    content: str


@dataclass
class LLMResponse:
    text: str
    provider: str
    model: str
    latency_ms: int
    input_tokens: int | None = None
    output_tokens: int | None = None


class LLMProvider(Protocol):
    name: str
    model: str

    async def generate(
        self, system: str, messages: list[LLMMessage], json_mode: bool = True
    ) -> LLMResponse: ...

    async def aclose(self) -> None: ...


_RETRYABLE_STATUS = {408, 409, 429, 500, 502, 503, 504, 529}


class HTTPProvider:
    """Shared HTTP plumbing: timeouts, bounded retries with backoff, sanitized errors."""

    name = "base"

    def __init__(
        self,
        settings: ProviderSettings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not settings.model:
            raise ValueError(f"Provider '{self.name}' has no model configured.")
        self.settings = settings
        self.model = settings.model
        self._client = httpx.AsyncClient(timeout=settings.timeout_seconds, transport=transport)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _post(self, url: str, body: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        attempts = self.settings.max_retries + 1
        last: ProviderError | None = None
        for attempt in range(attempts):
            retry_after: float | None = None
            try:
                resp = await self._client.post(url, json=body, headers=headers)
            except httpx.TimeoutException:
                last = ProviderError(self.name, "request timed out", retryable=True)
            except httpx.HTTPError as e:
                last = ProviderError(self.name, f"connection failed ({type(e).__name__})", retryable=True)
            else:
                if resp.status_code < 400:
                    try:
                        return resp.json()
                    except ValueError:
                        raise ProviderError(self.name, "invalid JSON response") from None
                retryable = resp.status_code in _RETRYABLE_STATUS
                last = ProviderError(
                    self.name, f"HTTP {resp.status_code}: {self._safe_detail(resp)}", retryable
                )
                if not retryable:
                    raise last
                ra = resp.headers.get("retry-after")
                if ra and ra.isdigit():
                    retry_after = min(float(ra), 20.0)
            if attempt < attempts - 1:
                await asyncio.sleep(retry_after if retry_after is not None else 0.5 * 2**attempt)
        assert last is not None
        raise last

    def _safe_detail(self, resp: httpx.Response) -> str:
        try:
            body = resp.json()
            err = body.get("error", body) if isinstance(body, dict) else body
            msg = err.get("message") if isinstance(err, dict) else str(err)
        except ValueError:
            msg = resp.text
        msg = " ".join(str(msg or "").split())[:300]
        if self.settings.api_key:
            msg = msg.replace(self.settings.api_key, "[REDACTED]")
        return msg

    @staticmethod
    def _elapsed(t0: float) -> int:
        return int((time.monotonic() - t0) * 1000)


_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def parse_json_object(text: str) -> dict[str, Any]:
    """Extract a JSON object from model output (tolerates code fences / prose)."""
    cleaned = _FENCE.sub("", text.strip())
    try:
        value = json.loads(cleaned)
    except json.JSONDecodeError:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start == -1 or end <= start:
            raise ValueError("Model response did not contain a JSON object.") from None
        value = json.loads(cleaned[start : end + 1])
    if not isinstance(value, dict):
        raise ValueError("Model response JSON is not an object.")
    return value
