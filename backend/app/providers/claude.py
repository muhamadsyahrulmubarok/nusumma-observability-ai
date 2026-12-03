"""Anthropic Claude adapter (Messages API)."""

from __future__ import annotations

import time

from app.providers.base import HTTPProvider, LLMMessage, LLMResponse, ProviderError

DEFAULT_BASE_URL = "https://api.anthropic.com/v1"
ANTHROPIC_VERSION = "2023-06-01"


class ClaudeProvider(HTTPProvider):
    name = "claude"

    async def generate(
        self, system: str, messages: list[LLMMessage], json_mode: bool = True
    ) -> LLMResponse:
        base = (self.settings.base_url or DEFAULT_BASE_URL).rstrip("/")
        if json_mode and self.settings.json_mode:
            system += "\n\nRespond with a single JSON object only, with no surrounding text."
        body: dict = {
            "model": self.model,
            "max_tokens": self.settings.max_output_tokens,
            "system": system,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
        }
        if self.settings.temperature is not None:
            body["temperature"] = self.settings.temperature
        headers = {"x-api-key": self.settings.api_key, "anthropic-version": ANTHROPIC_VERSION}
        t0 = time.monotonic()
        data = await self._post(f"{base}/messages", body, headers)
        try:
            text = "".join(b.get("text", "") for b in data["content"] if b.get("type") == "text")
        except (KeyError, TypeError):
            raise ProviderError(self.name, "empty response") from None
        if not text:
            raise ProviderError(self.name, f"empty response (stop_reason={data.get('stop_reason')})")
        usage = data.get("usage") or {}
        return LLMResponse(
            text=text,
            provider=self.name,
            model=data.get("model", self.model),
            latency_ms=self._elapsed(t0),
            input_tokens=usage.get("input_tokens"),
            output_tokens=usage.get("output_tokens"),
        )
