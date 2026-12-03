"""OpenAI adapter (Chat Completions API).

Also works with OpenAI-compatible servers and gateways (vLLM, 9router, LiteLLM,
OpenRouter, ...) by setting ``base_url``.
"""

from __future__ import annotations

import time

from app.providers.base import HTTPProvider, LLMMessage, LLMResponse, ProviderError

DEFAULT_BASE_URL = "https://api.openai.com/v1"


class OpenAIProvider(HTTPProvider):
    name = "openai"

    async def generate(
        self, system: str, messages: list[LLMMessage], json_mode: bool = True
    ) -> LLMResponse:
        base = (self.settings.base_url or DEFAULT_BASE_URL).rstrip("/")
        body: dict = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}]
            + [{"role": m.role, "content": m.content} for m in messages],
            "stream": False,
        }
        # Compatible servers widely accept only the older max_tokens name.
        token_key = "max_tokens" if self.settings.base_url else "max_completion_tokens"
        body[token_key] = self.settings.max_output_tokens
        if self.settings.temperature is not None:
            body["temperature"] = self.settings.temperature
        if json_mode and self.settings.json_mode:
            body["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {self.settings.api_key}"} if self.settings.api_key else {}
        t0 = time.monotonic()
        data = await self._post(f"{base}/chat/completions", body, headers)
        try:
            text = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise ProviderError(self.name, "empty response") from None
        usage = data.get("usage") or {}
        return LLMResponse(
            text=text,
            provider=self.name,
            model=data.get("model", self.model),
            latency_ms=self._elapsed(t0),
            input_tokens=usage.get("prompt_tokens"),
            output_tokens=usage.get("completion_tokens"),
        )
