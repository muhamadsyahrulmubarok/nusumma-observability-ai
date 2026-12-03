"""Self-hosted model adapter (Ollama ``/api/chat``)."""

from __future__ import annotations

import time

from app.providers.base import HTTPProvider, LLMMessage, LLMResponse, ProviderError

DEFAULT_BASE_URL = "http://127.0.0.1:11434"


class OllamaProvider(HTTPProvider):
    name = "ollama"

    async def generate(
        self, system: str, messages: list[LLMMessage], json_mode: bool = True
    ) -> LLMResponse:
        base = (self.settings.base_url or DEFAULT_BASE_URL).rstrip("/")
        options: dict = {"num_predict": self.settings.max_output_tokens}
        if self.settings.temperature is not None:
            options["temperature"] = self.settings.temperature
        body: dict = {
            "model": self.model,
            "stream": False,
            "messages": [{"role": "system", "content": system}]
            + [{"role": m.role, "content": m.content} for m in messages],
            "options": options,
        }
        if json_mode and self.settings.json_mode:
            body["format"] = "json"
        t0 = time.monotonic()
        data = await self._post(f"{base}/api/chat", body, {})
        try:
            text = data["message"]["content"]
        except (KeyError, TypeError):
            raise ProviderError(self.name, "empty response") from None
        return LLMResponse(
            text=text,
            provider=self.name,
            model=data.get("model", self.model),
            latency_ms=self._elapsed(t0),
            input_tokens=data.get("prompt_eval_count"),
            output_tokens=data.get("eval_count"),
        )
