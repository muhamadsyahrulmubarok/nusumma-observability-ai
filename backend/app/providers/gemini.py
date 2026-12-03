"""Google Gemini adapter (Generative Language API, ``generateContent``)."""

from __future__ import annotations

import time
from urllib.parse import quote

from app.providers.base import HTTPProvider, LLMMessage, LLMResponse, ProviderError

DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"


class GeminiProvider(HTTPProvider):
    name = "gemini"

    async def generate(
        self, system: str, messages: list[LLMMessage], json_mode: bool = True
    ) -> LLMResponse:
        base = (self.settings.base_url or DEFAULT_BASE_URL).rstrip("/")
        url = f"{base}/models/{quote(self.model, safe='')}:generateContent"
        generation: dict = {"maxOutputTokens": self.settings.max_output_tokens}
        if self.settings.temperature is not None:
            generation["temperature"] = self.settings.temperature
        if json_mode and self.settings.json_mode:
            generation["responseMimeType"] = "application/json"
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [
                {"role": "model" if m.role == "assistant" else "user", "parts": [{"text": m.content}]}
                for m in messages
            ],
            "generationConfig": generation,
        }
        t0 = time.monotonic()
        # API key goes in a header, not the URL, so it never lands in access logs.
        data = await self._post(url, body, {"x-goog-api-key": self.settings.api_key})
        try:
            candidate = data["candidates"][0]
            text = "".join(p.get("text", "") for p in candidate["content"]["parts"])
        except (KeyError, IndexError, TypeError):
            reason = (data.get("promptFeedback") or {}).get("blockReason") if isinstance(data, dict) else None
            raise ProviderError(self.name, f"empty response{f' (blocked: {reason})' if reason else ''}") from None
        usage = data.get("usageMetadata", {})
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            latency_ms=self._elapsed(t0),
            input_tokens=usage.get("promptTokenCount"),
            output_tokens=usage.get("candidatesTokenCount"),
        )
