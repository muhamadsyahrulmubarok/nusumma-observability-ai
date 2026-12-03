"""Selection of the approved provider for each task.

MVP behavior (architecture §6.4): one default provider from configuration,
changeable at runtime by an administrator (persisted in the settings store).
Per-task routing keys exist in configuration but default to "default".
"""

from __future__ import annotations

from typing import Any, Callable

import httpx

from app.config import AISettings, ProviderSettings
from app.providers.base import HTTPProvider, LLMProvider, ProviderError
from app.providers.claude import ClaudeProvider
from app.providers.gemini import GeminiProvider
from app.providers.ollama import OllamaProvider
from app.providers.openai import OpenAIProvider

PROVIDER_CLASSES: dict[str, type[HTTPProvider]] = {
    "gemini": GeminiProvider,
    "openai": OpenAIProvider,
    "claude": ClaudeProvider,
    "ollama": OllamaProvider,
}

DEFAULT_PROVIDER_KEY = "ai.default_provider"


class ProviderRouter:
    def __init__(
        self,
        settings: AISettings,
        get_setting: Callable[[str], str | None],
        set_setting: Callable[[str, str], None],
        providers: dict[str, LLMProvider] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._get = get_setting
        self._set = set_setting
        self._providers: dict[str, LLMProvider] = (
            providers if providers is not None else self._build(settings.providers, transport)
        )

    @staticmethod
    def _build(
        configs: dict[str, ProviderSettings], transport: httpx.AsyncBaseTransport | None
    ) -> dict[str, LLMProvider]:
        built: dict[str, LLMProvider] = {}
        for name, cfg in configs.items():
            if not cfg.enabled:
                continue
            kind = cfg.type or name
            cls = PROVIDER_CLASSES.get(kind)
            if cls is None:
                raise ValueError(
                    f"Unknown provider '{name}'. Set 'type' to one of {sorted(PROVIDER_CLASSES)}."
                )
            if kind != "ollama" and not cfg.api_key and not cfg.base_url:
                raise ValueError(f"Provider '{name}' is enabled but has no API key configured.")
            provider = cls(cfg, transport=transport)
            provider.name = name  # audit and UI show the configured entry name
            built[name] = provider
        return built

    async def aclose(self) -> None:
        for p in self._providers.values():
            await p.aclose()

    @property
    def enabled(self) -> list[str]:
        return sorted(self._providers)

    def default_name(self) -> str:
        override = self._get(DEFAULT_PROVIDER_KEY)
        if override and override in self._providers:
            return override
        if self._settings.default_provider in self._providers:
            return self._settings.default_provider
        if self._providers:
            return self.enabled[0]
        raise ProviderError("router", "no LLM provider is enabled")

    def for_task(self, task: str) -> LLMProvider:
        route = getattr(self._settings.routing, task, "default")
        name = self.default_name() if route in ("default", "", None) else route
        provider = self._providers.get(name)
        if provider is None:
            raise ProviderError("router", f"provider '{name}' for task '{task}' is not enabled")
        return provider

    def set_default(self, name: str) -> None:
        if name not in self._providers:
            raise ValueError(f"Provider '{name}' is not enabled.")
        self._set(DEFAULT_PROVIDER_KEY, name)

    def describe(self) -> list[dict[str, Any]]:
        default = self.default_name() if self._providers else None
        out = []
        for name in sorted(set(self._settings.providers) | set(self._providers)):
            p = self._providers.get(name)
            cfg = self._settings.providers.get(name)
            out.append(
                {
                    "name": name,
                    "enabled": p is not None,
                    "model": p.model if p else (cfg.model if cfg else None),
                    "is_default": name == default,
                }
            )
        return out
