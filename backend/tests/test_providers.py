"""Provider adapters: request shape, response parsing, retries, secret hygiene."""

import json

import httpx
import pytest

from app.config import AISettings, ProviderSettings
from app.providers.base import LLMMessage, ProviderError, parse_json_object
from app.providers.claude import ClaudeProvider
from app.providers.gemini import GeminiProvider
from app.providers.ollama import OllamaProvider
from app.providers.openai import OpenAIProvider
from app.providers.router import ProviderRouter

KEY = "sk-very-secret-key"
MSGS = [LLMMessage("user", "hello")]


def cfg(**kw) -> ProviderSettings:
    return ProviderSettings(enabled=True, model="test-model", api_key=KEY, max_retries=2, **kw)


def transport(responses, seen):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        status, body = responses.pop(0) if len(responses) > 1 else responses[0]
        return httpx.Response(status, json=body)
    return httpx.MockTransport(handler)


async def test_gemini_request_and_parse():
    seen = []
    p = GeminiProvider(cfg(), transport=transport([(200, {
        "candidates": [{"content": {"parts": [{"text": '{"ok": true}'}]}}],
        "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 2},
    })], seen))
    r = await p.generate("sys", MSGS)
    assert r.text == '{"ok": true}' and r.input_tokens == 5
    req = seen[0]
    assert req.url.path.endswith("/models/test-model:generateContent")
    assert KEY not in str(req.url) and req.headers["x-goog-api-key"] == KEY
    body = json.loads(req.content)
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert body["systemInstruction"]["parts"][0]["text"] == "sys"


async def test_openai_request_and_parse():
    seen = []
    p = OpenAIProvider(cfg(), transport=transport([(200, {
        "choices": [{"message": {"content": '{"a": 1}'}}], "usage": {"prompt_tokens": 3}, "model": "test-model",
    })], seen))
    r = await p.generate("sys", MSGS)
    assert r.text == '{"a": 1}'
    body = json.loads(seen[0].content)
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert body["response_format"] == {"type": "json_object"}
    assert seen[0].headers["authorization"] == f"Bearer {KEY}"


async def test_claude_request_and_parse():
    seen = []
    p = ClaudeProvider(cfg(), transport=transport([(200, {
        "content": [{"type": "text", "text": '{"b": 2}'}], "usage": {"input_tokens": 4, "output_tokens": 1},
    })], seen))
    r = await p.generate("sys", MSGS)
    assert r.text == '{"b": 2}' and r.input_tokens == 4
    req = seen[0]
    assert req.url.path == "/v1/messages"
    assert req.headers["x-api-key"] == KEY and req.headers["anthropic-version"]
    body = json.loads(req.content)
    assert body["system"].startswith("sys") and body["messages"] == [{"role": "user", "content": "hello"}]


async def test_ollama_request_and_parse():
    seen = []
    p = OllamaProvider(ProviderSettings(enabled=True, model="llama"), transport=transport(
        [(200, {"message": {"content": "{}"}, "model": "llama"})], seen))
    r = await p.generate("sys", MSGS)
    assert r.text == "{}"
    assert json.loads(seen[0].content)["format"] == "json"


async def test_retries_then_succeeds(monkeypatch):
    monkeypatch.setattr("asyncio.sleep", _no_sleep)
    seen = []
    p = OpenAIProvider(cfg(), transport=transport([
        (503, {"error": {"message": "overloaded"}}),
        (200, {"choices": [{"message": {"content": "{}"}}]}),
    ], seen))
    await p.generate("s", MSGS)
    assert len(seen) == 2


async def test_non_retryable_error_does_not_leak_key(monkeypatch):
    monkeypatch.setattr("asyncio.sleep", _no_sleep)
    seen = []
    p = OpenAIProvider(cfg(), transport=transport([(401, {"error": {"message": f"Incorrect API key {KEY}"}})], seen))
    with pytest.raises(ProviderError) as e:
        await p.generate("s", MSGS)
    assert KEY not in str(e.value) and len(seen) == 1 and not e.value.retryable


async def test_retries_are_bounded(monkeypatch):
    monkeypatch.setattr("asyncio.sleep", _no_sleep)
    seen = []
    p = OpenAIProvider(cfg(), transport=transport([(429, {})], seen))
    with pytest.raises(ProviderError):
        await p.generate("s", MSGS)
    assert len(seen) == 3


async def _no_sleep(_s):
    return None


def test_parse_json_object():
    assert parse_json_object('```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json_object('Here: {"a": {"b": 2}} done') == {"a": {"b": 2}}
    with pytest.raises(ValueError):
        parse_json_object("no json")


def test_router_default_and_override():
    store = {}
    settings = AISettings(default_provider="gemini", providers={
        "gemini": cfg(), "claude": cfg(), "openai": ProviderSettings(enabled=False, model="m"),
    })
    router = ProviderRouter(settings, store.get, store.__setitem__)
    assert router.enabled == ["claude", "gemini"]
    assert router.for_task("query_planning").name == "gemini"
    router.set_default("claude")
    assert router.for_task("result_analysis").name == "claude"
    with pytest.raises(ValueError):
        router.set_default("openai")
    described = json.dumps(router.describe())
    assert KEY not in described


def test_router_requires_key():
    with pytest.raises(ValueError, match="no API key"):
        ProviderRouter(AISettings(providers={"gemini": ProviderSettings(enabled=True, model="m")}),
                       lambda k: None, lambda k, v: None)


async def test_openai_compatible_gateway_entry():
    """A named entry (e.g. 9router) reuses the OpenAI adapter next to a real openai entry."""
    seen = []
    settings = AISettings(default_provider="9router", providers={
        "9router": ProviderSettings(enabled=True, type="openai", model="cc/claude-sonnet",
                                    api_key=KEY, base_url="http://127.0.0.1:20128/v1", json_mode=False),
        "openai": cfg(),
    })
    router = ProviderRouter(settings, lambda k: None, lambda k, v: None, transport=transport([(200, {
        "choices": [{"message": {"content": 'Sure: {"a": 1}'}}], "model": "cc/claude-sonnet",
    })], seen))
    assert router.enabled == ["9router", "openai"]
    p = router.for_task("query_planning")
    r = await p.generate("sys", MSGS)
    assert r.provider == "9router" and parse_json_object(r.text) == {"a": 1}
    req = seen[0]
    assert str(req.url) == "http://127.0.0.1:20128/v1/chat/completions"
    body = json.loads(req.content)
    assert body["model"] == "cc/claude-sonnet" and "max_tokens" in body
    assert "max_completion_tokens" not in body and "response_format" not in body
    await router.aclose()


def test_router_rejects_unknown_type():
    with pytest.raises(ValueError, match="Set 'type'"):
        ProviderRouter(AISettings(providers={"9router": ProviderSettings(enabled=True, model="m", api_key="k")}),
                       lambda k: None, lambda k, v: None)


def raw_transport(text: str, content_type: str, seen):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text=text, headers={"content-type": content_type})
    return httpx.MockTransport(handler)


async def test_openai_asks_for_non_streaming():
    seen = []
    p = OpenAIProvider(cfg(base_url="http://gw/v1"), transport=transport([(200, {
        "choices": [{"message": {"content": "{}"}}]})], seen))
    await p.generate("sys", MSGS)
    assert json.loads(seen[0].content)["stream"] is False


async def test_openai_accepts_sse_stream_from_gateway():
    sse = (
        'data: {"model":"m1","choices":[{"delta":{"role":"assistant"}}]}\n\n'
        'data: {"choices":[{"delta":{"content":"{\\"a\\""}}]}\n\n'
        'data: {"choices":[{"delta":{"content":": 1}"}}],"usage":{"prompt_tokens":7}}\n\n'
        "data: [DONE]\n\n"
    )
    p = OpenAIProvider(cfg(base_url="http://gw/v1"), transport=raw_transport(sse, "text/event-stream", []))
    r = await p.generate("sys", MSGS)
    assert r.text == '{"a": 1}' and r.model == "m1" and r.input_tokens == 7


async def test_html_response_explains_base_url():
    html = f"<!DOCTYPE html><html><body>9router dashboard {KEY}</body></html>"
    p = OpenAIProvider(cfg(base_url="http://gw"), transport=raw_transport(html, "text/html; charset=utf-8", []))
    with pytest.raises(ProviderError) as e:
        await p.generate("sys", MSGS)
    msg = str(e.value)
    assert "text/html" in msg and "/v1" in msg and KEY not in msg
