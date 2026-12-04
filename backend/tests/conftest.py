from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.providers.base import LLMMessage, LLMResponse, ProviderError  # noqa: E402
from app.security.authentication import hash_token  # noqa: E402

TOKENS = {"sre": "sre-token-123", "hris": "hris-token-456", "admin": "admin-token-789", "nobody": "nobody-tok"}

SCHEMAS: dict[str, list[dict[str, str]]] = {
    "hris_access_logs": [
        {"name": "_timestamp", "type": "Int64"},
        {"name": "http_route", "type": "Utf8"},
        {"name": "http_status", "type": "Int64"},
        {"name": "duration_ms", "type": "Float64"},
        {"name": "level", "type": "Utf8"},
        {"name": "message", "type": "Utf8"},
        {"name": "user_email", "type": "Utf8"},
        {"name": "auth_token", "type": "Utf8"},
    ],
    "nsgo_app_logs": [
        {"name": "_timestamp", "type": "Int64"},
        {"name": "level", "type": "Utf8"},
        {"name": "message", "type": "Utf8"},
    ],
    "core_banking_logs": [
        {"name": "_timestamp", "type": "Int64"},
        {"name": "account_number", "type": "Utf8"},
    ],
}


METRIC_SCHEMAS: dict[str, dict[str, Any]] = {
    "http_requests_total": {
        "meta": {"metric_type": "Counter", "help": "HTTP requests", "unit": ""},
        "schema": [{"name": n, "type": "Utf8"} for n in ("_timestamp", "value", "service_name", "status_code", "instance")],
    },
    "http_request_duration_seconds_bucket": {
        "meta": {"metric_type": "Counter", "help": "", "unit": "seconds"},
        "schema": [{"name": n, "type": "Utf8"} for n in ("_timestamp", "value", "le", "service_name")],
    },
}

TRACE_SCHEMAS: dict[str, list[dict[str, str]]] = {
    "default_traces": [
        {"name": n, "type": "Utf8"} for n in (
            "_timestamp", "trace_id", "span_id", "reference_parent_span_id", "service_name",
            "operation_name", "start_time", "end_time", "duration", "span_status", "span_kind",
        )
    ],
}


class FakeOpenObserve:
    def __init__(self) -> None:
        self.searches: list[dict[str, Any]] = []
        self.hits: list[dict[str, Any]] = [
            {"http_route": "/api/payroll", "p95_duration_ms": 1830.5},
            {"http_route": "/api/leave", "p95_duration_ms": 950.0},
        ]
        self.search_status = 200
        self.trace_hits: list[dict[str, Any]] = []
        self.prom_calls: list[dict[str, Any]] = []
        self.prom_status = 200
        self.prom_data: dict[str, Any] = {"resultType": "matrix", "result": []}
        # Optional hook: (stream_type, body) -> hits, for tests that need per-query data.
        self.search_handler: Callable[[str | None, dict[str, Any]], list[dict[str, Any]]] | None = None

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        stype = request.url.params.get("type")
        if path == "/api/default/streams":
            if stype == "metrics":
                return httpx.Response(200, json={"list": [
                    {"name": n, "stream_type": "metrics", "metrics_meta": m["meta"]} for n, m in METRIC_SCHEMAS.items()
                ]})
            if stype == "traces":
                return httpx.Response(200, json={"list": [{"name": n, "stream_type": "traces"} for n in TRACE_SCHEMAS]})
            if stype != "logs":
                return httpx.Response(200, json={"list": []})
            return httpx.Response(200, json={"list": [{"name": n, "stream_type": "logs"} for n in SCHEMAS]})
        if path.startswith("/api/default/streams/") and path.endswith("/schema"):
            name = path.split("/")[4]
            if stype == "metrics":
                return httpx.Response(200, json={"name": name, "schema": METRIC_SCHEMAS[name]["schema"]})
            if stype == "traces":
                return httpx.Response(200, json={"name": name, "schema": TRACE_SCHEMAS[name]})
            return httpx.Response(200, json={"name": name, "schema": SCHEMAS[name]})
        if path.startswith("/api/default/prometheus/api/v1/"):
            self.prom_calls.append({"path": path, "params": dict(request.url.params),
                                    "auth": request.headers.get("authorization")})
            if self.prom_status != 200:
                return httpx.Response(self.prom_status, json={"status": "error", "error": "bad query"})
            return httpx.Response(200, json={"status": "success", "data": self.prom_data})
        if path == "/api/default/_search":
            body = json.loads(request.content)
            self.searches.append({"params": dict(request.url.params), "body": body,
                                  "auth": request.headers.get("authorization")})
            if self.search_status != 200:
                return httpx.Response(self.search_status, json={"message": "Search field not found: foo"})
            if self.search_handler is not None:
                hits = self.search_handler(stype, body)
            else:
                hits = self.trace_hits if stype == "traces" else self.hits
            return httpx.Response(200, json={"took": 12, "hits": hits, "total": len(hits)})
        return httpx.Response(404, json={"message": "not found"})


class FakeLLM:
    """Scripted provider. ``planner``/``analyst`` are lists (consumed in order) or callables."""

    def __init__(self, name: str = "fake", model: str = "fake-model") -> None:
        self.name = name
        self.model = model
        self.calls: list[dict[str, Any]] = []
        self.planner: list[Any] = []
        self.analyst: list[Any] = []
        self.selector: list[Any] = []
        self.rca: list[Any] = []
        self.fail: ProviderError | None = None

    async def generate(self, system: str, messages: list[LLMMessage], json_mode: bool = True) -> LLMResponse:
        kind = (
            "planner" if "query planner" in system
            else "analyst" if "result analyst" in system
            else "rca" if "incident analyst" in system
            else "selector"
        )
        self.calls.append({"kind": kind, "system": system, "messages": messages})
        if self.fail:
            raise self.fail
        queue = getattr(self, kind)
        item = queue.pop(0) if len(queue) > 1 else (queue[0] if queue else {})
        if callable(item):
            item = item(messages)
        text = item if isinstance(item, str) else json.dumps(item)
        return LLMResponse(text=text, provider=self.name, model=self.model, latency_ms=1)

    async def aclose(self) -> None:
        return None


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    raw: dict[str, Any] = {
        "server": {"serve_ui": False},
        "openobserve": {"base_url": "http://oo.test", "username": "svc_ai@bank", "password": "pw"},
        "ai": {"default_provider": "fake"},
        "storage": {"sqlite_path": str(tmp_path / "test.db")},
        "auth": {
            "mode": "token",
            "tokens": [
                {"user_id": "alice", "token_sha256": hash_token(TOKENS["sre"]), "groups": ["sre"]},
                {"user_id": "bob", "token_sha256": hash_token(TOKENS["hris"]), "groups": ["hris-team"]},
                {"user_id": "root", "token_sha256": hash_token(TOKENS["admin"]), "groups": ["ai-admin"]},
                {"user_id": "eve", "token_sha256": hash_token(TOKENS["nobody"]), "groups": ["unknown"]},
            ],
        },
        "authorization": {
            "groups": {
                "sre": {"organizations": {"default": {"streams": ["*"], "stream_types": ["logs", "metrics", "traces"]}}},
                "hris-team": {"organizations": {"default": {"streams": ["hris_*"], "stream_types": ["logs"]}}},
                "ai-admin": {"admin": True},
            }
        },
        "rate_limit": {"per_user_per_minute": 100, "per_org_per_minute": 1000},
    }
    for key, value in overrides.items():
        raw.setdefault(key, {}).update(value)
    return Settings.model_validate(raw)


@pytest.fixture
def oo() -> FakeOpenObserve:
    return FakeOpenObserve()


@pytest.fixture
def llm() -> FakeLLM:
    return FakeLLM()


@pytest.fixture
def make_client(tmp_path: Path, oo: FakeOpenObserve, llm: FakeLLM) -> Callable[..., TestClient]:
    clients: list[TestClient] = []

    def _make(**overrides: Any) -> TestClient:
        app = create_app(
            make_settings(tmp_path, **overrides),
            openobserve_transport=httpx.MockTransport(oo.handler),
            llm_providers={"fake": llm},
        )
        client = TestClient(app)
        client.__enter__()
        clients.append(client)
        return client

    yield _make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> TestClient:
    return make_client()


def auth(who: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKENS[who]}"}


SLOWEST_PLAN = {
    "action": "query",
    "intent": "top_slowest_endpoints",
    "telemetry_type": "logs",
    "stream": "hris_access_logs",
    "time_range": {"relative": "last_24_hours"},
    "dimensions": ["http_route"],
    "metrics": [{"function": "percentile", "field": "duration_ms", "percentile": 95}],
    "sort": {"field": "p95_duration_ms", "direction": "desc"},
    "limit": 10,
}

ANALYSIS = {
    "answer": "/api/payroll is the slowest endpoint with p95 1830.5 ms.",
    "observations": ["/api/payroll p95 = 1830.5 ms", "/api/leave p95 = 950.0 ms"],
    "interpretations": ["Payroll may be doing heavier processing."],
    "recommendations": ["Review payroll traces."],
    "limitations": [],
    "confidence": "medium",
    "follow_up_questions": ["Show payroll errors?"],
}
