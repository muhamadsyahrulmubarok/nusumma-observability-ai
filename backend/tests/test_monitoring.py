"""Monitoring: detectors, incident lifecycle, automatic RCA, Telegram, alert webhook."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import MonitoringSettings, NotificationSettings
from app.main import build_container, create_app
from app.monitoring.detectors import Check, build_check, evaluate, silence_candidates
from app.monitoring.notifier import Notifier
from app.monitoring.service import _trace_id_from
from app.security.redaction import Redactor
from app.config import DataProtectionSettings
from app.tools.schema_discovery import StreamSchema

from tests.conftest import FakeLLM, FakeOpenObserve, auth, make_settings

BOT_TOKEN = "123456:bot-secret-token"
WEBHOOK_TOKEN = "hook-secret-0123456789"

RCA = {
    "summary": "Errors in nsgo_app_logs rose because database connections timed out.",
    "root_cause": "Database connection timeouts (db-primary)",
    "confidence": "medium",
    "impact": "120 failed requests in 5 minutes",
    "timeline": [{"time": "10:01", "event": "First timeout"}],
    "evidence": [{"source": "Error messages", "finding": "118 of 120 errors are 'timeout connecting to db'"}],
    "recommended_actions": ["Check db-primary connection pool", "Review recent deploys"],
    "unknowns": ["Whether the database itself was overloaded"],
}

PLAN = {
    "action": "query", "intent": "error_messages", "title": "Error messages",
    "telemetry_type": "logs", "stream": "nsgo_app_logs",
    "filters": [{"field": "level", "op": "eq", "value": "error"}],
    "dimensions": ["message"], "metrics": [{"function": "count"}], "limit": 20,
}


# --------------------------------------------------------------- detectors


def _ms(**kw: Any) -> MonitoringSettings:
    return MonitoringSettings(window_minutes=5, baseline_minutes=60, error_min_count=10, error_ratio=3,
                              silence_min_baseline=50, latency_min_ms=200, latency_ratio=2, latency_min_spans=20,
                              **kw)


def test_build_check_picks_error_rule_and_service():
    logs = build_check(StreamSchema("app", "logs", {"level": "Utf8", "service_name": "Utf8"}))
    assert logs and logs.service_field == "service_name" and "LOWER" not in logs.sql
    assert "lower(\"level\") IN (" in logs.sql and "GROUP BY \"service_name\"" in logs.sql
    nginx = build_check(StreamSchema("nginx", "logs", {"status": "Int64"}))
    assert nginx and nginx.error_rule == "status >= 500" and nginx.service_field is None
    bare = build_check(StreamSchema("raw", "logs", {"message": "Utf8"}))
    assert bare and bare.error_rule is None and "errors" not in bare.sql
    traces = build_check(StreamSchema("t", "traces", {"service_name": "Utf8", "span_status": "Utf8", "duration": "Int64"}))
    assert traces and traces.has_latency and "approx_percentile_cont" in traces.sql
    assert build_check(StreamSchema("m", "metrics", {"value": "Float64"})) is None


def _check(grouped: bool = True, latency: bool = False) -> Check:
    return Check("logs" if not latency else "traces", "s", "sql", "service" if grouped else None,
                 "level in error", latency)


def test_error_spike_detected_with_severity():
    sigs = evaluate("default", _check(), [{"service": "pay", "total": 400, "errors": 120}],
                    [{"service": "pay", "total": 4800, "errors": 12}], _ms())
    assert [s.kind for s in sigs] == ["error_spike"]
    s = sigs[0]
    assert s.severity == "critical" and s.service == "pay"
    assert s.metrics["errors"] == 120 and s.metrics["baseline_errors"] == 1.0
    assert s.key == "default|error_spike|logs|s|pay"


def test_no_spike_when_close_to_baseline_or_too_few():
    base = [{"service": "pay", "total": 4800, "errors": 600}]  # 50 per window
    assert evaluate("o", _check(), [{"service": "pay", "total": 400, "errors": 60}], base, _ms()) == []
    assert evaluate("o", _check(), [{"service": "pay", "total": 400, "errors": 5}], [], _ms()) == []


def test_silence_for_stream_and_service():
    base = [{"service": "pay", "total": 6000, "errors": 0}]  # 500 per window
    assert silence_candidates(_check(), [], base, _ms()) == [{"service": None, "expected": 500.0}]
    busy = [{"service": "pay", "total": 480, "errors": 0}]
    sigs = evaluate("o", _check(), [], base, _ms(), previous=busy)
    assert len(sigs) == 1 and sigs[0].kind == "silence" and sigs[0].severity == "critical" and sigs[0].service is None
    assert sigs[0].metrics["previous_rows"] == 480
    # Without the previous window, silence is not decided.
    assert evaluate("o", _check(), [], base, _ms()) == []

    cur = [{"service": "web", "total": 500, "errors": 0}]
    base = [{"service": "web", "total": 6000, "errors": 0}, {"service": "pay", "total": 1200, "errors": 0}]
    prev = [{"service": "web", "total": 500, "errors": 0}, {"service": "pay", "total": 110, "errors": 0}]
    sigs = evaluate("o", _check(), cur, base, _ms(), previous=prev)
    assert [(s.kind, s.service, s.severity) for s in sigs] == [("silence", "pay", "warning")]


def test_silence_ignores_traffic_that_tapers_off():
    # 58 rows per window on average, but only 6 in the window before: users went home.
    base = [{"service": "nhris-web", "total": 697, "errors": 0}]
    sigs = evaluate("o", _check(), [], base, _ms(), previous=[{"service": "nhris-web", "total": 6, "errors": 0}])
    assert sigs == []


def test_silence_excluded_streams():
    base = [{"service": "web", "total": 6000, "errors": 0}]
    rum = Check("logs", "_rumdata", "SELECT 1", "service", None)
    assert silence_candidates(rum, [], base, _ms()) == []
    assert silence_candidates(rum, [], base, _ms(silence_exclude_streams=[])) != []


def test_latency_increase():
    sigs = evaluate("o", _check(latency=True), [{"service": "api", "total": 100, "errors": 0, "p95_us": 900_000}],
                    [{"service": "api", "total": 1200, "errors": 0, "p95_us": 150_000}], _ms())
    assert [s.kind for s in sigs] == ["latency"]
    assert sigs[0].metrics["p95_ms"] == 900.0 and sigs[0].severity == "critical"
    # Too few spans: ignored.
    assert evaluate("o", _check(latency=True), [{"service": "api", "total": 5, "errors": 0, "p95_us": 900_000}],
                    [{"service": "api", "total": 1200, "errors": 0, "p95_us": 150_000}], _ms()) == []


def test_trace_id_prefers_error_rows():
    class E:  # minimal Executed stand-in
        def __init__(self, rows):
            self.rows, self.failed = rows, False
    rows = [{"trace_id": "ok1", "message": "fine"}, {"trace_id": "bad1", "message": "Timeout connecting"}]
    assert _trace_id_from([E(rows)]) == "bad1"
    assert _trace_id_from([E([{"trace_id": "ok1"}])]) == "ok1"
    assert _trace_id_from([E([{"message": "x"}])]) is None


# ---------------------------------------------------------------- notifier


def _notifier(seen: list[httpx.Request], status: int = 200, **kw: Any) -> Notifier:
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(status, json={"ok": status == 200, "description": f"bad {BOT_TOKEN}"})
    s = NotificationSettings(panel_url="https://o2.example/web/", telegram={
        "enabled": True, "bot_token": BOT_TOKEN, "chat_id": "-100123"}, **kw)
    return Notifier(s, Redactor(DataProtectionSettings()), "id", httpx.MockTransport(handler))


def test_notifier_formats_escapes_and_redacts():
    seen: list[httpx.Request] = []
    n = _notifier(seen)
    inc = {"id": "abc", "severity": "critical", "title": "Error spike <payment>", "service": "pay",
           "stream": "s", "stream_type": "logs", "signal": {"window": "5 min", "errors": 120},
           "rca": {**RCA, "summary": "Contact ops@example.com, token=abc123secret"}}
    text = n.incident_message(inc)
    assert "&lt;payment&gt;" in text and "KRITIS" in text and "Kemungkinan penyebab" in text
    # A UUID can look like a number the redactor masks; the link must survive intact.
    iid = "205b9e40-0b19-4bdf-8840-816495684a7c"
    asyncio.run(n.send(text, incident_id=iid))
    body = json.loads(seen[0].content)
    assert body["chat_id"] == "-100123" and body["parse_mode"] == "HTML"
    assert "abc123secret" not in body["text"]
    assert f'href="https://o2.example/web/?obsAiIncident={iid}"' in body["text"]


def test_notifier_error_hides_token_and_rate_limit():
    seen: list[httpx.Request] = []
    n = _notifier(seen, status=400)
    with pytest.raises(Exception) as e:
        asyncio.run(n.send("x"))
    assert BOT_TOKEN not in str(e.value)
    limited = _notifier(seen, max_per_hour=1)
    assert asyncio.run(limited.send("a")) is True
    assert asyncio.run(limited.send("b")) is False
    assert asyncio.run(limited.send("c", force=True)) is True


# ------------------------------------------------------------ end to end


class World:
    """Fake telemetry: an error spike in nsgo_app_logs, with a failing trace."""

    def __init__(self, oo: FakeOpenObserve) -> None:
        self.mode = "spike"
        oo.search_handler = self.handle
        self.trace_lookups = 0
        self.windows: list[str] = []

    def handle(self, stype: str | None, body: dict[str, Any]) -> list[dict[str, Any]]:
        q = body["query"]
        sql, span = q["sql"], (q["end_time"] - q["start_time"]) / 60e6
        if "AS total" in sql:  # detector
            if stype != "logs" or "nsgo_app_logs" not in sql:
                return [{"total": 100, "errors": 0}] if stype == "logs" else []
            current = q["end_time"] > (time.time() - 180) * 1e6
            if self.mode.startswith("silent") and span <= 6:
                self.windows.append("current" if current else "previous")
                if current:
                    return []
                return [{"total": 400 if self.mode == "silent_sudden" else 5, "errors": 0}]
            if span <= 6:  # current window
                return [{"total": 400, "errors": 120 if self.mode == "spike" else 1}]
            return [{"total": 4800, "errors": 12}]
        if stype == "traces":
            self.trace_lookups += 1
            return [
                {"trace_id": "t-1", "span_id": "a", "reference_parent_span_id": "", "service_name": "nsgo",
                 "operation_name": "GET /pay", "start_time": 1_000_000_000, "end_time": 3_000_000_000,
                 "duration": 2_000_000, "span_status": "ERROR"},
            ]
        return [{"message": "timeout connecting to db", "trace_id": "t-1", "count": 118}]


def _settings(tmp_path: Path, **monitoring: Any):
    s = make_settings(
        tmp_path,
        monitoring={"enabled": True, "organizations": ["default"], "principal_groups": ["monitor"],
                    "webhook_token": WEBHOOK_TOKEN, "language": "id", **monitoring},
        notifications={"panel_url": "https://o2.example/web/", "daily_digest_hour": 8,
                       "telegram": {"enabled": True, "bot_token": BOT_TOKEN, "chat_id": "-100123"}},
    )
    s.authorization.groups["monitor"] = s.authorization.groups["sre"].model_copy(deep=True)
    return s


@pytest.fixture
def telegram() -> list[dict[str, Any]]:
    return []


@pytest.fixture
def mon(tmp_path: Path, oo: FakeOpenObserve, llm: FakeLLM, telegram: list[dict[str, Any]]):
    clients: list[TestClient] = []

    def handler(req: httpx.Request) -> httpx.Response:
        telegram.append({"url": str(req.url), **json.loads(req.content)})
        return httpx.Response(200, json={"ok": True})

    def _make(**monitoring: Any) -> TestClient:
        app = create_app(_settings(tmp_path, **monitoring), openobserve_transport=httpx.MockTransport(oo.handler),
                         llm_providers={"fake": llm}, notify_transport=httpx.MockTransport(handler),
                         start_monitor=False)
        c = TestClient(app)
        c.__enter__()
        clients.append(c)
        return c

    yield _make
    for c in clients:
        c.__exit__(None, None, None)


def _run(c: TestClient) -> dict[str, Any]:
    r = c.post("/api/v1/monitoring/run?wait=true", headers=auth("admin"))
    assert r.status_code == 200, r.text
    return r.json()


def test_detect_investigate_notify_and_resolve(mon, oo, llm, telegram):
    world = World(oo)
    llm.planner = [PLAN]
    llm.rca = [RCA]
    c = mon()
    run = _run(c)
    assert run["incidents_opened"] == 1
    assert run["checks"] == []  # the admin role grants no telemetry access
    status = c.get("/api/v1/monitoring/status", headers=auth("sre")).json()
    ok = [x for x in status["checks"] if x.get("stream") == "nsgo_app_logs"][0]
    assert ok["status"] == "ok" and ok["signals"] == 1

    incidents = c.get("/api/v1/incidents", headers=auth("sre")).json()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["kind"] == "error_spike" and inc["severity"] == "critical" and inc["status"] == "open"
    assert inc["rca_status"] == "done" and inc["root_cause"] == RCA["root_cause"]

    detail = c.get(f"/api/v1/incidents/{inc['id']}", headers=auth("sre")).json()
    assert detail["rca"]["root_cause"] == RCA["root_cause"]
    # The panel gets the analysis only; queries and rows stay server-side.
    assert not {"key", "evidence", "streams_used"} & detail.keys()
    stored = c.app.state.container.incidents.get(inc["id"])
    methods = [e["method"] for e in stored["evidence"]]
    assert methods == ["sql", "trace"] and world.trace_lookups == 1  # follow-up opened the failing trace
    assert stored["evidence"][1]["summary"]["error_span_count"] == 1
    assert ["traces", "default_traces"] in stored["streams_used"]

    # The RCA prompt received the incident and the results, in Indonesian.
    rca_call = [x for x in llm.calls if x["kind"] == "rca"][0]
    assert "Indonesian" in rca_call["system"]
    payload = json.loads(rca_call["messages"][0].content)
    assert payload["incident"]["kind"] == "error_spike" and len(payload["results"]) == 2

    assert len(telegram) == 1
    msg = telegram[0]
    assert msg["chat_id"] == "-100123" and RCA["root_cause"] in msg["text"]
    assert f"obsAiIncident={inc['id']}" in msg["text"]

    # Same signal again: the incident is updated, not duplicated, and no new message.
    _run(c)
    incidents = c.get("/api/v1/incidents", headers=auth("sre")).json()
    assert len(incidents) == 1 and incidents[0]["occurrences"] == 2
    assert len(telegram) == 1

    # Back to normal for 3 checks: resolved, with a short "resolved" message.
    world.mode = "normal"
    for _ in range(3):
        _run(c)
    inc = c.get(f"/api/v1/incidents/{inc['id']}", headers=auth("sre")).json()
    assert inc["status"] == "resolved" and inc["resolved_by"] == "system:monitor"
    assert len(telegram) == 2 and "Selesai" in telegram[1]["text"]

    audit = c.get("/api/v1/audit", headers=auth("admin")).json()
    assert any(a["action"] == "incident_investigation" and a["status"] == "success" for a in audit)


def test_incident_hidden_from_users_without_stream_access(mon, oo, llm):
    World(oo)
    llm.planner = [PLAN]
    llm.rca = [RCA]
    c = mon()
    _run(c)
    iid = c.get("/api/v1/incidents", headers=auth("sre")).json()[0]["id"]
    assert c.get("/api/v1/incidents", headers=auth("hris")).json() == []
    assert c.get(f"/api/v1/incidents/{iid}", headers=auth("hris")).status_code == 404
    assert c.post(f"/api/v1/incidents/{iid}/resolve", headers=auth("hris")).status_code == 404
    assert c.post("/api/v1/monitoring/run", headers=auth("sre")).status_code == 403
    status = c.get("/api/v1/monitoring/status", headers=auth("hris")).json()
    assert all(x.get("stream", "").startswith("hris_") for x in status["checks"] if "stream" in x)


def test_silence_needs_a_sudden_stop(mon, oo, llm, telegram):
    world = World(oo)
    world.mode = "silent_taper"  # quiet hours: traffic faded out before it stopped
    c = mon(max_investigations_per_hour=0)
    assert _run(c)["incidents_opened"] == 0
    assert world.windows == ["current", "previous"]  # the extra query only runs for a candidate

    world.mode = "silent_sudden"  # busy until the last window, then nothing
    assert _run(c)["incidents_opened"] == 1
    inc = c.get("/api/v1/incidents", headers=auth("sre")).json()[0]
    assert inc["kind"] == "silence" and inc["signal"]["previous_rows"] == 400


def test_budget_exhausted_still_notifies_without_rca(mon, oo, llm, telegram):
    World(oo)
    c = mon(max_investigations_per_hour=0)
    _run(c)
    inc = c.get("/api/v1/incidents", headers=auth("sre")).json()[0]
    assert inc["rca_status"] == "skipped"
    assert not [x for x in llm.calls if x["kind"] in ("planner", "rca")]
    assert len(telegram) == 1 and "Analisa AI belum tersedia" in telegram[0]["text"]


def test_provider_failure_marks_rca_failed(mon, oo, llm, telegram):
    from app.providers.base import ProviderError
    World(oo)
    llm.fail = ProviderError("fake", "down")
    c = mon()
    _run(c)
    detail = c.get("/api/v1/incidents", headers=auth("sre")).json()[0]
    full = c.get(f"/api/v1/incidents/{detail['id']}", headers=auth("sre")).json()
    assert full["rca_status"] == "failed" and "unavailable" in full["rca_error"]
    assert len(telegram) == 1


def test_manual_resolve_and_reinvestigate(mon, oo, llm):
    World(oo)
    llm.planner = [PLAN]
    llm.rca = [RCA]
    c = mon()
    _run(c)
    iid = c.get("/api/v1/incidents", headers=auth("sre")).json()[0]["id"]
    assert c.post(f"/api/v1/incidents/{iid}/investigate", headers=auth("sre")).status_code == 403
    r = c.post(f"/api/v1/incidents/{iid}/resolve", headers=auth("sre"))
    assert r.status_code == 200
    inc = c.get(f"/api/v1/incidents/{iid}", headers=auth("sre")).json()
    assert inc["status"] == "resolved" and inc["resolved_by"] == "alice"
    assert c.get("/api/v1/incidents?status=open", headers=auth("sre")).json() == []


# ----------------------------------------------------------------- webhook


ALERT = {
    "alert_name": "High 5xx on checkout", "org_name": "default", "stream_name": "nsgo_app_logs",
    "stream_type": "logs", "alert_status": "firing", "alert_level": "critical", "alert_count": "42",
    "alert_threshold": "10", "alert_operator": ">=", "alert_start_time": "2026-12-03T10:00:00",
}


def test_webhook_requires_token(mon):
    c = mon()
    url = "/api/v1/incidents/webhook/openobserve"
    assert c.post(url, json=ALERT).status_code == 401
    assert c.post(url, json=ALERT, headers={"X-Obs-AI-Webhook-Token": "wrong"}).status_code == 401
    assert c.post(url + "?token=wrong", json=ALERT).status_code == 401


def test_webhook_opens_updates_and_resolves(mon, oo, llm, telegram):
    World(oo)
    llm.planner = [PLAN]
    llm.rca = [RCA]
    c = mon()
    url = "/api/v1/incidents/webhook/openobserve"
    h = {"X-Obs-AI-Webhook-Token": WEBHOOK_TOKEN}
    r = c.post(url, json=ALERT, headers=h)
    assert r.status_code == 202 and r.json()["status"] == "opened"
    iid = r.json()["incident_id"]
    for _ in range(50):
        inc = c.get(f"/api/v1/incidents/{iid}", headers=auth("sre")).json()
        if inc["rca_status"] in ("done", "failed"):
            break
        asyncio.run(asyncio.sleep(0.05))
    assert inc["source"] == "alert" and inc["severity"] == "critical" and inc["rca_status"] == "done"
    assert inc["signal"]["count"] == "42"
    planner_q = [x for x in llm.calls if x["kind"] == "planner"][0]["messages"][0].content
    assert "High 5xx on checkout" in planner_q

    # Wrapped OpenObserve payloads ("context") are accepted too.
    r = c.post(url + f"?token={WEBHOOK_TOKEN}", json={"context": ALERT})
    assert r.json() == {"incident_id": iid, "status": "updated"}
    r = c.post(url, json={**ALERT, "alert_status": "resolved"}, headers=h)
    assert r.json()["status"] == "resolved"
    assert c.post(url, json={**ALERT, "org_name": "other"}, headers=h).status_code == 403
    assert c.post(url, json={"org_name": "default"}, headers=h).status_code == 422


def test_webhook_disabled_without_token(make_client):
    c = make_client()
    assert c.post("/api/v1/incidents/webhook/openobserve", json=ALERT).status_code == 404
    assert c.get("/api/v1/monitoring/status", headers=auth("sre")).json() == {"enabled": False}


# ------------------------------------------------------------------ digest


def test_daily_digest_once_per_day(tmp_path, oo, llm, telegram):
    seen: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(json.loads(req.content))
        return httpx.Response(200, json={"ok": True})

    container = build_container(_settings(tmp_path), httpx.MockTransport(oo.handler), {"fake": llm},
                                httpx.MockTransport(handler))
    monitor = container.monitor
    at_8 = datetime(2026, 12, 4, 1, 0, tzinfo=timezone.utc)  # 08:00 Asia/Jakarta
    at_9 = datetime(2026, 12, 4, 2, 0, tzinfo=timezone.utc)
    assert asyncio.run(monitor.maybe_digest(at_9)) is False
    assert asyncio.run(monitor.maybe_digest(at_8)) is True
    assert asyncio.run(monitor.maybe_digest(at_8)) is False
    assert len(seen) == 1 and "Ringkasan 24 jam" in seen[0]["text"]
