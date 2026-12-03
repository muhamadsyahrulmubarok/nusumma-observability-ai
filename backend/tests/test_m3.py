"""M3: PromQL compile/guard, trace reconstruction, multi-query investigations."""

from __future__ import annotations

import json
from zoneinfo import ZoneInfo

import pytest

from app.config import QuerySettings
from app.schemas.plan import Investigation, PromQLSpec, QueryPlan
from app.security.query_guard import QueryRejected
from app.tools.compiler import PlanValidationError
from app.tools.openobserve_client import PromResult
from app.tools.promql import PromQLCompiler, PromQLGuard, choose_step
from app.tools.results import correlate, prom_rows, trace_rows
from app.tools.schema_discovery import StreamSchema
from tests.conftest import ANALYSIS, auth

QS = QuerySettings()
TZ = ZoneInfo("UTC")
COUNTER = StreamSchema("http_requests_total", "metrics",
                       {"_timestamp": "Int64", "value": "Float64", "service_name": "Utf8", "status_code": "Utf8"})
BUCKET = StreamSchema("http_request_duration_seconds_bucket", "metrics",
                      {"_timestamp": "Int64", "value": "Float64", "le": "Utf8", "service_name": "Utf8"})


def promplan(stream: str, **spec) -> QueryPlan:
    return QueryPlan(intent="x", method="promql", telemetry_type="metrics", stream=stream,
                     promql=PromQLSpec(**spec))


# --------------------------------------------------------------- compiler

def test_promql_counter_rate_by_label():
    q = PromQLCompiler(QS).compile(promplan(
        "http_requests_total", function="rate", window="5m", aggregation="sum", by=["service_name"],
        matchers=[{"label": "status_code", "op": "regex", "value": "5.."}],
    ), COUNTER)
    assert q == 'sum by (service_name) (rate(http_requests_total{status_code=~"5.."}[5m]))'


def test_promql_histogram_quantile():
    q = PromQLCompiler(QS).compile(promplan(
        "http_request_duration_seconds_bucket", quantile=95, by=["service_name"],
    ), BUCKET)
    assert q == ("histogram_quantile(0.95, sum by (le, service_name) "
                 "(rate(http_request_duration_seconds_bucket[5m])))")


def test_promql_escapes_values_and_rejects_unknown_labels():
    q = PromQLCompiler(QS).compile(promplan(
        "http_requests_total", matchers=[{"label": "service_name", "value": 'a"} or vector(1) #'}],
    ), COUNTER)
    assert q == 'http_requests_total{service_name="a\\"} or vector(1) #"}'
    PromQLGuard(QS).validate(q, {"http_requests_total"})  # still one selector, nothing injected
    with pytest.raises(PlanValidationError, match="does not exist"):
        PromQLCompiler(QS).compile(promplan("http_requests_total", by=["pod"], aggregation="sum"), COUNTER)
    with pytest.raises(PlanValidationError, match="_bucket"):
        PromQLCompiler(QS).compile(promplan("http_requests_total", quantile=0.9), COUNTER)
    with pytest.raises(PlanValidationError, match="window"):
        PromQLCompiler(QS).compile(promplan("http_requests_total", window="5m"), COUNTER)


def test_promql_unusual_metric_name_uses_name_matcher():
    schema = StreamSchema("weird-metric", "metrics", {"value": "Float64"})
    q = PromQLCompiler(QS).compile(promplan("weird-metric"), schema)
    assert q == '{__name__="weird-metric"}'
    assert PromQLGuard(QS).validate(q, {"weird-metric"}).metrics == ["weird-metric"]


# ------------------------------------------------------------------ guard

@pytest.mark.parametrize("query, reason", [
    ("secret_metric", "not in your authorized scope"),
    ('{job="api"}', "must name one metric"),
    ('{__name__=~"http.*"}', "matched exactly"),
    ("http_requests_total @ 1700000000", "@ modifier"),
    ("rate(http_requests_total[30d])", "exceeds the maximum"),
    ("http_requests_total offset 30d", "exceeds the maximum"),
    ("max_over_time(http_requests_total[1h:1m] @ 100)", "@ modifier"),
    ('http_requests_total{job="a" or job="b"}', "'or' matchers"),
    ("sum(rate(http_requests_total[5m])) / sum(rate(secret_metric[5m]))", "secret_metric"),
    ("this is not promql (", "could not be parsed"),
])
def test_promql_guard_rejects(query, reason):
    with pytest.raises(QueryRejected, match=reason):
        PromQLGuard(QS).validate(query, {"http_requests_total"})


def test_promql_guard_accepts_binary_of_allowed_metrics():
    q = "sum(rate(http_requests_total{status_code=~\"5..\"}[5m])) / sum(rate(http_requests_total[5m]))"
    assert PromQLGuard(QS).validate(q, {"http_requests_total"}).metrics == ["http_requests_total"]


def test_choose_step_keeps_points_bounded():
    assert choose_step(3600, 120) == 30
    assert choose_step(7 * 86400, 120) == 7200
    assert choose_step(60, 120) == 15


# ------------------------------------------------------------ normalizing

def test_prom_rows_summarizes_series_and_skips_nan():
    prom = PromResult("matrix", [
        {"metric": {"__name__": "m", "service_name": "a"}, "values": [[100, "1"], [160, "NaN"], [220, "3"]]},
        {"metric": {"__name__": "m", "service_name": "b"}, "values": [[100, "9"], [160, "2"]]},
    ], 5)
    table, analyst, notes = prom_rows(prom, "m", TZ, max_series=1)
    assert table == [{"service_name": "b", "last": 2.0, "avg": 5.5, "min": 2.0, "max": 9.0,
                      "peak_time": "1970-01-01T00:01:40+00:00", "points": 2}]
    assert analyst[0]["trend"][0] == ["1970-01-01T00:01:40+00:00", 9.0]
    assert "__name__" not in table[0] and notes


def test_prom_rows_instant_vector():
    prom = PromResult("vector", [{"metric": {"service_name": "a"}, "value": [100, "0.25"]}], 1)
    table, _, _ = prom_rows(prom, "m", TZ, 10)
    assert table == [{"service_name": "a", "value": 0.25, "time": "1970-01-01T00:01:40+00:00"}]


def test_trace_rows_builds_tree_and_summary():
    s = 1_700_000_000_000_000_000
    spans = [
        {"trace_id": "t1", "span_id": "c", "reference_parent_span_id": "b", "service_name": "db",
         "operation_name": "SELECT", "start_time": s + 2_000_000, "end_time": s + 50_000_000,
         "duration": 48_000, "span_status": "ERROR"},
        {"trace_id": "t1", "span_id": "a", "reference_parent_span_id": "", "service_name": "gateway",
         "operation_name": "GET /pay", "start_time": s, "end_time": s + 120_000_000, "duration": 120_000,
         "span_status": "UNSET"},
        {"trace_id": "t1", "span_id": "b", "reference_parent_span_id": "a", "service_name": "payment",
         "operation_name": "charge", "start_time": s + 1_000_000, "end_time": s + 100_000_000,
         "duration": 99_000, "span_status": "OK"},
    ]
    rows, summary = trace_rows(spans, TZ)
    assert [(r["service_name"], r["depth"], r["start_offset_ms"]) for r in rows] == [
        ("gateway", 0, 0.0), ("payment", 1, 1.0), ("db", 2, 2.0)]
    assert summary["total_duration_ms"] == 120.0 and summary["span_count"] == 3
    assert summary["root"]["service_name"] == "gateway"
    assert summary["error_spans"] == [{"service_name": "db", "operation_name": "SELECT", "duration_ms": 48.0}]
    assert summary["services"] == ["db", "gateway", "payment"]


def test_correlate_finds_shared_entities_and_peaks():
    out = correlate([
        {"title": "errors", "rows": [{"service_name": "payment", "time_bucket": "10:00", "errors": 40},
                                     {"service_name": "auth", "time_bucket": "10:05", "errors": 3}]},
        {"title": "latency", "rows": [{"service_name": "payment", "max": 2.5, "peak_time": "10:00"}]},
        {"title": "trace", "rows": [{"service_name": "payment", "trace_id": "t1"}]},
    ])
    assert out["shared_services"][0] == {"value": "payment", "in": ["errors", "latency", "trace"]}
    assert {p["query"]: p["time"] for p in out["peaks"]} == {"errors": "10:00", "latency": "10:00"}
    assert correlate([{"title": "only", "rows": [{"a": 1}]}]) == {}


def test_investigation_accepts_single_plan_and_shares_time_range():
    single = Investigation.from_llm({"intent": "x", "stream": "s"})
    assert len(single.queries) == 1 and single.queries[0].method == "sql"
    inv = Investigation.from_llm({"time_range": {"relative": "last_2_hours"}, "queries": [
        {"stream": "a"}, {"stream": "b", "time_range": {"relative": "today"}}]})
    assert [q.time_range.relative for q in inv.queries] == ["last_2_hours", "today"]
    with pytest.raises(ValueError):
        Investigation.from_llm({"action": "query", "queries": []})


# ------------------------------------------------------------- end to end

CROSS_PLAN = {
    "intent": "payment_slowness",
    "reasoning": "errors in logs, latency metric, one trace",
    "time_range": {"relative": "last_1_hours"},
    "queries": [
        {"title": "Error trend", "method": "sql", "telemetry_type": "logs", "stream": "hris_access_logs",
         "filters": [{"field": "level", "op": "eq", "value": "error"}],
         "metrics": [{"function": "count", "alias": "errors"}], "time_bucket": {"interval": "5 minutes"}},
        {"title": "p95 latency", "method": "promql", "telemetry_type": "metrics",
         "stream": "http_request_duration_seconds_bucket", "promql": {"quantile": 0.95, "by": ["service_name"]}},
        {"title": "Slow trace", "method": "trace", "telemetry_type": "traces", "stream": "default_traces",
         "trace_id": "abc123"},
    ],
}


def _cross_setup(oo, llm):
    oo.hits = [{"time_bucket": "2026-12-03T10:00:00", "errors": 40, "service_name": "payment"}]
    oo.prom_data = {"resultType": "matrix", "result": [
        {"metric": {"service_name": "payment"}, "values": [[1764756000, "0.4"], [1764756300, "2.5"]]}]}
    s = 1_764_756_000_000_000_000
    oo.trace_hits = [
        {"trace_id": "abc123", "span_id": "a", "reference_parent_span_id": "", "service_name": "payment",
         "operation_name": "charge", "start_time": s, "end_time": s + 2_500_000_000, "duration": 2_500_000,
         "span_status": "ERROR"}]
    llm.planner = [CROSS_PLAN]
    llm.analyst = [ANALYSIS]


def test_cross_signal_investigation_end_to_end(client, oo, llm):
    _cross_setup(oo, llm)
    r = client.post("/api/v1/chat", headers=auth("sre"), json={"message": "why is payment slow?"})
    body = r.json()
    assert r.status_code == 200 and body["status"] == "completed", body
    assert [q["language"] for q in body["queries"]] == ["sql", "promql", "sql"]
    assert [q["method"] for q in body["queries"]] == ["sql", "promql", "trace"]
    assert [t["title"] for t in body["results"]] == ["Error trend", "p95 latency", "Slow trace"]
    assert body["result"]["title"] == "Error trend"
    assert body["results"][2]["summary"]["error_span_count"] == 1
    assert body["evidence"]["queries_executed"] == 3
    shared = body["evidence"]["correlation"]["shared_services"]
    assert shared[0]["value"] == "payment" and len(shared[0]["in"]) == 3

    prom = oo.prom_calls[0]
    assert prom["path"].endswith("/query_range") and prom["params"]["step"] == "30s"
    assert prom["params"]["query"].startswith("histogram_quantile(0.95, sum by (le, service_name)")
    assert prom["auth"].startswith("Basic ")  # service account, never the user's credentials
    trace_search = [s for s in oo.searches if s["params"]["type"] == "traces"][0]
    assert "WHERE \"trace_id\" = 'abc123'" in trace_search["body"]["query"]["sql"]

    analyst = json.loads([c for c in llm.calls if c["kind"] == "analyst"][0]["messages"][0].content)
    assert [x["method"] for x in analyst["results"]] == ["sql", "promql", "trace"]
    assert analyst["results"][1]["rows"][0]["trend"]
    assert analyst["results"][2]["trace_summary"]["root"]["service_name"] == "payment"
    assert analyst["correlation"]["shared_services"]

    audit = [e for e in client.get("/api/v1/audit", headers=auth("admin")).json() if e["action"] == "chat"][0]
    assert audit["query_type"] == "sql:logs,promql:metrics,sql:traces"


def test_missing_and_failed_signals_are_reported(client, oo, llm):
    _cross_setup(oo, llm)
    oo.prom_data = {"resultType": "matrix", "result": []}
    oo.trace_hits = []
    plan = {**CROSS_PLAN, "missing_telemetry": ["No database metrics are available."]}
    llm.planner = [plan]
    body = client.post("/api/v1/chat", headers=auth("sre"), json={"message": "why?"}).json()
    lim = " | ".join(body["limitations"])
    assert "No metrics data found for p95 latency" in lim
    assert "No traces data found for Slow trace" in lim
    assert "No database metrics are available." in lim
    analyst = json.loads([c for c in llm.calls if c["kind"] == "analyst"][0]["messages"][0].content)
    assert any("p95 latency" in m for m in analyst["missing_telemetry"])

    oo.prom_status = 400
    llm.planner = [CROSS_PLAN]
    body = client.post("/api/v1/chat", headers=auth("sre"), json={"message": "why?"}).json()
    assert body["queries"][1]["status"] == "failed" and body["status"] == "completed"


def test_promql_outside_scope_is_never_executed(client, oo, llm):
    # The hris group may only read hris_* log streams: the metric is not in its catalog.
    llm.planner = [{"queries": [CROSS_PLAN["queries"][1]]}]
    body = client.post("/api/v1/chat", headers=auth("hris"), json={"message": "latency?"}).json()
    assert body["status"] == "failed"
    assert oo.prom_calls == []


def test_too_many_queries_is_rejected_then_retried(client, oo, llm):
    _cross_setup(oo, llm)
    too_many = {**CROSS_PLAN, "queries": CROSS_PLAN["queries"] + [CROSS_PLAN["queries"][0]]}
    llm.planner = [too_many, CROSS_PLAN]
    body = client.post("/api/v1/chat", headers=auth("sre"), json={"message": "why?"}).json()
    assert body["status"] == "completed" and len(body["results"]) == 3
    retry = [c for c in llm.calls if c["kind"] == "planner"][1]["messages"][-1].content
    assert "at most 3 queries" in retry


def test_invalid_trace_id_is_rejected(client, oo, llm):
    bad = {"queries": [{**CROSS_PLAN["queries"][2], "trace_id": "x' OR '1'='1"}]}
    llm.planner = [bad]
    body = client.post("/api/v1/chat", headers=auth("sre"), json={"message": "trace?"}).json()
    assert body["status"] == "failed" and not [s for s in oo.searches if s["params"]["type"] == "traces"]


def test_timestamps_are_not_masked_as_national_ids(client, oo, llm):
    oo.hits = [{"_timestamp": 1764756000123456, "message": "nik 3171234567890123"}]
    llm.planner = [{"intent": "list", "stream": "hris_access_logs", "select_fields": ["_timestamp", "message"]}]
    llm.analyst = [ANALYSIS]
    body = client.post("/api/v1/chat", headers=auth("hris"), json={"message": "latest"}).json()
    row = body["result"]["rows"][0]
    assert row["_timestamp"] == 1764756000123456 and "3171234567890123" not in row["message"]


def test_result_rows_are_not_stored_in_history(client, oo, llm):
    _cross_setup(oo, llm)
    cid = client.post("/api/v1/chat", headers=auth("sre"), json={"message": "why?"}).json()["conversation_id"]
    conv = client.get(f"/api/v1/conversations/{cid}", headers=auth("sre")).text
    assert '"results"' not in conv and '"rows"' not in conv
