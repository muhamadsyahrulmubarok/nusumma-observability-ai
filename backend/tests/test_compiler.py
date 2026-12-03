import pytest

from app.config import QuerySettings
from app.schemas.plan import QueryPlan
from app.security.query_guard import QueryGuard
from app.tools.compiler import PlanCompiler, PlanValidationError
from app.tools.schema_discovery import StreamSchema

SCHEMA = StreamSchema(
    "hris_access_logs",
    "logs",
    {"_timestamp": "Int64", "http_route": "Utf8", "http_status": "Int64", "duration_ms": "Float64",
     "level": "Utf8", "message": "Utf8"},
)


@pytest.fixture
def compiler() -> PlanCompiler:
    return PlanCompiler(default_limit=100, max_limit=1000)


def plan(**kw) -> QueryPlan:
    return QueryPlan.model_validate({"intent": "t", "stream": "hris_access_logs", **kw})


def test_top_slowest_endpoints(compiler):
    sql, limit, vis = compiler.compile(
        plan(
            dimensions=["http_route"],
            metrics=[{"function": "percentile", "field": "duration_ms", "percentile": 95}],
            sort={"field": "p95_duration_ms", "direction": "desc"},
            limit=10,
        ),
        SCHEMA,
    )
    assert sql == (
        'SELECT "http_route", approx_percentile_cont("duration_ms", 0.95) AS "p95_duration_ms" '
        'FROM "hris_access_logs" GROUP BY "http_route" ORDER BY "p95_duration_ms" DESC LIMIT 10'
    )
    assert limit == 10
    assert vis == {"type": "bar", "x": "http_route", "y": "p95_duration_ms"}


def test_error_trend_with_time_bucket(compiler):
    sql, _, vis = compiler.compile(
        plan(
            filters=[{"field": "http_status", "op": "gte", "value": 500}],
            metrics=[{"function": "count"}],
            time_bucket={"interval": "5 minutes"},
        ),
        SCHEMA,
    )
    assert 'histogram("_timestamp", \'5 minute\') AS "time_bucket"' in sql
    assert '"http_status" >= 500' in sql
    assert 'GROUP BY "time_bucket" ORDER BY "time_bucket" ASC' in sql
    assert vis["type"] == "line"


def test_raw_search_defaults_to_latest_first(compiler):
    sql, _, _ = compiler.compile(
        plan(select_fields=["_timestamp", "message"], filters=[{"field": "level", "op": "eq", "value": "error"}], limit=10),
        SCHEMA,
    )
    assert sql == (
        'SELECT "_timestamp", "message" FROM "hris_access_logs" WHERE "level" = \'error\' '
        'ORDER BY "_timestamp" DESC LIMIT 10'
    )


def test_unknown_field_is_rejected(compiler):
    with pytest.raises(PlanValidationError, match="does not exist"):
        compiler.compile(plan(metrics=[{"function": "avg", "field": "latency"}]), SCHEMA)


def test_filter_values_are_escaped(compiler):
    sql, _, _ = compiler.compile(
        plan(filters=[{"field": "message", "op": "contains", "value": "x'; DROP TABLE t; --"}]), SCHEMA
    )
    assert "LIKE '%x''; DROP TABLE t; --%'" in sql
    # The compiled SQL must still be a single safe SELECT.
    QueryGuard(QuerySettings()).validate(sql, {"hris_access_logs"})


def test_quoted_identifier_injection_is_impossible(compiler):
    schema = StreamSchema("s", "logs", {'a"b': "Utf8"})
    sql, _, _ = compiler.compile(QueryPlan(intent="t", stream="s", select_fields=['a"b']), schema)
    assert '"a""b"' in sql


def test_limit_is_clamped(compiler):
    _, limit, _ = compiler.compile(plan(limit=50000), SCHEMA)
    assert limit == 1000


def test_in_filter_and_null(compiler):
    sql, _, _ = compiler.compile(
        plan(filters=[{"field": "http_status", "op": "in", "value": [500, 503]},
                      {"field": "message", "op": "not_null"}]),
        SCHEMA,
    )
    assert '"http_status" IN (500, 503)' in sql and '"message" IS NOT NULL' in sql


@pytest.mark.parametrize(
    "kw",
    [
        {"filters": [{"field": "http_status", "op": "in", "value": []}]},
        {"filters": [{"field": "http_status", "op": "eq", "value": [1]}]},
        {"metrics": [{"function": "count"}], "time_bucket": {"interval": "1 fortnight"}},
        {"dimensions": ["http_route"]},
        {"metrics": [{"function": "count"}], "sort": [{"field": "message"}]},
        {"metrics": [{"function": "sum"}]},
        {"metrics": [{"function": "count", "alias": "bad alias; drop"}]},
    ],
)
def test_invalid_plans(compiler, kw):
    with pytest.raises(PlanValidationError):
        compiler.compile(plan(**kw), SCHEMA)
