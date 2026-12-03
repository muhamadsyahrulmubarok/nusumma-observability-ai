import pytest

from app.config import QuerySettings
from app.security.query_guard import QueryGuard, QueryRejected

ALLOWED = {"hris_access_logs", "nsgo-app"}


@pytest.fixture
def guard() -> QueryGuard:
    return QueryGuard(QuerySettings(default_limit=100, max_limit=1000))


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT http_route, count(*) AS c FROM hris_access_logs GROUP BY http_route ORDER BY c DESC LIMIT 10",
        'SELECT * FROM "nsgo-app" WHERE level = \'error\' LIMIT 5',
        "select approx_percentile_cont(duration_ms, 0.95) from hris_access_logs limit 1",
        "SELECT * FROM hris_access_logs WHERE http_route IN (SELECT http_route FROM hris_access_logs) LIMIT 3",
    ],
)
def test_accepts_read_only_selects(guard, sql):
    result = guard.validate(sql, ALLOWED)
    assert result.tables
    assert "LIMIT" in result.sql.upper()


@pytest.mark.parametrize(
    "sql,reason",
    [
        ("DROP TABLE hris_access_logs", "Only read-only SELECT"),
        ("DELETE FROM hris_access_logs", "Only read-only SELECT"),
        ("INSERT INTO hris_access_logs VALUES (1)", "Only read-only SELECT"),
        ("UPDATE hris_access_logs SET a = 1", "Only read-only SELECT"),
        ("SELECT 1; DROP TABLE hris_access_logs", "Exactly one statement"),
        ("SELECT * FROM hris_access_logs; SELECT * FROM core", "Exactly one statement"),
        ("SELECT * FROM core_banking_logs", "not in your authorized scope"),
        ("SELECT * FROM hris_access_logs UNION SELECT * FROM core", "Only read-only SELECT"),
        ("WITH x AS (SELECT * FROM core) SELECT * FROM x", "not allowed"),
        ("SELECT * INTO copy FROM hris_access_logs", "not allowed"),
        ("SELECT * FROM public.hris_access_logs", "qualified"),
        ("SELECT * FROM hris_access_logs WHERE a IN (SELECT b FROM core)", "not in your authorized scope"),
        ("SELECT * FROM hris_access_logs JOIN core ON 1=1", "not in your authorized scope"),
        ("SELECT * FROM read_csv('/etc/passwd')", "not allowed"),
        ("SELECT pg_sleep(10) FROM hris_access_logs", "not allowed"),
        ("SELECT 1", "must read from an authorized stream"),
        ("SELECT * FROM hris_access_logs LIMIT 1+1", "literal integer"),
        ("SELECT * FROM hris_access_logs LIMIT 0", "positive"),
        ("", "Empty"),
        ("SELEC * FRM x", ""),
        ("SELECT * FROM HRIS_ACCESS_LOGS", "not in your authorized scope"),
    ],
)
def test_rejects_unsafe_queries(guard, sql, reason):
    with pytest.raises(QueryRejected) as e:
        guard.validate(sql, ALLOWED)
    assert reason in e.value.reason


def test_injects_default_limit(guard):
    r = guard.validate("SELECT * FROM hris_access_logs", ALLOWED)
    assert r.limit == 100
    assert r.sql.endswith("LIMIT 100")
    assert r.notes


def test_clamps_excessive_limit(guard):
    r = guard.validate("SELECT * FROM hris_access_logs LIMIT 999999", ALLOWED)
    assert r.limit == 1000
    assert r.sql.endswith("LIMIT 1000")


def test_comments_are_removed_and_cannot_hide_statements(guard):
    r = guard.validate("SELECT * FROM hris_access_logs -- ; DROP TABLE x", ALLOWED)
    assert "DROP" not in r.sql
    with pytest.raises(QueryRejected):
        guard.validate("SELECT * FROM hris_access_logs /* x */; DELETE FROM hris_access_logs", ALLOWED)


def test_rejects_overlong_query(guard):
    with pytest.raises(QueryRejected):
        guard.validate("SELECT * FROM hris_access_logs WHERE a = '" + "x" * 9000 + "'", ALLOWED)
