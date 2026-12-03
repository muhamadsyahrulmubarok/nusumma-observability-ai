"""Unit tests: time ranges, redaction, authorization, rate limiting."""

from datetime import datetime, timezone

import pytest

from app.config import AuthorizationSettings, DataProtectionSettings, QuerySettings, RateLimitSettings
from app.schemas.plan import TimeRange
from app.security.authorization import AuthorizationError, Authorizer
from app.security.rate_limit import RateLimited, RateLimiter
from app.security.redaction import MASK, Redactor
from app.tools.time_range import TimeRangeError, resolve_time_range

NOW = datetime(2026, 12, 3, 5, 0, tzinfo=timezone.utc)  # 12:00 in Asia/Jakarta
QS = QuerySettings(timezone="Asia/Jakarta", max_time_range_hours=168)


def test_relative_last_24_hours():
    start, end, label = resolve_time_range(TimeRange(relative="last_24_hours"), QS, NOW)
    assert end - start == 24 * 3600 * 1_000_000
    assert "last_24_hours" in label


def test_today_starts_at_local_midnight():
    start, end, _ = resolve_time_range(TimeRange(relative="today"), QS, NOW)
    assert end - start == 12 * 3600 * 1_000_000


def test_yesterday():
    start, end, _ = resolve_time_range(TimeRange(relative="yesterday"), QS, NOW)
    assert end - start == 24 * 3600 * 1_000_000


def test_absolute_range_and_max_span():
    s, e, _ = resolve_time_range(
        TimeRange(start=datetime(2026, 12, 3, 8, 0), end=datetime(2026, 12, 3, 9, 0)), QS, NOW
    )
    assert e - s == 3600 * 1_000_000
    with pytest.raises(TimeRangeError):
        resolve_time_range(TimeRange(relative="last_30_days"), QS, NOW)
    with pytest.raises(TimeRangeError):
        resolve_time_range(TimeRange(relative="since forever"), QS, NOW)


def test_default_time_range():
    s, e, _ = resolve_time_range(None, QS, NOW)
    assert e - s == 3600 * 1_000_000


# ------------------------------------------------------------------ redaction

@pytest.fixture
def redactor() -> Redactor:
    return Redactor(DataProtectionSettings())


def test_redacts_sensitive_fields_and_values(redactor):
    rows = [{
        "user_email": "budi@banknusumma.co.id",
        "password": "hunter2",
        "message": "login ok for siti@example.com token=abc123def Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_abcdef",
        "nik_info": "NIK 3171234567890001",
        "card": "4111 1111 1111 1111",
        "phone": "call 081234567890",
        "status": 500,
        "account_number": 12345678901234,
    }]
    out, stats = redactor.redact_rows(rows)
    r = out[0]
    assert r["password"] == MASK and r["account_number"] == MASK
    assert "budi@" not in r["user_email"]
    assert "siti@example.com" not in r["message"] and "abc123def" not in r["message"]
    assert "eyJhbGci" not in r["message"]
    assert "3171234567890001" not in r["nik_info"]
    assert "4111" not in r["card"]
    assert "081234567890" not in r["phone"]
    assert r["status"] == 500
    assert stats.fields_masked >= 2 and stats.values_masked >= 5


def test_does_not_mask_harmless_fields(redactor):
    assert not redactor.is_sensitive_field("http_route")
    assert not redactor.is_sensitive_field("dashboard")
    assert not redactor.is_sensitive_field("ping_ms")
    assert redactor.is_sensitive_field("x_api_key")
    assert redactor.is_sensitive_field("customer_nik")


def test_row_and_value_minimization(redactor):
    rows = [{"m": "x" * 1000} for _ in range(10)]
    out, stats = redactor.redact_rows(rows, max_rows=3, max_chars=50)
    assert len(out) == 3 and stats.rows_dropped == 7
    assert len(out[0]["m"]) < 70 and stats.values_truncated == 3


# -------------------------------------------------------------- authorization

AUTHZ = AuthorizationSettings.model_validate({
    "groups": {
        "hris": {"organizations": {"default": {"streams": ["hris_*"], "stream_types": ["logs"]}}},
        "sre": {"organizations": {"default": {"streams": ["*"], "stream_types": ["logs", "metrics"]},
                                  "dr": {"streams": ["*"]}}},
        "admins": {"admin": True},
    },
    "users": {"carol": ["admins"]},
})


def test_group_grants():
    a = Authorizer(AUTHZ)
    p = a.principal_for("bob", ["hris"])
    assert a.can_access_stream(p, "default", "logs", "hris_access")
    assert not a.can_access_stream(p, "default", "logs", "core_banking")
    assert not a.can_access_stream(p, "default", "metrics", "hris_cpu")
    assert not a.can_access_stream(p, "dr", "logs", "hris_access")
    assert not p.is_admin


def test_org_resolution():
    a = Authorizer(AUTHZ)
    p = a.principal_for("alice", ["sre"])
    assert a.resolve_organization(p, None) == "default"
    assert a.resolve_organization(p, "dr") == "dr"
    with pytest.raises(AuthorizationError):
        a.resolve_organization(p, "other")


def test_unknown_groups_and_admin_without_data_access():
    a = Authorizer(AUTHZ)
    p = a.principal_for("carol", ["unknown"])
    assert p.is_admin
    with pytest.raises(AuthorizationError):
        a.resolve_organization(p, None)


def test_rate_limiter():
    rl = RateLimiter(RateLimitSettings(per_user_per_minute=2, per_org_per_minute=100))
    rl.hit("u", "o")
    rl.hit("u", "o")
    with pytest.raises(RateLimited):
        rl.hit("u", "o")
    rl.hit("v", "o")
