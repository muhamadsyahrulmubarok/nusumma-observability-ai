"""Deterministic anomaly checks: the current window against the period before it.

No LLM is involved. Queries are built from the stream schema with quoted
identifiers and still pass through the SQL guard, scoped to the monitor's
authorized streams.

Checks:
- logs: error spike per service, and streams/services that stopped sending data;
- traces: error-span spike and p95 latency increase per service.
Metrics are covered by OpenObserve alerts sent to the webhook.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from app.config import MonitoringSettings
from app.tools.compiler import quote_ident
from app.tools.results import SERVICE_KEYS
from app.tools.schema_discovery import StreamSchema

LEVEL_FIELDS = ("level", "severity", "severity_text", "log_level", "loglevel", "lvl")
STATUS_FIELDS = ("status_code", "http_status", "http_status_code", "response_status", "status")
ERROR_LEVELS = ("error", "err", "fatal", "critical", "crit", "panic", "emerg", "emergency", "alert")
_TEXT_TYPES = ("utf8", "string", "largeutf8", "text")
_NUM_TYPES = ("int", "uint", "float", "double", "decimal")
GROUP_LIMIT = 200


@dataclass
class Check:
    """One query plan for a stream: SQL plus how to read it."""

    stream_type: str
    stream: str
    sql: str
    service_field: str | None
    error_rule: str | None  # human description of what counts as an error
    has_latency: bool = False


@dataclass
class Signal:
    key: str
    kind: str  # error_spike | latency | silence
    severity: str  # warning | critical
    title: str
    stream_type: str
    stream: str
    service: str | None
    metrics: dict[str, Any] = field(default_factory=dict)


def _type_of(schema: StreamSchema, name: str) -> str:
    return (schema.fields.get(name) or "").lower()


def _first(schema: StreamSchema, names: tuple[str, ...], kinds: tuple[str, ...]) -> str | None:
    for n in names:
        if n in schema.fields and any(k in _type_of(schema, n) for k in kinds):
            return n
    return None


def service_field(schema: StreamSchema) -> str | None:
    return _first(schema, SERVICE_KEYS, _TEXT_TYPES)


def log_error_expr(schema: StreamSchema) -> tuple[str | None, str | None]:
    """Return (SQL boolean expression, description) for 'this log line is an error'."""
    level = _first(schema, LEVEL_FIELDS, _TEXT_TYPES)
    if level:
        values = ", ".join(f"'{v}'" for v in ERROR_LEVELS)
        return f"lower({quote_ident(level)}) IN ({values})", f"{level} in error/fatal/critical"
    status = _first(schema, STATUS_FIELDS, _NUM_TYPES)
    if status:
        return f"{quote_ident(status)} >= 500", f"{status} >= 500"
    return None, None


def build_check(schema: StreamSchema) -> Check | None:
    table = quote_ident(schema.name)
    svc = service_field(schema)
    if schema.stream_type == "logs":
        err, rule = log_error_expr(schema)
        cols = ["count(*) AS total"]
        if err:
            cols.append(f"sum(CASE WHEN {err} THEN 1 ELSE 0 END) AS errors")
        has_latency = False
    elif schema.stream_type == "traces":
        if "service_name" not in schema.fields:
            return None
        svc = "service_name"
        cols = ["count(*) AS total"]
        err = rule = None
        if "span_status" in schema.fields:
            cols.append("sum(CASE WHEN \"span_status\" = 'ERROR' THEN 1 ELSE 0 END) AS errors")
            rule = "span_status = ERROR"
        has_latency = "duration" in schema.fields
        if has_latency:
            cols.append('approx_percentile_cont("duration", 0.95) AS p95_us')
    else:
        return None
    if svc:
        sql = (
            f"SELECT {quote_ident(svc)} AS service, {', '.join(cols)} FROM {table} "
            f"GROUP BY {quote_ident(svc)} ORDER BY total DESC LIMIT {GROUP_LIMIT}"
        )
    else:
        sql = f"SELECT {', '.join(cols)} FROM {table}"
    return Check(schema.stream_type, schema.name, sql, svc, rule, has_latency)


def _num(v: Any) -> float:
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def _by_service(rows: list[dict[str, Any]], grouped: bool) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for r in rows:
        if not grouped:
            name = "*"
        else:
            name = str(r["service"]) if r.get("service") not in (None, "") else "(none)"
        out[name] = {
            "total": _num(r.get("total")),
            "errors": _num(r.get("errors")),
            "p95_us": _num(r.get("p95_us")),
        }
    return out


def signal_key(org: str, kind: str, stream_type: str, stream: str, service: str | None) -> str:
    return f"{org}|{kind}|{stream_type}|{stream}|{service or '*'}"


def silence_excluded(stream: str, s: MonitoringSettings) -> bool:
    return any(fnmatchcase(stream, p) for p in s.silence_exclude_streams)


def silence_candidates(
    check: Check, current: list[dict[str, Any]], baseline: list[dict[str, Any]], s: MonitoringSettings
) -> list[dict[str, Any]]:
    """Stream or services with no rows now but enough in the baseline.

    A candidate still needs the previous window to confirm a sudden stop, which costs one more
    query, so the caller runs it only when this list is not empty.
    """
    if silence_excluded(check.stream, s):
        return []
    grouped = check.service_field is not None
    cur = _by_service(current, grouped)
    base = _by_service(baseline, grouped)
    scale = s.window_minutes / s.baseline_minutes
    base_total = sum(v["total"] for v in base.values()) * scale
    if sum(v["total"] for v in cur.values()) == 0:
        return [{"service": None, "expected": base_total}] if base_total >= s.silence_min_baseline else []
    if not grouped:
        return []
    return [
        {"service": name, "expected": b["total"] * scale}
        for name, b in base.items()
        if name not in cur and b["total"] * scale >= s.silence_min_baseline
    ]


def evaluate(
    org: str,
    check: Check,
    current: list[dict[str, Any]],
    baseline: list[dict[str, Any]],
    s: MonitoringSettings,
    previous: list[dict[str, Any]] | None = None,
) -> list[Signal]:
    """Compare the current window with the baseline period (scaled to one window).

    Silence is only reported when ``previous`` (the window just before the current one) is
    given; see ``silence_candidates``.
    """
    grouped = check.service_field is not None
    cur = _by_service(current, grouped)
    base = _by_service(baseline, grouped)
    scale = s.window_minutes / s.baseline_minutes
    window = f"{s.window_minutes} min"
    signals: list[Signal] = []

    if previous is not None:
        prev = _by_service(previous, grouped)
        for cand in silence_candidates(check, current, baseline, s):
            name, expected = cand["service"], cand["expected"]
            prev_rows = (
                sum(v["total"] for v in prev.values()) if name is None
                else prev.get(name, {"total": 0.0})["total"]
            )
            # Only a sudden stop counts: the window just before must still have been busy.
            # Traffic that tapers off to zero (quiet hours) is not an incident.
            if prev_rows < max(s.silence_min_baseline, 0.5 * expected):
                continue
            metrics = {"window": window, "current_rows": 0, "previous_rows": int(prev_rows),
                       "expected_rows": round(expected, 1)}
            if name is None:
                signals.append(Signal(
                    key=signal_key(org, "silence", check.stream_type, check.stream, None),
                    kind="silence", severity="critical",
                    title=f"No data received on {check.stream_type} stream '{check.stream}'",
                    stream_type=check.stream_type, stream=check.stream, service=None, metrics=metrics,
                ))
            else:
                signals.append(Signal(
                    key=signal_key(org, "silence", check.stream_type, check.stream, name),
                    kind="silence", severity="warning",
                    title=f"Service '{name}' stopped sending {check.stream_type} to '{check.stream}'",
                    stream_type=check.stream_type, stream=check.stream, service=name, metrics=metrics,
                ))
    if sum(v["total"] for v in cur.values()) == 0:
        return signals  # nothing else to compare

    for name, c in cur.items():
        b = base.get(name, {"total": 0.0, "errors": 0.0, "p95_us": 0.0})
        service = name if grouped else None
        label = f"service '{name}'" if grouped else f"stream '{check.stream}'"
        where = f" ({check.stream_type} '{check.stream}')" if grouped else f" ({check.stream_type})"
        if check.error_rule:
            base_err = b["errors"] * scale
            if c["errors"] >= s.error_min_count and c["errors"] >= s.error_ratio * max(base_err, 1.0):
                rate = c["errors"] / c["total"] if c["total"] else 0.0
                critical = rate >= 0.2 or c["errors"] >= 10 * max(base_err, 1.0)
                signals.append(Signal(
                    key=signal_key(org, "error_spike", check.stream_type, check.stream, service),
                    kind="error_spike", severity="critical" if critical else "warning",
                    title=f"Error spike in {label}{where}",
                    stream_type=check.stream_type, stream=check.stream, service=service,
                    metrics={
                        "window": window, "errors": int(c["errors"]), "baseline_errors": round(base_err, 1),
                        "error_rate": round(rate, 3), "rows": int(c["total"]), "error_rule": check.error_rule,
                    },
                ))
        if check.has_latency and c["total"] >= s.latency_min_spans and b["total"] >= s.latency_min_spans:
            cur_ms, base_ms = c["p95_us"] / 1000, b["p95_us"] / 1000
            if base_ms > 0 and cur_ms >= s.latency_min_ms and cur_ms >= s.latency_ratio * base_ms:
                signals.append(Signal(
                    key=signal_key(org, "latency", check.stream_type, check.stream, service),
                    kind="latency",
                    severity="critical" if cur_ms >= 2 * s.latency_ratio * base_ms else "warning",
                    title=f"Latency increase in {label} (p95 {cur_ms:.0f} ms)",
                    stream_type=check.stream_type, stream=check.stream, service=service,
                    metrics={
                        "window": window, "p95_ms": round(cur_ms, 1), "baseline_p95_ms": round(base_ms, 1),
                        "spans": int(c["total"]),
                    },
                ))
    return signals
