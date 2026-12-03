"""Turn PromQL, trace and SQL results into rows the UI and the analyst share,
and find links between the results of one investigation.

Everything here is deterministic. The analyst receives the computed
correlation as evidence; it never has to line up raw series itself.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

from app.tools.openobserve_client import PromResult

# Column/label names that identify the same entity across signals.
SERVICE_KEYS = (
    "service_name", "service", "app", "application", "k8s_deployment_name",
    "k8s_container_name", "container_name", "job",
)
HOST_KEYS = ("host", "hostname", "host_name", "instance", "k8s_pod_name", "pod", "node", "k8s_node_name")
TRACE_KEYS = ("trace_id", "traceid", "trace.id")
TIME_KEYS = ("time_bucket", "peak_time", "time", "_timestamp")
TREND_POINTS = 12
MAX_SHARED = 20


def _num(raw: Any) -> float | None:
    try:
        v = float(raw)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) else None


def _int(raw: Any) -> int:
    """Exact integer (nanosecond epochs exceed float64 precision)."""
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return raw
    try:
        return int(str(raw))
    except (TypeError, ValueError):
        v = _num(raw)
        return int(v) if v is not None else 0


def _round(v: float | None) -> float | None:
    if v is None:
        return None
    if v == 0:
        return 0.0
    return round(v, max(0, 6 - int(math.floor(math.log10(abs(v)))) - 1))


def _iso(epoch_s: float, tz: ZoneInfo) -> str:
    return datetime.fromtimestamp(epoch_s, timezone.utc).astimezone(tz).isoformat(timespec="seconds")


def _labels(metric: Any) -> dict[str, str]:
    if not isinstance(metric, dict):
        return {}
    return {str(k): str(v) for k, v in metric.items() if k != "__name__"}


def prom_rows(
    prom: PromResult, metric: str, tz: ZoneInfo, max_series: int
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Return ``(table_rows, analyst_rows, notes)``.

    A range result becomes one summary row per series (last/min/max/avg and the
    time of the peak); the analyst additionally gets a short trend per series.
    """
    notes: list[str] = []
    if prom.result_type == "scalar":
        value = prom.result[1] if len(prom.result) == 2 else None
        row = {"metric": metric, "value": _round(_num(value))}
        return [row], [row], notes

    series = [s for s in prom.result if isinstance(s, dict)]
    if prom.result_type == "vector":
        rows = []
        for s in series:
            ts, raw = (s.get("value") or [None, None])[:2]
            rows.append({**_labels(s.get("metric")), "value": _round(_num(raw)),
                         "time": _iso(float(ts), tz) if _num(ts) is not None else None})
        rows.sort(key=lambda r: (r["value"] is None, -(r["value"] or 0)))
        if len(rows) > max_series:
            notes.append(f"Showing the top {max_series} of {len(rows)} series.")
            rows = rows[:max_series]
        return rows, rows, notes

    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for s in series:
        points = [(float(t), _num(v)) for t, v in (s.get("values") or []) if _num(t) is not None]
        labels = _labels(s.get("metric"))
        valued = [(t, v) for t, v in points if v is not None]
        if not valued:
            row = {**labels, "points": 0}
            pairs.append((row, row))
            continue
        values = [v for _, v in valued]
        peak_t, peak_v = max(valued, key=lambda p: p[1])
        row = {
            **labels,
            "last": _round(values[-1]),
            "avg": _round(sum(values) / len(values)),
            "min": _round(min(values)),
            "max": _round(peak_v),
            "peak_time": _iso(peak_t, tz),
            "points": len(values),
        }
        stride = max(1, math.ceil(len(valued) / TREND_POINTS))
        trend = [[_iso(t, tz), _round(v)] for t, v in valued[::stride]]
        pairs.append((row, {**row, "trend": trend}))
    pairs.sort(key=lambda p: -(p[0].get("max") if p[0].get("max") is not None else -math.inf))
    if len(pairs) > max_series:
        notes.append(f"Showing the {max_series} series with the highest peak out of {len(pairs)}.")
        pairs = pairs[:max_series]
    table = [p[0] for p in pairs]
    analyst = [p[1] for p in pairs]
    return table, analyst, notes


def trace_rows(
    spans: list[dict[str, Any]], tz: ZoneInfo
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return ``(span_rows, summary)`` for the spans of one trace.

    OpenObserve stores span ``start_time``/``end_time`` in nanoseconds and
    ``duration`` in microseconds; the parent is ``reference_parent_span_id``.
    """
    if not spans:
        return [], {}
    spans = sorted(spans, key=lambda s: _int(s.get("start_time")))
    by_id = {str(s.get("span_id")): s for s in spans}
    t0 = _int(spans[0].get("start_time"))
    t_end = max(_int(s.get("end_time")) for s in spans)

    def depth(span: dict[str, Any]) -> int:
        d, seen = 0, set()
        parent = str(span.get("reference_parent_span_id") or "")
        while parent and parent in by_id and parent not in seen and d < 100:
            seen.add(parent)
            d += 1
            parent = str(by_id[parent].get("reference_parent_span_id") or "")
        return d

    rows = []
    for s in spans:
        dur_us = _num(s.get("duration"))
        rows.append({
            "depth": depth(s),
            "service_name": s.get("service_name"),
            "operation_name": s.get("operation_name"),
            "start_offset_ms": _round((_int(s.get("start_time")) - t0) / 1e6) if t0 else None,
            "duration_ms": _round(dur_us / 1000 if dur_us is not None else None),
            "span_status": s.get("span_status"),
            "span_kind": s.get("span_kind"),
            "span_id": s.get("span_id"),
        })
    roots = [r for r in rows if r["depth"] == 0]
    errors = [r for r in rows if str(r.get("span_status") or "").upper() == "ERROR"]
    slowest = sorted(rows, key=lambda r: -(r["duration_ms"] or 0))[:5]
    summary = {
        "trace_id": spans[0].get("trace_id"),
        "started_at": _iso(t0 / 1e9, tz) if t0 else None,
        "total_duration_ms": _round((t_end - t0) / 1e6) if t_end and t0 else None,
        "span_count": len(rows),
        "services": sorted({str(r["service_name"]) for r in rows if r["service_name"]}),
        "root": {k: roots[0][k] for k in ("service_name", "operation_name", "duration_ms")} if roots else None,
        "error_span_count": len(errors),
        "error_spans": [
            {k: r[k] for k in ("service_name", "operation_name", "duration_ms")} for r in errors[:10]
        ],
        "slowest_spans": [
            {k: r[k] for k in ("service_name", "operation_name", "duration_ms", "depth")} for r in slowest
        ],
    }
    return rows, summary


def _values(rows: list[dict[str, Any]], keys: tuple[str, ...]) -> set[str]:
    out: set[str] = set()
    for r in rows:
        for k in keys:
            v = r.get(k)
            if v not in (None, ""):
                out.add(str(v))
    return out


def _peak(rows: list[dict[str, Any]]) -> tuple[str, float] | None:
    """Time of the largest numeric value in a time-series-like result."""
    best: tuple[str, float] | None = None
    for r in rows:
        if "peak_time" in r and _num(r.get("max")) is not None:
            cand = (str(r["peak_time"]), float(r["max"]))
        else:
            t = next((r[k] for k in ("time_bucket", "time") if r.get(k) not in (None, "")), None)
            nums = [_num(v) for k, v in r.items() if k not in TIME_KEYS and not isinstance(v, bool)]
            nums = [n for n in nums if n is not None]
            if t is None or not nums:
                continue
            cand = (str(t), max(nums))
        if best is None or cand[1] > best[1]:
            best = cand
    return best


def correlate(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Shared services/hosts/trace ids and peak times across 2+ query results.

    ``results`` items: ``{"title": str, "rows": [...]}`` (rows as sent to the UI).
    """
    usable = [r for r in results if r.get("rows")]
    if len(usable) < 2:
        return {}
    out: dict[str, Any] = {}
    for name, keys in (("services", SERVICE_KEYS), ("hosts", HOST_KEYS), ("trace_ids", TRACE_KEYS)):
        sets = {r["title"]: _values(r["rows"], keys) for r in usable}
        present = {t: v for t, v in sets.items() if v}
        if len(present) < 2:
            continue
        counts: dict[str, list[str]] = {}
        for title, values in present.items():
            for v in values:
                counts.setdefault(v, []).append(title)
        shared = {v: ts for v, ts in counts.items() if len(ts) >= 2}
        if shared:
            out[f"shared_{name}"] = [
                {"value": v, "in": ts} for v, ts in sorted(shared.items(), key=lambda x: -len(x[1]))[:MAX_SHARED]
            ]
        else:
            out[f"shared_{name}"] = []
    peaks = []
    for r in usable:
        p = _peak(r["rows"])
        if p:
            peaks.append({"query": r["title"], "time": p[0], "value": _round(p[1])})
    if len(peaks) >= 2:
        out["peaks"] = peaks
    return out
