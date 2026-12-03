"""Structured PromQL: deterministic compilation plus a parser-based guard.

As with SQL, the LLM never writes PromQL on the main path. It fills a
``PromQLSpec``; this module checks every label against the metric's discovered
schema, escapes every value and builds the expression. The result is then
parsed again (``promql-parser``, the GreptimeDB PromQL parser) and every
selector is checked against the caller's authorized metric streams, so the
guard also protects PromQL that did not come from the compiler.

In OpenObserve every metric is its own ``metrics`` stream named after the
metric, so a PromQL metric name is a stream name for authorization.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import timedelta

import promql_parser as pp

from app.config import QuerySettings
from app.schemas.plan import PromQLSpec, QueryPlan
from app.security.query_guard import QueryRejected
from app.tools.compiler import PlanValidationError
from app.tools.schema_discovery import StreamSchema

_METRIC_NAME = re.compile(r"^[A-Za-z_:][A-Za-z0-9_:]*$")
_LABEL_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DURATION = re.compile(r"^(\d{1,5})(s|m|h|d)$")
_DURATION_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
# Storage columns of an OpenObserve metrics stream that are not PromQL labels.
_NON_LABEL_COLUMNS = {"_timestamp", "value", "__hash__", "__type__", "__name__", "exemplars"}
MAX_MATCHERS = 20
MAX_REGEX_LENGTH = 200
MAX_TOPK = 50
MAX_SELECTORS = 10
_STEPS = [15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400]


def parse_duration(value: str) -> int:
    m = _DURATION.match(value.strip().lower())
    if not m:
        raise PlanValidationError(f"Invalid PromQL window '{value}'. Use e.g. 30s, 5m, 1h, 1d.")
    return int(m.group(1)) * _DURATION_SECONDS[m.group(2)]


def quote_promql_string(value: str) -> str:
    if "\x00" in value or "\n" in value:
        raise PlanValidationError("Invalid character in a label value.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def labels_of(schema: StreamSchema) -> set[str]:
    return {f for f in schema.fields if f not in _NON_LABEL_COLUMNS}


def choose_step(span_seconds: int, max_points: int) -> int:
    """Smallest 'nice' step that keeps a range query within ``max_points`` per series."""
    target = max(1, math.ceil(span_seconds / max(1, max_points)))
    for step in _STEPS:
        if step >= target:
            return step
    return target


class PromQLCompiler:
    def __init__(self, settings: QuerySettings) -> None:
        self._s = settings

    def compile(self, plan: QueryPlan, schema: StreamSchema) -> str:
        spec = plan.promql or PromQLSpec()
        metric = schema.name
        labels = labels_of(schema)

        def need_label(name: str, role: str) -> str:
            if name == "le" and metric.endswith("_bucket"):
                return name
            if name not in labels or not _LABEL_NAME.match(name):
                raise PlanValidationError(
                    f"Label '{name}' ({role}) does not exist on metric '{metric}'. "
                    f"Known labels: {', '.join(sorted(labels)[:30]) or 'none'}."
                )
            return name

        if len(spec.matchers) > MAX_MATCHERS:
            raise PlanValidationError("Too many label matchers.")
        parts: list[str] = []
        for m in spec.matchers:
            label = need_label(m.label, "matcher")
            if m.op in ("regex", "not_regex"):
                if len(m.value) > MAX_REGEX_LENGTH:
                    raise PlanValidationError("Label regex is too long.")
                try:
                    re.compile(m.value)
                except re.error as e:
                    raise PlanValidationError(f"Invalid label regex '{m.value}': {e}") from e
            op = {"eq": "=", "neq": "!=", "regex": "=~", "not_regex": "!~"}[m.op]
            parts.append(f"{label}{op}{quote_promql_string(m.value)}")

        if _METRIC_NAME.match(metric):
            selector = metric + ("{" + ",".join(parts) + "}" if parts else "")
        else:
            selector = "{" + ",".join([f"__name__={quote_promql_string(metric)}", *parts]) + "}"

        function = spec.function
        quantile = spec.quantile
        if quantile is not None:
            if not metric.endswith("_bucket"):
                raise PlanValidationError(
                    "quantile (histogram_quantile) needs a *_bucket histogram metric."
                )
            if function == "none":
                function = "rate"

        if function != "none":
            window = parse_duration(spec.window or "5m")
            if window > self._s.max_time_range_hours * 3600:
                raise PlanValidationError("PromQL window exceeds the maximum time range.")
            expr = f"{function}({selector}[{spec.window or '5m'}])"
        else:
            if spec.window:
                raise PlanValidationError("window requires a range function such as rate.")
            expr = selector

        by = [need_label(b, "group by") for b in spec.by]
        aggregation = spec.aggregation
        if quantile is not None:
            group = ["le", *[b for b in by if b != "le"]]
            expr = f"histogram_quantile({quantile!r}, sum by ({', '.join(group)}) ({expr}))"
        elif aggregation != "none":
            clause = f" by ({', '.join(by)})" if by else ""
            expr = f"{aggregation}{clause} ({expr})"
        elif by:
            raise PlanValidationError("'by' requires an aggregation (sum, avg, max, min or count).")

        if spec.topk is not None:
            if not 1 <= spec.topk <= MAX_TOPK:
                raise PlanValidationError(f"topk must be between 1 and {MAX_TOPK}.")
            expr = f"topk({spec.topk}, {expr})"
        return expr


@dataclass
class PromGuardResult:
    query: str
    metrics: list[str]
    notes: list[str] = field(default_factory=list)


class PromQLGuard:
    def __init__(self, settings: QuerySettings) -> None:
        self._s = settings

    def validate(self, query: str, allowed_metrics: set[str]) -> PromGuardResult:
        if not query or not query.strip():
            raise QueryRejected("Empty PromQL query.")
        if len(query) > self._s.max_promql_length:
            raise QueryRejected("PromQL query is too long.")
        try:
            root = pp.parse(query)
        except Exception as e:  # noqa: BLE001 - the parser raises plain exceptions
            raise QueryRejected(f"PromQL could not be parsed: {str(e).splitlines()[0][:200]}") from e

        max_range = timedelta(hours=self._s.max_time_range_hours)
        metrics: list[str] = []
        selectors = 0

        def check_range(value: timedelta | None, what: str) -> None:
            if value is not None and value > max_range:
                raise QueryRejected(f"PromQL {what} exceeds the maximum time range.")

        def selector(v: pp.VectorSelector) -> None:
            nonlocal selectors
            selectors += 1
            if selectors > MAX_SELECTORS:
                raise QueryRejected("Too many metric selectors in one PromQL query.")
            if v.at is not None:
                raise QueryRejected("The PromQL @ modifier is not allowed; the time range is fixed.")
            name = v.name
            for m in list(v.matchers.matchers) + [x for group in v.matchers.or_matchers for x in group]:
                if m.name == "__name__":
                    if m.op != pp.MatchOp.Equal:
                        raise QueryRejected("Metric names must be matched exactly.")
                    if name is not None and name != m.value:
                        raise QueryRejected("Conflicting metric names in one selector.")
                    name = m.value
            if v.matchers.or_matchers:
                raise QueryRejected("PromQL 'or' matchers are not allowed.")
            if not name:
                raise QueryRejected("Every PromQL selector must name one metric.")
            if name not in allowed_metrics:
                raise QueryRejected(f"Metric '{name}' is not in your authorized scope.")
            offset = v.offset
            if offset is not None:
                check_range(abs(offset) if isinstance(offset, timedelta) else None, "offset")
            metrics.append(name)

        def walk(node: object) -> None:
            if isinstance(node, pp.VectorSelector):
                selector(node)
            elif isinstance(node, pp.MatrixSelector):
                check_range(node.range, "range window")
                selector(node.vector_selector)
            elif isinstance(node, pp.SubqueryExpr):
                check_range(node.range, "subquery range")
                if isinstance(node.offset, timedelta):
                    check_range(abs(node.offset), "offset")
                if node.at is not None:
                    raise QueryRejected("The PromQL @ modifier is not allowed; the time range is fixed.")
                walk(node.expr)
            elif isinstance(node, pp.AggregateExpr):
                walk(node.expr)
                if node.param is not None:
                    walk(node.param)
            elif isinstance(node, pp.Call):
                for arg in node.args:
                    walk(arg)
            elif isinstance(node, pp.BinaryExpr):
                walk(node.lhs)
                walk(node.rhs)
            elif isinstance(node, (pp.ParenExpr, pp.UnaryExpr)):
                walk(node.expr)
            elif isinstance(node, (pp.NumberLiteral, pp.StringLiteral)):
                return
            else:
                raise QueryRejected(f"PromQL element '{type(node).__name__}' is not allowed.")

        walk(root)
        if not metrics:
            raise QueryRejected("PromQL must read at least one authorized metric.")
        return PromGuardResult(query=query.strip(), metrics=sorted(set(metrics)))
