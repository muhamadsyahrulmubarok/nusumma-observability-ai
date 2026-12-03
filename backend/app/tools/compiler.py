"""Deterministic compilation of a validated QueryPlan into OpenObserve SQL.

Every field referenced by the plan must exist in the discovered schema; every
identifier is quoted and every literal escaped, so the LLM cannot inject SQL
through field names or filter values. The result is still passed through the
QueryGuard as defense in depth.

SQL functions used (OpenObserve / DataFusion; verify for the deployed release):
``histogram(_timestamp, '<interval>')``, ``approx_percentile_cont(col, p)``,
``count(DISTINCT col)``.
"""

from __future__ import annotations

import math
import re
from typing import Any

from app.schemas.plan import Metric, QueryPlan
from app.tools.schema_discovery import TIMESTAMP_FIELD, StreamSchema


class PlanValidationError(ValueError):
    """The plan references something that does not exist or is not allowed."""


_ALIAS = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
_INTERVAL = re.compile(r"^(\d{1,4})\s*(second|minute|hour|day)s?$")
TIME_BUCKET_ALIAS = "time_bucket"
MAX_IN_VALUES = 100
MAX_FILTERS = 20


def quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def quote_literal(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise PlanValidationError("Non-finite numbers are not allowed in filters.")
        return repr(value)
    if isinstance(value, str):
        if "\x00" in value:
            raise PlanValidationError("Invalid character in filter value.")
        return "'" + value.replace("'", "''") + "'"
    raise PlanValidationError(f"Unsupported filter value type: {type(value).__name__}")


def _metric_alias(m: Metric) -> str:
    if m.alias:
        if not _ALIAS.match(m.alias):
            raise PlanValidationError(f"Invalid metric alias '{m.alias}'.")
        return m.alias
    if m.function == "count" and not m.field:
        return "count"
    field = re.sub(r"[^A-Za-z0-9_]", "_", m.field or "value")
    if m.function == "percentile":
        pct = (m.percentile or 0.95) * 100
        return f"p{pct:g}_{field}".replace(".", "_")
    return f"{m.function}_{field}"


class PlanCompiler:
    def __init__(self, default_limit: int, max_limit: int) -> None:
        self._default_limit = default_limit
        self._max_limit = max_limit

    def compile(self, plan: QueryPlan, schema: StreamSchema) -> tuple[str, int, dict[str, Any]]:
        """Return ``(sql, limit, visualization_hint)``."""
        fields = schema.fields

        def need(name: str, role: str) -> str:
            if name not in fields:
                raise PlanValidationError(
                    f"Field '{name}' ({role}) does not exist in stream '{schema.name}'."
                )
            return quote_ident(name)

        if len(plan.filters) > MAX_FILTERS:
            raise PlanValidationError("Too many filters.")

        select: list[str] = []
        group_by: list[str] = []
        aliases: set[str] = set()
        aggregated = bool(plan.metrics)

        if plan.time_bucket and not aggregated:
            raise PlanValidationError("time_bucket requires at least one metric.")
        if plan.dimensions and not aggregated:
            raise PlanValidationError("dimensions require at least one metric.")

        if aggregated:
            for d in plan.dimensions:
                select.append(need(d, "dimension"))
                group_by.append(quote_ident(d))
            if plan.time_bucket:
                m = _INTERVAL.match(plan.time_bucket.interval.strip().lower())
                if not m:
                    raise PlanValidationError(
                        f"Invalid time bucket interval '{plan.time_bucket.interval}'."
                    )
                interval = f"{int(m.group(1))} {m.group(2)}"
                select.append(
                    f"histogram({quote_ident(TIMESTAMP_FIELD)}, {quote_literal(interval)}) "
                    f"AS {quote_ident(TIME_BUCKET_ALIAS)}"
                )
                group_by.append(quote_ident(TIME_BUCKET_ALIAS))
                aliases.add(TIME_BUCKET_ALIAS)
            for metric in plan.metrics:
                alias = _metric_alias(metric)
                if alias in aliases or alias in plan.dimensions:
                    raise PlanValidationError(f"Duplicate column alias '{alias}'.")
                aliases.add(alias)
                select.append(f"{self._metric_expr(metric, need)} AS {quote_ident(alias)}")
        else:
            if plan.select_fields:
                for f in plan.select_fields[:50]:
                    select.append(need(f, "select field"))
            else:
                select.append("*")

        where = [self._filter_expr(f.field, f.op, f.value, need) for f in plan.filters]

        order: list[str] = []
        for s in plan.sort:
            if s.field in aliases or (aggregated and s.field in plan.dimensions):
                ref = quote_ident(s.field)
            elif not aggregated:
                ref = need(s.field, "sort")
            else:
                raise PlanValidationError(
                    f"Sort field '{s.field}' must be a dimension or metric alias in an aggregate query."
                )
            order.append(f"{ref} {s.direction.upper()}")
        if not order:
            if plan.time_bucket:
                order.append(f"{quote_ident(TIME_BUCKET_ALIAS)} ASC")
            elif not aggregated and TIMESTAMP_FIELD in fields:
                order.append(f"{quote_ident(TIMESTAMP_FIELD)} DESC")

        limit = plan.limit or self._default_limit
        limit = max(1, min(int(limit), self._max_limit))

        sql = f"SELECT {', '.join(select)} FROM {quote_ident(schema.name)}"
        if where:
            sql += " WHERE " + " AND ".join(where)
        if group_by:
            sql += " GROUP BY " + ", ".join(group_by)
        if order:
            sql += " ORDER BY " + ", ".join(order)
        sql += f" LIMIT {limit}"

        return sql, limit, self._visualization(plan)

    @staticmethod
    def _metric_expr(m: Metric, need) -> str:
        if m.function == "count":
            return f"count({need(m.field, 'metric')})" if m.field else "count(*)"
        if not m.field:
            raise PlanValidationError(f"Metric '{m.function}' requires a field.")
        col = need(m.field, "metric")
        if m.function == "count_distinct":
            return f"count(DISTINCT {col})"
        if m.function == "percentile":
            p = m.percentile if m.percentile is not None else 0.95
            return f"approx_percentile_cont({col}, {p!r})"
        return f"{m.function}({col})"

    @staticmethod
    def _filter_expr(field: str, op: str, value: Any, need) -> str:
        col = need(field, "filter")
        if op == "is_null":
            return f"{col} IS NULL"
        if op == "not_null":
            return f"{col} IS NOT NULL"
        if op in ("in", "not_in"):
            if not isinstance(value, list) or not value or len(value) > MAX_IN_VALUES:
                raise PlanValidationError(
                    f"'{op}' filter on '{field}' needs a list of 1–{MAX_IN_VALUES} values."
                )
            values = ", ".join(quote_literal(v) for v in value)
            return f"{col} {'IN' if op == 'in' else 'NOT IN'} ({values})"
        if isinstance(value, (list, dict)) or value is None:
            raise PlanValidationError(f"Filter '{op}' on '{field}' needs a single value.")
        if op == "contains":
            return f"{col} LIKE {quote_literal('%' + str(value) + '%')}"
        sym = {"eq": "=", "neq": "!=", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[op]
        return f"{col} {sym} {quote_literal(value)}"

    @staticmethod
    def _visualization(plan: QueryPlan) -> dict[str, Any]:
        if not plan.metrics:
            return {"type": "table"}
        y = _metric_alias(plan.metrics[0])
        if plan.time_bucket:
            return {
                "type": "line",
                "x": TIME_BUCKET_ALIAS,
                "y": y,
                "series": plan.dimensions[0] if plan.dimensions else None,
            }
        if plan.dimensions:
            return {"type": "bar", "x": plan.dimensions[0], "y": y}
        return {"type": "stat", "y": y}
