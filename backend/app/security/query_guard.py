"""Parser-based validation of SQL before it reaches OpenObserve.

Generated (and user-supplied) SQL is untrusted. The guard:

* parses with a dialect-aware parser (sqlglot) instead of keyword matching;
* accepts exactly one plain ``SELECT`` statement;
* rejects DML/DDL, set operations, CTEs, ``SELECT INTO`` and table functions;
* only allows tables that are in the caller's authorized stream allowlist,
  without schema/catalog qualifiers;
* injects or clamps ``LIMIT``.

The time range is not part of the SQL: it is always passed to the
OpenObserve search API as ``start_time``/``end_time`` by the execution layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError, TokenError

from app.config import QuerySettings


class QueryRejected(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class GuardResult:
    sql: str
    tables: list[str]
    limit: int
    notes: list[str] = field(default_factory=list)


def _forbidden_types() -> tuple[type, ...]:
    names = [
        "Insert", "Update", "Delete", "Merge", "Drop", "Create", "Alter", "AlterTable",
        "TruncateTable", "Command", "Into", "Copy", "Set", "Use", "Grant", "Revoke",
        "Pragma", "Transaction", "Commit", "Rollback", "LoadData", "Kill", "Describe",
        "With", "CTE", "SetOperation", "Union", "Except", "Intersect", "Lateral",
    ]
    return tuple(getattr(exp, n) for n in names if hasattr(exp, n))


_FORBIDDEN = _forbidden_types()

# Functions that read files/URLs or otherwise escape the stream allowlist in
# common SQL engines. OpenObserve/DataFusion should not expose them through the
# search API, but they are rejected defensively.
_FORBIDDEN_FUNCTIONS = {
    "read_csv", "read_parquet", "read_json", "read_csv_auto", "read_ndjson", "read_text",
    "pg_read_file", "pg_sleep", "sleep", "load_file", "url", "file", "s3", "lo_import",
}


class QueryGuard:
    def __init__(self, settings: QuerySettings) -> None:
        self._s = settings

    def validate(self, sql: str, allowed_streams: set[str]) -> GuardResult:
        if not sql or not sql.strip():
            raise QueryRejected("Empty query.")
        if len(sql) > self._s.max_sql_length:
            raise QueryRejected("Query is too long.")

        try:
            statements = [s for s in sqlglot.parse(sql, read=self._s.sql_dialect) if s is not None]
        except (ParseError, TokenError) as e:
            raise QueryRejected(f"Query could not be parsed: {str(e).splitlines()[0][:200]}") from e

        if len(statements) != 1:
            raise QueryRejected("Exactly one statement is allowed.")
        stmt = statements[0]
        if not isinstance(stmt, exp.Select):
            raise QueryRejected("Only read-only SELECT queries are allowed.")

        for node in stmt.walk():
            if isinstance(node, _FORBIDDEN):
                raise QueryRejected(
                    f"Statement element '{type(node).__name__}' is not allowed."
                )
            if isinstance(node, (exp.Anonymous, exp.Func)):
                name = (node.name if isinstance(node, exp.Anonymous) else node.sql_name()).lower()
                if name in _FORBIDDEN_FUNCTIONS:
                    raise QueryRejected(f"Function '{name}' is not allowed.")

        tables: list[str] = []
        for table in stmt.find_all(exp.Table):
            if table.args.get("db") or table.args.get("catalog"):
                raise QueryRejected("Schema- or catalog-qualified tables are not allowed.")
            if not isinstance(table.this, exp.Identifier):
                raise QueryRejected("Table functions are not allowed.")
            name = table.name
            if name not in allowed_streams:
                raise QueryRejected(f"Stream '{name}' is not in your authorized scope.")
            tables.append(name)
        if not tables:
            raise QueryRejected("Query must read from an authorized stream.")

        notes: list[str] = []
        limit_node = stmt.args.get("limit")
        if limit_node is None:
            limit = self._s.default_limit
            stmt = stmt.limit(limit)
            notes.append(f"LIMIT {limit} was added.")
        else:
            value = limit_node.args.get("expression")
            if not (isinstance(value, exp.Literal) and value.is_int):
                raise QueryRejected("LIMIT must be a literal integer.")
            limit = int(value.this)
            if limit <= 0:
                raise QueryRejected("LIMIT must be positive.")
            if limit > self._s.max_limit:
                limit = self._s.max_limit
                stmt = stmt.limit(limit)
                notes.append(f"LIMIT was reduced to the maximum of {limit}.")
        if stmt.args.get("offset") is not None:
            offset = stmt.args["offset"].args.get("expression")
            if not (isinstance(offset, exp.Literal) and offset.is_int):
                raise QueryRejected("OFFSET must be a literal integer.")

        return GuardResult(
            sql=stmt.sql(dialect=self._s.sql_dialect, comments=False),
            tables=sorted(set(tables)),
            limit=limit,
            notes=notes,
        )
