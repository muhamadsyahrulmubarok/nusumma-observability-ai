"""Incidents found by the monitor or reported by OpenObserve alerts.

Stores the detected signal, the AI root-cause report and small redacted
evidence tables. Raw query rows are never stored.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from app.storage.db import Database

_JSON_COLUMNS = ("signal", "rca", "evidence", "streams_used")
SEVERITY_RANK = {"warning": 1, "critical": 2}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row(r: Any) -> dict[str, Any]:
    d = dict(r)
    for col in _JSON_COLUMNS:
        if d.get(col):
            d[col] = json.loads(d[col])
    d["streams_used"] = d.get("streams_used") or []
    return d


class IncidentStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def create(
        self,
        *,
        organization: str,
        key: str,
        source: str,
        kind: str,
        severity: str,
        title: str,
        signal: dict[str, Any],
        stream_type: str | None = None,
        stream: str | None = None,
        service: str | None = None,
    ) -> dict[str, Any]:
        iid = str(uuid.uuid4())
        now = _now()
        streams_used = [[stream_type, stream]] if stream_type and stream else []
        self._db.execute(
            "INSERT INTO incidents (id, organization, key, source, kind, status, severity, title,"
            " stream_type, stream, service, signal, first_seen, last_seen, streams_used)"
            " VALUES (?,?,?,?,?,'open',?,?,?,?,?,?,?,?,?)",
            (iid, organization, key, source, kind, severity, title[:300], stream_type, stream,
             service, json.dumps(signal, default=str), now, now, json.dumps(streams_used)),
        )
        return self.get(iid)  # type: ignore[return-value]

    def get(self, iid: str) -> dict[str, Any] | None:
        rows = self._db.query("SELECT * FROM incidents WHERE id = ?", (iid,))
        return _row(rows[0]) if rows else None

    def open_by_key(self, org: str, key: str) -> dict[str, Any] | None:
        rows = self._db.query(
            "SELECT * FROM incidents WHERE organization = ? AND key = ? AND status = 'open'"
            " ORDER BY first_seen DESC LIMIT 1",
            (org, key),
        )
        return _row(rows[0]) if rows else None

    def recently_resolved(self, org: str, key: str, minutes: int) -> dict[str, Any] | None:
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
        rows = self._db.query(
            "SELECT * FROM incidents WHERE organization = ? AND key = ? AND status = 'resolved'"
            " AND resolved_at >= ? ORDER BY resolved_at DESC LIMIT 1",
            (org, key, cutoff),
        )
        return _row(rows[0]) if rows else None

    def list_open(self, org: str, source: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM incidents WHERE organization = ? AND status = 'open'"
        params: list[Any] = [org]
        if source:
            sql += " AND source = ?"
            params.append(source)
        return [_row(r) for r in self._db.query(sql, params)]

    def list(
        self,
        organizations: list[str],
        status: str | None = None,
        limit: int = 50,
        since: str | None = None,
    ) -> list[dict[str, Any]]:
        if not organizations:
            return []
        marks = ",".join("?" for _ in organizations)
        sql = f"SELECT * FROM incidents WHERE organization IN ({marks})"
        params: list[Any] = list(organizations)
        if status:
            sql += " AND status = ?"
            params.append(status)
        if since:
            sql += " AND last_seen >= ?"
            params.append(since)
        sql += " ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END, last_seen DESC LIMIT ?"
        params.append(limit)
        return [_row(r) for r in self._db.query(sql, params)]

    def touch(self, iid: str, signal: dict[str, Any], severity: str | None = None) -> None:
        sql = ("UPDATE incidents SET last_seen = ?, occurrences = occurrences + 1, quiet_checks = 0,"
               " signal = ?")
        params: list[Any] = [_now(), json.dumps(signal, default=str)]
        if severity:
            sql += ", severity = ?"
            params.append(severity)
        self._db.execute(sql + " WHERE id = ?", (*params, iid))

    def reopen(self, iid: str, signal: dict[str, Any]) -> None:
        self._db.execute(
            "UPDATE incidents SET status = 'open', resolved_at = NULL, resolved_by = NULL,"
            " quiet_checks = 0, last_seen = ?, occurrences = occurrences + 1, signal = ? WHERE id = ?",
            (_now(), json.dumps(signal, default=str), iid),
        )

    def quiet(self, iid: str) -> int:
        self._db.execute("UPDATE incidents SET quiet_checks = quiet_checks + 1 WHERE id = ?", (iid,))
        rows = self._db.query("SELECT quiet_checks FROM incidents WHERE id = ?", (iid,))
        return int(rows[0]["quiet_checks"]) if rows else 0

    def resolve(self, iid: str, by: str) -> bool:
        return self._db.execute(
            "UPDATE incidents SET status = 'resolved', resolved_at = ?, resolved_by = ?"
            " WHERE id = ? AND status = 'open'",
            (_now(), by, iid),
        ) > 0

    def set_rca(
        self,
        iid: str,
        status: str,
        rca: dict[str, Any] | None = None,
        error: str | None = None,
        evidence: list[dict[str, Any]] | None = None,
        streams_used: list[list[str]] | None = None,
    ) -> None:
        sets = ["rca_status = ?", "rca_error = ?"]
        params: list[Any] = [status, (error or "")[:500] or None]
        if rca is not None:
            sets.append("rca = ?")
            params.append(json.dumps(rca, default=str))
        if evidence is not None:
            sets.append("evidence = ?")
            params.append(json.dumps(evidence, default=str))
        if streams_used is not None:
            sets.append("streams_used = ?")
            params.append(json.dumps(streams_used))
        self._db.execute(f"UPDATE incidents SET {', '.join(sets)} WHERE id = ?", (*params, iid))

    def mark_notified(self, iid: str) -> None:
        self._db.execute("UPDATE incidents SET notified_at = ? WHERE id = ?", (_now(), iid))

    def counts_since(self, orgs: list[str], since: str) -> dict[str, int]:
        if not orgs:
            return {"total": 0, "critical": 0, "open": 0}
        marks = ",".join("?" for _ in orgs)
        rows = self._db.query(
            f"SELECT count(*) AS total,"
            f" sum(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical,"
            f" sum(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open"
            f" FROM incidents WHERE organization IN ({marks}) AND last_seen >= ?",
            (*orgs, since),
        )
        r = rows[0]
        return {"total": int(r["total"] or 0), "critical": int(r["critical"] or 0), "open": int(r["open"] or 0)}

    def purge_older_than(self, days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        return self._db.execute(
            "DELETE FROM incidents WHERE status = 'resolved' AND last_seen < ?", (cutoff,)
        )
