"""Audit trail of security-relevant actions (architecture §10.4).

Stores metadata only: query hashes, stream names, counts and policy
decisions — never raw telemetry rows.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from app.storage.db import Database

log = logging.getLogger("nusumma.audit")


def sha256(text: str | None) -> str | None:
    return hashlib.sha256(text.encode("utf-8")).hexdigest() if text else None


@dataclass
class AuditEvent:
    user_id: str
    action: str
    status: str = "started"
    organization: str | None = None
    provider: str | None = None
    model: str | None = None
    question: str | None = None
    query_type: str | None = None
    query: str | None = None  # hashed before storage
    streams: list[str] = field(default_factory=list)
    duration_ms: int | None = None
    rows_returned: int | None = None
    policy: dict[str, Any] = field(default_factory=dict)
    detail: str | None = None


class AuditStore:
    def __init__(self, db: Database, store_question_text: bool) -> None:
        self._db = db
        self._store_question = store_question_text

    def record(self, e: AuditEvent) -> str:
        eid = str(uuid.uuid4())
        ts = datetime.now(timezone.utc).isoformat()
        self._db.execute(
            "INSERT INTO audit_events (id, ts, user_id, organization, action, provider, model,"
            " question, question_sha256, query_type, query_sha256, streams, status, duration_ms,"
            " rows_returned, policy, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                eid, ts, e.user_id, e.organization, e.action, e.provider, e.model,
                e.question if self._store_question else None, sha256(e.question),
                e.query_type, sha256(e.query), json.dumps(e.streams), e.status,
                e.duration_ms, e.rows_returned, json.dumps(e.policy, default=str),
                (e.detail or "")[:1000] or None,
            ),
        )
        # Also emit a structured log line so OpenObserve can ingest the AI service's own audit trail.
        payload = asdict(e)
        payload.pop("query", None)
        if not self._store_question:
            payload.pop("question", None)
        payload.update({"audit_id": eid, "ts": ts, "query_sha256": sha256(e.query)})
        log.info(json.dumps(payload, default=str))
        return eid

    def list(self, limit: int = 100, user_id: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM audit_events"
        params: list[Any] = []
        if user_id:
            sql += " WHERE user_id = ?"
            params.append(user_id)
        sql += " ORDER BY ts DESC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self._db.query(sql, params)]

    def purge_older_than(self, days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        return self._db.execute("DELETE FROM audit_events WHERE ts < ?", (cutoff,))
