"""Small key/value stores: runtime settings and short-lived query previews."""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from app.storage.db import Database


class SettingsStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def get(self, key: str) -> str | None:
        rows = self._db.query("SELECT value FROM settings WHERE key = ?", (key,))
        return rows[0]["value"] if rows else None

    def set(self, key: str, value: str, updated_by: str | None = None) -> None:
        self._db.execute(
            "INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value,"
            " updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            (key, value, updated_by, datetime.now(timezone.utc).isoformat()),
        )


class PreviewStore:
    """Validated queries awaiting execution, bound to the user who previewed them."""

    def __init__(self, db: Database, ttl_seconds: int) -> None:
        self._db = db
        self._ttl = ttl_seconds

    def put(self, user_id: str, payload: dict[str, Any]) -> str:
        qid = str(uuid.uuid4())
        self._db.execute("DELETE FROM query_previews WHERE expires_at < ?", (time.time(),))
        self._db.execute(
            "INSERT INTO query_previews (id, user_id, payload, expires_at) VALUES (?, ?, ?, ?)",
            (qid, user_id, json.dumps(payload), time.time() + self._ttl),
        )
        return qid

    def get(self, query_id: str, user_id: str) -> dict[str, Any] | None:
        rows = self._db.query(
            "SELECT payload FROM query_previews WHERE id = ? AND user_id = ? AND expires_at >= ?",
            (query_id, user_id, time.time()),
        )
        return json.loads(rows[0]["payload"]) if rows else None
