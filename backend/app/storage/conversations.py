"""Conversation history, owner-scoped."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from app.storage.db import Database


class ConversationNotFound(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ConversationStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def get_or_create(
        self, conversation_id: str | None, user_id: str, organization: str, title: str
    ) -> str:
        if conversation_id:
            rows = self._db.query(
                "SELECT organization FROM conversations WHERE id = ? AND user_id = ?",
                (conversation_id, user_id),
            )
            # Same response for "missing" and "not yours": no existence oracle.
            if not rows:
                raise ConversationNotFound(conversation_id)
            if rows[0]["organization"] != organization:
                raise ConversationNotFound(conversation_id)
            return conversation_id
        cid = str(uuid.uuid4())
        now = _now()
        self._db.execute(
            "INSERT INTO conversations (id, user_id, organization, title, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (cid, user_id, organization, title[:120] or "Conversation", now, now),
        )
        return cid

    def add_message(self, conversation_id: str, role: str, content: dict[str, Any]) -> str:
        mid = str(uuid.uuid4())
        now = _now()
        self._db.execute(
            "INSERT INTO messages (id, conversation_id, role, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (mid, conversation_id, role, json.dumps(content, default=str), now),
        )
        self._db.execute("UPDATE conversations SET updated_at = ? WHERE id = ?", (now, conversation_id))
        return mid

    def recent_turns(self, conversation_id: str, limit_messages: int) -> list[dict[str, Any]]:
        rows = self._db.query(
            "SELECT role, content FROM messages WHERE conversation_id = ?"
            " ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (conversation_id, limit_messages),
        )
        return [{"role": r["role"], **json.loads(r["content"])} for r in reversed(rows)]

    def list(self, user_id: str, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._db.query(
            "SELECT id, organization, title, created_at, updated_at FROM conversations"
            " WHERE user_id = ? ORDER BY updated_at DESC LIMIT ?",
            (user_id, limit),
        )
        return [dict(r) for r in rows]

    def get(self, conversation_id: str, user_id: str) -> dict[str, Any]:
        rows = self._db.query(
            "SELECT id, organization, title, created_at, updated_at FROM conversations"
            " WHERE id = ? AND user_id = ?",
            (conversation_id, user_id),
        )
        if not rows:
            raise ConversationNotFound(conversation_id)
        msgs = self._db.query(
            "SELECT id, role, content, created_at FROM messages WHERE conversation_id = ?"
            " ORDER BY created_at, rowid",
            (conversation_id,),
        )
        conv = dict(rows[0])
        conv["messages"] = [
            {"id": m["id"], "role": m["role"], "created_at": m["created_at"], **json.loads(m["content"])}
            for m in msgs
        ]
        return conv

    def delete(self, conversation_id: str, user_id: str) -> None:
        if not self._db.execute(
            "DELETE FROM conversations WHERE id = ? AND user_id = ?", (conversation_id, user_id)
        ):
            raise ConversationNotFound(conversation_id)

    def purge_older_than(self, days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        return self._db.execute("DELETE FROM conversations WHERE updated_at < ?", (cutoff,))
