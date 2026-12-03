"""Discovery and caching of streams and field schemas.

The cache holds what the service identity can see; every read is filtered by
the caller's authorization, so fields of streams a user cannot query are never
exposed to them or to the LLM on their behalf.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

from app.security.authorization import Authorizer, Principal
from app.tools.openobserve_client import OpenObserveClient

TIMESTAMP_FIELD = "_timestamp"


@dataclass
class StreamSchema:
    name: str
    stream_type: str
    fields: dict[str, str] = field(default_factory=dict)
    # Metrics streams only: counter, gauge, histogram, summary, ... (from OpenObserve metadata).
    metric_type: str | None = None
    description: str | None = None
    unit: str | None = None

    def to_prompt(self, max_fields: int) -> dict[str, Any]:
        names = sorted(self.fields)
        if TIMESTAMP_FIELD in names:  # keep the timestamp first
            names.remove(TIMESTAMP_FIELD)
            names.insert(0, TIMESTAMP_FIELD)
        shown = names[:max_fields]
        out: dict[str, Any] = {
            "stream": self.name,
            "telemetry_type": self.stream_type,
            "fields": {n: self.fields[n] for n in shown},
        }
        if len(names) > max_fields:
            out["fields_omitted"] = len(names) - max_fields
        if self.metric_type:
            out["metric_type"] = self.metric_type
        if self.description and self.description != self.name:
            out["description"] = self.description[:200]
        if self.unit:
            out["unit"] = self.unit
        return out


class SchemaRegistry:
    def __init__(self, client: OpenObserveClient, authorizer: Authorizer, ttl_seconds: int) -> None:
        self._client = client
        self._authorizer = authorizer
        self._ttl = ttl_seconds
        self._streams: dict[tuple[str, str], tuple[float, list[str]]] = {}
        self._meta: dict[tuple[str, str, str], dict[str, str]] = {}
        self._schemas: dict[tuple[str, str, str], tuple[float, StreamSchema]] = {}
        self._lock = asyncio.Lock()

    def _fresh(self, ts: float) -> bool:
        return time.monotonic() - ts < self._ttl

    def invalidate(self) -> None:
        self._streams.clear()
        self._schemas.clear()
        self._meta.clear()

    async def _stream_names(self, org: str, stream_type: str) -> list[str]:
        key = (org, stream_type)
        cached = self._streams.get(key)
        if cached and self._fresh(cached[0]):
            return cached[1]
        streams = await self._client.list_streams(org, stream_type)
        names = sorted({str(s["name"]) for s in streams})
        for s in streams:
            meta = s.get("metrics_meta")
            if isinstance(meta, dict):
                self._meta[(org, stream_type, str(s["name"]))] = {
                    "metric_type": str(meta.get("metric_type") or "").lower() or None,
                    "description": str(meta.get("help") or "") or None,
                    "unit": str(meta.get("unit") or "") or None,
                }
        self._streams[key] = (time.monotonic(), names)
        return names

    async def authorized_streams(self, principal: Principal, org: str) -> list[tuple[str, str]]:
        """Return (stream_type, stream) pairs the principal may query in ``org``."""
        result: list[tuple[str, str]] = []
        for stream_type in sorted(self._authorizer.allowed_stream_types(principal, org)):
            for name in await self._stream_names(org, stream_type):
                if self._authorizer.can_access_stream(principal, org, stream_type, name):
                    result.append((stream_type, name))
        return result

    async def get_schema(
        self, principal: Principal, org: str, stream_type: str, stream: str
    ) -> StreamSchema:
        if not self._authorizer.can_access_stream(principal, org, stream_type, stream):
            raise PermissionError(f"Stream '{stream}' is not in your authorized scope.")
        key = (org, stream_type, stream)
        cached = self._schemas.get(key)
        if cached and self._fresh(cached[0]):
            return cached[1]
        fields = await self._client.get_schema(org, stream_type, stream)
        if (org, stream_type) not in self._streams:
            await self._stream_names(org, stream_type)  # loads metric metadata
        meta = self._meta.get(key, {})
        schema = StreamSchema(
            stream, stream_type, {f["name"]: f["type"] for f in fields},
            metric_type=meta.get("metric_type"), description=meta.get("description"), unit=meta.get("unit"),
        )
        self._schemas[key] = (time.monotonic(), schema)
        return schema
