"""Thin, organization-aware client for the OpenObserve HTTP API.

All calls use the dedicated service identity. User-level authorization is
enforced by the backend *before* any call is made.

Endpoints used (verify against the deployed OpenObserve release):

* ``GET  /healthz``
* ``GET  /api/{org}/streams?type={logs|metrics|traces}``
* ``GET  /api/{org}/streams/{stream}/schema?type=...``
* ``POST /api/{org}/_search?type=...`` with
  ``{"query": {"sql", "start_time", "end_time", "from", "size"}}``
  (timestamps in microseconds)
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from app.config import OpenObserveSettings


class OpenObserveError(Exception):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class OpenObserveAuthError(Exception):
    """A user's OpenObserve session was rejected or could not be resolved to a user."""


@dataclass(frozen=True)
class UserSession:
    email: str
    organizations: tuple[str, ...]


@dataclass
class SearchResult:
    hits: list[dict[str, Any]]
    total: int
    took_ms: int
    duration_ms: int
    scan_size: Any = None


@dataclass
class PromResult:
    result_type: str  # "matrix" (range), "vector" (instant), "scalar" or "string"
    result: list[Any]
    duration_ms: int


def _seg(value: str) -> str:
    return quote(value, safe="")


class OpenObserveClient:
    def __init__(
        self,
        settings: OpenObserveSettings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        auth = httpx.BasicAuth(settings.username, settings.password) if settings.username else None
        self._client = httpx.AsyncClient(
            base_url=settings.base_url.rstrip("/"),
            auth=auth,
            timeout=settings.timeout_seconds,
            verify=settings.verify_tls,
            transport=transport,
            headers={"User-Agent": "observability-ai/0.1"},
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _send(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        try:
            resp = await self._client.request(method, url, **kwargs)
        except httpx.TimeoutException as e:
            raise OpenObserveError("OpenObserve request timed out.") from e
        except httpx.HTTPError as e:
            raise OpenObserveError(f"OpenObserve is unreachable: {type(e).__name__}") from e
        finally:
            # Never keep cookies from responses: a user's session must not leak into service calls.
            self._client.cookies.clear()
        return resp

    async def _request(self, method: str, url: str, **kwargs: Any) -> Any:
        resp = await self._send(method, url, **kwargs)
        if resp.status_code >= 400:
            raise OpenObserveError(self._error_message(resp), resp.status_code)
        try:
            return resp.json()
        except ValueError as e:
            raise OpenObserveError("OpenObserve returned a non-JSON response.") from e

    @staticmethod
    def _error_message(resp: httpx.Response) -> str:
        detail = ""
        try:
            body = resp.json()
            if isinstance(body, dict):
                detail = str(body.get("message") or body.get("error") or "")
        except ValueError:
            detail = resp.text
        detail = " ".join(detail.split())[:300]
        if resp.status_code in (401, 403):
            return f"OpenObserve denied the service identity (HTTP {resp.status_code})."
        return f"OpenObserve error (HTTP {resp.status_code}){': ' + detail if detail else ''}"

    async def health(self) -> bool:
        try:
            resp = await self._client.get("/healthz")
            return resp.status_code == 200
        except httpx.HTTPError:
            return False

    async def whoami(self, cookie_header: str | None, authorization: str | None) -> UserSession:
        """Verify a user's own OpenObserve session; return their email and organizations."""
        headers = {}
        if cookie_header:
            headers["Cookie"] = cookie_header
        if authorization:
            headers["Authorization"] = authorization
        if not headers:
            raise OpenObserveAuthError("No OpenObserve session.")
        resp = await self._send("GET", "/api/organizations", headers=headers, auth=None)
        if resp.status_code in (401, 403):
            raise OpenObserveAuthError("OpenObserve session is not valid.")
        if resp.status_code >= 400:
            raise OpenObserveError(self._error_message(resp), resp.status_code)
        try:
            data = resp.json().get("data", [])
        except (ValueError, AttributeError) as e:
            raise OpenObserveError("Unexpected organizations response.") from e
        orgs = [o for o in data if isinstance(o, dict) and o.get("identifier")]
        emails = {
            str(o.get("user_email") or (o.get("UserObj") or {}).get("email") or "").strip().lower()
            for o in orgs
        } - {""}
        if len(emails) != 1:
            raise OpenObserveAuthError("Could not determine the OpenObserve user.")
        return UserSession(email=emails.pop(), organizations=tuple(sorted({o["identifier"] for o in orgs})))

    async def list_streams(self, org: str, stream_type: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/api/{_seg(org)}/streams",
            params={"type": stream_type, "fetchSchema": "false"},
        )
        items = data.get("list", []) if isinstance(data, dict) else []
        return [s for s in items if isinstance(s, dict) and s.get("name")]

    async def get_schema(self, org: str, stream_type: str, stream: str) -> list[dict[str, str]]:
        data = await self._request(
            "GET",
            f"/api/{_seg(org)}/streams/{_seg(stream)}/schema",
            params={"type": stream_type},
        )
        fields = (data.get("schema") or []) if isinstance(data, dict) else []
        return [
            {"name": str(f["name"]), "type": str(f.get("type", ""))}
            for f in fields
            if isinstance(f, dict) and f.get("name")
        ]

    async def promql(
        self,
        org: str,
        query: str,
        start_s: int,
        end_s: int,
        step_s: int | None,
    ) -> "PromResult":
        """Range query (``step_s`` set) or instant query at ``end_s``."""
        if step_s:
            path, params = "query_range", {"query": query, "start": start_s, "end": end_s, "step": f"{step_s}s"}
        else:
            path, params = "query", {"query": query, "time": end_s}
        t0 = time.monotonic()
        data = await self._request("GET", f"/api/{_seg(org)}/prometheus/api/v1/{path}", params=params)
        duration_ms = int((time.monotonic() - t0) * 1000)
        if not isinstance(data, dict) or data.get("status") not in (None, "success"):
            msg = data.get("error") if isinstance(data, dict) else None
            raise OpenObserveError(f"PromQL query failed: {msg or 'unexpected response'}")
        body = data.get("data") if isinstance(data.get("data"), dict) else {}
        result = body.get("result")
        return PromResult(
            result_type=str(body.get("resultType", "")),
            result=result if isinstance(result, list) else [],
            duration_ms=duration_ms,
        )

    async def search(
        self,
        org: str,
        stream_type: str,
        sql: str,
        start_us: int,
        end_us: int,
        size: int,
    ) -> SearchResult:
        body = {
            "query": {
                "sql": sql,
                "start_time": start_us,
                "end_time": end_us,
                "from": 0,
                "size": size,
            }
        }
        t0 = time.monotonic()
        data = await self._request(
            "POST", f"/api/{_seg(org)}/_search", params={"type": stream_type}, json=body
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        if not isinstance(data, dict):
            raise OpenObserveError("Unexpected search response shape.")
        hits = [h for h in data.get("hits", []) if isinstance(h, dict)]
        return SearchResult(
            hits=hits,
            total=int(data.get("total", len(hits)) or 0),
            took_ms=int(data.get("took", 0) or 0),
            duration_ms=duration_ms,
            scan_size=data.get("scan_size"),
        )
