"""In-process sliding-window rate limiter (per user and per organization).

Sufficient for a single backend instance. Move to Redis or the reverse proxy
when running more than one replica.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import Lock

from app.config import RateLimitSettings


class RateLimited(Exception):
    def __init__(self, retry_after: int) -> None:
        super().__init__("Rate limit exceeded.")
        self.retry_after = retry_after


class RateLimiter:
    def __init__(self, settings: RateLimitSettings, window_seconds: float = 60.0) -> None:
        self._s = settings
        self._window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def _check(self, key: str, limit: int, now: float) -> int | None:
        q = self._hits[key]
        while q and now - q[0] >= self._window:
            q.popleft()
        if len(q) >= limit:
            return max(1, int(self._window - (now - q[0])) + 1)
        return None

    def hit(self, user_id: str, org: str) -> None:
        now = time.monotonic()
        with self._lock:
            checks = [
                (f"user:{user_id}", self._s.per_user_per_minute),
                (f"org:{org}", self._s.per_org_per_minute),
            ]
            for key, limit in checks:
                retry = self._check(key, limit, now)
                if retry is not None:
                    raise RateLimited(retry)
            for key, _ in checks:
                self._hits[key].append(now)
