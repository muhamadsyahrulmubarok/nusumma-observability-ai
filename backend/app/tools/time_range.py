"""Resolution of plan/user time ranges into microsecond epoch bounds."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from app.config import QuerySettings
from app.schemas.plan import TimeRange


class TimeRangeError(ValueError):
    pass


_RELATIVE = re.compile(r"^last_(\d{1,4})_(minute|hour|day|week)s?$")
_UNIT = {"minute": 60, "hour": 3600, "day": 86400, "week": 7 * 86400}


def _us(dt: datetime) -> int:
    return int(dt.timestamp() * 1_000_000)


def resolve_time_range(
    tr: TimeRange | None,
    settings: QuerySettings,
    now: datetime | None = None,
) -> tuple[int, int, str]:
    """Return ``(start_us, end_us, human_label)``; enforces the maximum span."""
    tz = ZoneInfo(settings.timezone)
    now = (now or datetime.now(timezone.utc)).astimezone(tz)
    tr = tr or TimeRange(relative=settings.default_time_range)

    if tr.start or tr.end:
        start = tr.start
        end = tr.end or now
        if start is None:
            raise TimeRangeError("An absolute time range needs a start.")
        if start.tzinfo is None:
            start = start.replace(tzinfo=tz)
        if end.tzinfo is None:
            end = end.replace(tzinfo=tz)
        end = min(end, now)
        label = f"{start.isoformat(timespec='seconds')} – {end.isoformat(timespec='seconds')}"
    else:
        rel = (tr.relative or settings.default_time_range).strip().lower().replace(" ", "_")
        if rel == "today":
            start = now.replace(hour=0, minute=0, second=0, microsecond=0)
            end = now
        elif rel == "yesterday":
            end = now.replace(hour=0, minute=0, second=0, microsecond=0)
            start = end - timedelta(days=1)
        elif (m := _RELATIVE.match(rel)) is not None:
            start = now - timedelta(seconds=int(m.group(1)) * _UNIT[m.group(2)])
            end = now
        else:
            raise TimeRangeError(f"Unsupported relative time range '{tr.relative}'.")
        label = f"{rel} ({start.strftime('%Y-%m-%d %H:%M')} – {end.strftime('%Y-%m-%d %H:%M')} {settings.timezone})"

    if start >= end:
        raise TimeRangeError("Time range start must be before its end.")
    if end - start > timedelta(hours=settings.max_time_range_hours):
        raise TimeRangeError(
            f"Time range exceeds the maximum of {settings.max_time_range_hours} hours."
        )
    return _us(start), _us(end), label
