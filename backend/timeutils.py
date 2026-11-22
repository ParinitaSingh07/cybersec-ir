"""Small helpers for consistently storing UTC timestamps.

Timestamps are stored as fixed-width UTC strings (``2026-11-22T12:00:00.123456Z``)
so they sort correctly in SQLite text comparisons.
"""

from __future__ import annotations

from datetime import datetime, timezone

UTC = timezone.utc


def utcnow() -> datetime:
    return datetime.now(UTC)


def format_ts(value: datetime) -> str:
    """Return a fixed-width UTC ISO-8601 string for storage and comparison."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    # Milliseconds keep the format fixed-width (so SQLite text ordering works)
    # while remaining easy for browsers to parse.
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_ts(value: str) -> datetime:
    """Parse an ISO-8601 timestamp into an aware UTC datetime.

    Raises ``ValueError`` with a human readable message for anything else.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    text = value.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(
            "timestamp must be an ISO-8601 date-time, for example 2026-11-22T12:00:00Z"
        ) from exc
    if parsed.tzinfo is None:
        # No offset supplied: treat as UTC rather than local time, so results do
        # not depend on the server's timezone.
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)
