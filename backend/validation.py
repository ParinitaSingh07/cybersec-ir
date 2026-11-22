"""Validation for the public ``POST /api/events`` payload.

The validator is intentionally strict: unknown fields are rejected so that a
buggy SDK cannot silently send credential material (passwords, hashes, tokens)
that would then be stored or logged.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta
from typing import Any

from backend.timeutils import parse_ts

ALLOWED_EVENT_TYPES = {"login_failed", "login_success"}
ALLOWED_FIELDS = {"site_id", "event_type", "username", "source_ip", "timestamp", "metadata"}

MAX_USERNAME_LENGTH = 150
MAX_METADATA_FIELDS = 20
MAX_METADATA_VALUE_LENGTH = 500

# Any field whose name looks like credential material is refused outright.
FORBIDDEN_FIELD_PATTERN = re.compile(
    r"pass(word|wd)?|pwd|secret|token|api[_-]?key|credential|cookie|session|hash",
    re.IGNORECASE,
)


class ValidationError(ValueError):
    """Raised when an event payload is not acceptable."""


def validate_event_payload(
    payload: Any,
    *,
    authenticated_site_id: str,
    now: datetime,
    max_future_skew_seconds: int = 300,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a JSON object")

    for field in payload:
        if field not in ALLOWED_FIELDS:
            if FORBIDDEN_FIELD_PATTERN.search(str(field)):
                raise ValidationError(
                    f"Field '{field}' is not accepted: credential material must never "
                    "be sent to CyberSec IR"
                )
            raise ValidationError(f"Unexpected field '{field}'")

    requested_site = payload.get("site_id", authenticated_site_id)
    if not isinstance(requested_site, str) or requested_site != authenticated_site_id:
        raise ValidationError("site_id does not match the authenticated site")

    event_type = payload.get("event_type")
    if event_type not in ALLOWED_EVENT_TYPES:
        raise ValidationError(
            "event_type must be one of: " + ", ".join(sorted(ALLOWED_EVENT_TYPES))
        )

    username = payload.get("username")
    if not isinstance(username, str):
        raise ValidationError("username is required and must be a string")
    username = username.strip()
    if not username:
        raise ValidationError("username must not be empty")
    if len(username) > MAX_USERNAME_LENGTH:
        raise ValidationError(f"username must be at most {MAX_USERNAME_LENGTH} characters")
    if any(ord(character) < 32 for character in username):
        raise ValidationError("username must not contain control characters")

    source_ip = payload.get("source_ip")
    if not isinstance(source_ip, str) or not source_ip.strip():
        raise ValidationError("source_ip is required")
    try:
        parsed_ip = ipaddress.ip_address(source_ip.strip())
    except ValueError as exc:
        raise ValidationError("source_ip must be a valid IPv4 or IPv6 address") from exc

    raw_timestamp = payload.get("timestamp")
    if raw_timestamp is None:
        occurred_at = now
    else:
        try:
            occurred_at = parse_ts(raw_timestamp)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
        if occurred_at > now + timedelta(seconds=max_future_skew_seconds):
            raise ValidationError(
                "timestamp is too far in the future; check the client clock"
            )

    metadata = payload.get("metadata", {})
    if metadata is None:
        metadata = {}
    if not isinstance(metadata, dict):
        raise ValidationError("metadata must be a JSON object")
    if len(metadata) > MAX_METADATA_FIELDS:
        raise ValidationError(f"metadata may contain at most {MAX_METADATA_FIELDS} fields")
    clean_metadata: dict[str, Any] = {}
    for key, value in metadata.items():
        if not isinstance(key, str) or not key.strip():
            raise ValidationError("metadata keys must be non-empty strings")
        if FORBIDDEN_FIELD_PATTERN.search(key):
            raise ValidationError(
                f"metadata field '{key}' is not accepted: credential material must "
                "never be sent to CyberSec IR"
            )
        if isinstance(value, (dict, list)):
            raise ValidationError("metadata values must be strings, numbers or booleans")
        if isinstance(value, str) and len(value) > MAX_METADATA_VALUE_LENGTH:
            raise ValidationError(
                f"metadata value for '{key}' must be at most "
                f"{MAX_METADATA_VALUE_LENGTH} characters"
            )
        clean_metadata[key] = value

    return {
        "site_id": authenticated_site_id,
        "event_type": event_type,
        "username": username,
        "source_ip": str(parsed_ip),
        "occurred_at": occurred_at,
        "metadata": clean_metadata,
    }
