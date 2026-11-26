"""Validation for the public ``POST /api/events`` payload.

The validator is intentionally strict: unknown fields are rejected so that a
buggy SDK cannot silently send credential material (passwords, hashes, tokens)
that would then be stored or logged.

Each event type has its own required metadata so that a report can never be
stored without the facts its detection rule needs.
"""

from __future__ import annotations

import ipaddress
import math
import re
from datetime import datetime, timedelta
from typing import Any

from backend.timeutils import parse_ts

LOGIN_EVENT_TYPES = {"login_failed", "login_success"}
ENDPOINT_EVENT_TYPES = {"malware_detected", "file_activity", "process_started"}
WEB_EVENT_TYPES = {"http_request", "file_uploaded"}

ALLOWED_EVENT_TYPES = {
    "login_failed",
    "login_success",
    "phishing_reported",
    "malware_detected",
    "file_activity",
    "process_started",
    "http_request",
    "file_uploaded",
    "data_transfer",
}

ALLOWED_FIELDS = {"site_id", "event_type", "username", "source_ip", "timestamp", "metadata"}

# Metadata that must be present for a given event type.
REQUIRED_METADATA: dict[str, tuple[str, ...]] = {
    "phishing_reported": ("sender_domain",),
    "malware_detected": ("signature",),
    "file_activity": ("path", "action"),
    "process_started": ("process",),
    "http_request": ("path",),
    "file_uploaded": ("filename",),
    "data_transfer": ("destination", "bytes_out"),
}

FILE_ACTIONS = {"created", "modified", "renamed", "deleted", "read"}

MAX_USERNAME_LENGTH = 150
MAX_METADATA_FIELDS = 20
MAX_METADATA_VALUE_LENGTH = 500

# Any field whose name looks like credential material is refused outright.
FORBIDDEN_FIELD_PATTERN = re.compile(
    r"pass(word|wd)?|pwd|secret|token|api[_-]?key|credential|cookie|session|hash",
    re.IGNORECASE,
)

# A file hash is not credential material, so these exact names are allowed.
HASH_FIELD_ALLOWLIST = {"sha256", "file_sha256", "md5", "file_md5", "file_hash"}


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

    username = _validate_username(payload.get("username"), event_type)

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
        if key not in HASH_FIELD_ALLOWLIST and FORBIDDEN_FIELD_PATTERN.search(key):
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

    _validate_type_metadata(event_type, clean_metadata)

    return {
        "site_id": authenticated_site_id,
        "event_type": event_type,
        "username": username,
        "source_ip": str(parsed_ip),
        "occurred_at": occurred_at,
        "metadata": clean_metadata,
    }


def _validate_username(raw: Any, event_type: str) -> str:
    """Login events need a real account; other telemetry may not have one."""
    if raw is None:
        if event_type in LOGIN_EVENT_TYPES:
            raise ValidationError("username is required and must be a string")
        return "n/a"

    if not isinstance(raw, str):
        raise ValidationError("username is required and must be a string")
    username = raw.strip()
    if not username:
        if event_type in LOGIN_EVENT_TYPES:
            raise ValidationError("username must not be empty")
        return "n/a"
    if len(username) > MAX_USERNAME_LENGTH:
        raise ValidationError(f"username must be at most {MAX_USERNAME_LENGTH} characters")
    if any(ord(character) < 32 for character in username):
        raise ValidationError("username must not contain control characters")
    return username


def _validate_type_metadata(event_type: str, metadata: dict[str, Any]) -> None:
    """Check the fields each event type promises to provide."""
    required = REQUIRED_METADATA.get(event_type, ())
    missing = [
        key
        for key in required
        if key not in metadata or metadata[key] is None or metadata[key] == ""
    ]
    if missing:
        raise ValidationError(
            f"metadata must include {', '.join(missing)} for event_type '{event_type}'"
        )

    if event_type == "file_activity":
        action = str(metadata["action"]).strip().lower()
        if action not in FILE_ACTIONS:
            raise ValidationError(
                "metadata.action must be one of: " + ", ".join(sorted(FILE_ACTIONS))
            )
        metadata["action"] = action

    if event_type == "http_request" and "status" in metadata:
        try:
            status = int(metadata["status"])  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValidationError("metadata.status must be an HTTP status code") from exc
        if not 100 <= status <= 599:
            raise ValidationError("metadata.status must be between 100 and 599")
        metadata["status"] = status

    if event_type == "data_transfer":
        value = metadata["bytes_out"]
        if isinstance(value, bool):
            raise ValidationError("metadata.bytes_out must be a number")
        try:
            bytes_out = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValidationError("metadata.bytes_out must be a number") from exc
        if not math.isfinite(bytes_out):
            raise ValidationError("metadata.bytes_out must be a finite number")
        if bytes_out < 0:
            raise ValidationError("metadata.bytes_out must not be negative")
        metadata["bytes_out"] = bytes_out
