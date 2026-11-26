"""Event ingestion pipeline: stored event -> detection rules -> incidents."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

from backend import db
from backend.config import AppConfig, DetectionConfig
from backend.detection import DetectionEngine, SecurityEvent
from backend.timeutils import format_ts, parse_ts, utcnow

# Which stored event types a rule family needs to see when one event arrives.
# Fetching only related types keeps the window query small and stops a rule
# from re-firing on events that were already evaluated.
RELATED_EVENT_TYPES: dict[str, set[str]] = {
    "login_failed": {"login_failed"},
    "login_success": {"login_success", "phishing_reported"},
    "phishing_reported": {"phishing_reported", "http_request", "login_success"},
    "malware_detected": {"malware_detected", "process_started"},
    "file_activity": {"file_activity", "process_started"},
    "process_started": {"process_started", "file_activity", "malware_detected"},
    "http_request": {"http_request", "file_uploaded", "phishing_reported"},
    "file_uploaded": {"file_uploaded", "http_request"},
    "data_transfer": {"data_transfer"},
}


def _max_window(config: DetectionConfig) -> int:
    """The longest lookback any rule family needs."""
    return max(
        config.window_seconds,
        config.phishing_window_seconds,
        config.ransomware_window_seconds,
        config.malware_window_seconds,
        config.web_window_seconds,
        config.exfiltration_window_seconds,
    )


def _to_security_event(row: dict[str, Any]) -> SecurityEvent:
    metadata: dict[str, Any] = {}
    raw_metadata = row.get("metadata_json")
    if raw_metadata:
        try:
            parsed = json.loads(raw_metadata)
            if isinstance(parsed, dict):
                metadata = parsed
        except (TypeError, ValueError):
            metadata = {}
    return SecurityEvent(
        id=row["id"],
        site_id=row["site_id"],
        username=row["username"],
        source_ip=row["source_ip"],
        occurred_at=parse_ts(row["occurred_at"]),
        event_type=row["event_type"],
        host=str(metadata.get("host") or ""),
        metadata=metadata,
    )


def process_event(
    config: AppConfig, site_id: str, event: dict[str, Any]
) -> list[dict[str, Any]]:
    """Run the rule engine for a freshly stored event.

    Returns the incidents created by this event (possibly none). The arriving
    event is the end of every rule's rolling window, so older events can never
    be re-evaluated into a duplicate incident.
    """
    detection_config = config.detection
    occurred_at = event["occurred_at"]
    event_types = RELATED_EVENT_TYPES.get(event["event_type"], {event["event_type"]})
    window_start = occurred_at - timedelta(seconds=_max_window(detection_config))

    rows = db.fetch_events_by_types(
        config.database_path,
        site_id,
        sorted(event_types),
        format_ts(window_start),
        format_ts(occurred_at),
        detection_config.max_events_scanned,
    )
    events = [_to_security_event(row) for row in rows]

    detections = DetectionEngine(detection_config).evaluate(
        events, window_end=occurred_at
    )
    if not detections:
        return []

    now = utcnow()
    since = format_ts(now - timedelta(seconds=detection_config.dedup_cooldown_seconds))
    created: list[dict[str, Any]] = []

    for detection in detections:
        # Duplicate suppression: the same rule for the same subject (IP, host,
        # account, domain or signature) does not raise a new incident while a
        # recent one is inside the cooldown window.
        if db.find_incident_since(config.database_path, detection.dedup_key, since):
            continue
        incident = db.insert_incident(
            config.database_path,
            site_id=site_id,
            rule_name=detection.rule,
            severity=detection.severity,
            title=detection.title,
            description=detection.description,
            source_ip=detection.source_ip,
            username=detection.username,
            evidence=detection.evidence,
            dedup_key=detection.dedup_key,
            category=detection.category,
            mitre_technique=detection.mitre,
            created_at=now,
        )
        created.append(
            {
                "id": incident["id"],
                "rule": incident["rule_name"],
                "category": incident["category"],
                "severity": incident["severity"],
                "title": incident["title"],
            }
        )
    return created
