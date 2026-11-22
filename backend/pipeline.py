"""Event ingestion pipeline: stored event -> detection rules -> incidents."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from backend import db
from backend.config import AppConfig
from backend.detection import DetectionEngine, SecurityEvent
from backend.timeutils import format_ts, parse_ts, utcnow


def process_event(
    config: AppConfig, site_id: str, event: dict[str, Any]
) -> list[dict[str, Any]]:
    """Run the rule engine for a freshly stored event.

    Returns the incidents created by this event (possibly none). Successful
    logins and other informational events never create incidents.
    """
    if event["event_type"] != "login_failed":
        return []

    detection_config = config.detection
    occurred_at = event["occurred_at"]
    window_start = occurred_at - timedelta(seconds=detection_config.window_seconds)

    rows = db.fetch_failed_events(
        config.database_path,
        site_id,
        format_ts(window_start),
        format_ts(occurred_at),
        detection_config.max_events_scanned,
    )
    events = [
        SecurityEvent(
            id=row["id"],
            site_id=row["site_id"],
            username=row["username"],
            source_ip=row["source_ip"],
            occurred_at=parse_ts(row["occurred_at"]),
        )
        for row in rows
    ]

    detections = DetectionEngine(detection_config).evaluate(events)
    if not detections:
        return []

    now = utcnow()
    since = format_ts(now - timedelta(seconds=detection_config.dedup_cooldown_seconds))
    created: list[dict[str, Any]] = []

    for detection in detections:
        # Duplicate suppression: the same rule for the same subject (IP or
        # account) does not raise a new incident while a recent one is inside
        # the cooldown window.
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
            created_at=now,
        )
        created.append(
            {
                "id": incident["id"],
                "rule": incident["rule_name"],
                "severity": incident["severity"],
                "title": incident["title"],
            }
        )
    return created
