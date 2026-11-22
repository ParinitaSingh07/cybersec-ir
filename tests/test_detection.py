"""Unit tests for the time-window detection engine (no database involved)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from backend.config import DetectionConfig
from backend.detection import (
    RULE_BRUTE_FORCE,
    RULE_PASSWORD_SPRAYING,
    RULE_REPEATED_FAILURES,
    DetectionEngine,
    SecurityEvent,
)

BASE = datetime(2026, 11, 22, 12, 0, 0, tzinfo=timezone.utc)


def make_event(
    event_id: int,
    *,
    offset_seconds: float = 0,
    source_ip: str = "192.0.2.15",
    username: str = "john",
    site_id: str = "demo-site",
) -> SecurityEvent:
    return SecurityEvent(
        id=event_id,
        site_id=site_id,
        username=username,
        source_ip=source_ip,
        occurred_at=BASE + timedelta(seconds=offset_seconds),
    )


def rules(detections) -> list[str]:
    return [detection.rule for detection in detections]


def test_single_failure_does_not_create_a_detection():
    detections = DetectionEngine().evaluate([make_event(1)])
    assert detections == []


def test_four_failures_from_one_ip_are_below_the_brute_force_threshold():
    events = [make_event(index, offset_seconds=index) for index in range(1, 5)]
    assert RULE_BRUTE_FORCE not in rules(DetectionEngine().evaluate(events))


def test_five_failures_from_same_ip_trigger_brute_force():
    events = [make_event(index, offset_seconds=index) for index in range(1, 6)]
    detections = DetectionEngine().evaluate(events)
    brute = [item for item in detections if item.rule == RULE_BRUTE_FORCE]
    assert len(brute) == 1
    detection = brute[0]
    assert detection.severity == "high"
    assert detection.source_ip == "192.0.2.15"
    assert detection.evidence["failed_attempts"] == 5
    assert detection.evidence["threshold"] == 5
    assert detection.evidence["event_ids"] == [1, 2, 3, 4, 5]
    assert detection.evidence["window_seconds"] == 60
    assert detection.evidence["timeline"][0]["timestamp"].endswith("Z")
    assert "suspicious activity" in detection.description.lower()


def test_password_spraying_across_five_usernames_from_one_ip():
    events = [
        make_event(index, offset_seconds=index, username=f"user{index}")
        for index in range(1, 6)
    ]
    detections = DetectionEngine().evaluate(events)
    spraying = [item for item in detections if item.rule == RULE_PASSWORD_SPRAYING]
    assert len(spraying) == 1
    assert spraying[0].severity == "high"
    assert spraying[0].evidence["distinct_username_count"] == 5
    # Five attempts from one IP also crosses the brute-force threshold, which is
    # expected: the two rules describe different aspects of the same burst.
    assert RULE_BRUTE_FORCE in rules(detections)


def test_four_distinct_usernames_do_not_trigger_password_spraying():
    events = [
        make_event(index, offset_seconds=index, username=f"user{index}")
        for index in range(1, 5)
    ]
    assert RULE_PASSWORD_SPRAYING not in rules(DetectionEngine().evaluate(events))


def test_three_failures_against_one_account_trigger_medium_detection():
    events = [make_event(index, offset_seconds=index) for index in range(1, 4)]
    detections = DetectionEngine().evaluate(events)
    repeated = [item for item in detections if item.rule == RULE_REPEATED_FAILURES]
    assert len(repeated) == 1
    assert repeated[0].severity == "medium"
    assert repeated[0].username == "john"
    assert repeated[0].evidence["failed_attempts"] == 3


def test_events_outside_the_window_are_ignored():
    # One attempt every two minutes: at no point are five attempts inside a
    # 60-second window.
    events = [make_event(index, offset_seconds=index * 120) for index in range(1, 6)]
    assert DetectionEngine().evaluate(events) == []


def test_window_boundary_is_inclusive():
    # Offsets 0..60 with a 60-second window: all five events fit exactly.
    events = [make_event(index, offset_seconds=index * 15) for index in range(1, 6)]
    assert RULE_BRUTE_FORCE in rules(DetectionEngine().evaluate(events))

    # The same events shifted so the first is 61 seconds before the last.
    events = [make_event(index, offset_seconds=index * 16) for index in range(1, 6)]
    assert RULE_BRUTE_FORCE not in rules(DetectionEngine().evaluate(events))


def test_events_from_different_sites_are_never_combined():
    events = [
        make_event(1, source_ip="192.0.2.15", username="a1", site_id="site-a"),
        make_event(2, source_ip="192.0.2.15", username="a2", site_id="site-a"),
        make_event(3, source_ip="192.0.2.15", username="a3", site_id="site-a"),
        make_event(4, source_ip="192.0.2.15", username="b1", site_id="site-b"),
        make_event(5, source_ip="192.0.2.15", username="b2", site_id="site-b"),
    ]
    assert DetectionEngine().evaluate(events) == []


def test_thresholds_are_configurable():
    config = DetectionConfig(
        brute_force_threshold=2,
        password_spraying_threshold=10,
        repeated_failures_threshold=10,
    )
    detections = DetectionEngine(config).evaluate(
        [make_event(1, offset_seconds=0), make_event(2, offset_seconds=1)]
    )
    assert rules(detections) == [RULE_BRUTE_FORCE]
    assert detections[0].evidence["threshold"] == 2


def test_dedup_keys_are_stable_and_rule_specific():
    events = [
        make_event(index, offset_seconds=index, username=f"user{index}")
        for index in range(1, 6)
    ]
    detections = DetectionEngine().evaluate(events)
    keys = {item.rule: item.dedup_key for item in detections}
    assert keys[RULE_BRUTE_FORCE] == "brute_force:demo-site:192.0.2.15"
    assert keys[RULE_PASSWORD_SPRAYING] == "password_spraying:demo-site:192.0.2.15"
    assert len(set(keys.values())) == len(keys)
