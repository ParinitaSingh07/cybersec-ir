"""Time-window detection engine.

The engine is deliberately small and explainable:

* It only looks at *failed* login events that were actually stored.
* Every rule evaluates a rolling window that ends at the newest event.
* A finding is "suspicious activity", never a claim that an attack succeeded.
* Each finding carries the evidence (event ids, timestamps, IPs, accounts) that
  produced it so an analyst can verify why it exists.

The engine is a pure function over ``SecurityEvent`` objects, which makes the
rules straightforward to unit test without a database or a web server.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Sequence

from backend.config import DetectionConfig
from backend.timeutils import format_ts

RULE_BRUTE_FORCE = "brute_force"
RULE_PASSWORD_SPRAYING = "password_spraying"
RULE_REPEATED_FAILURES = "repeated_failures"

RULE_LABELS = {
    RULE_BRUTE_FORCE: "Brute Force",
    RULE_PASSWORD_SPRAYING: "Password Spraying",
    RULE_REPEATED_FAILURES: "Repeated Login Failures",
}


@dataclass(frozen=True)
class SecurityEvent:
    """The subset of a stored authentication event the rules need."""

    id: int
    site_id: str
    username: str
    source_ip: str
    occurred_at: datetime


@dataclass(frozen=True)
class Detection:
    rule: str
    rule_label: str
    severity: str
    title: str
    description: str
    source_ip: str | None
    username: str | None
    evidence: dict[str, Any]
    dedup_key: str


class DetectionEngine:
    def __init__(self, config: DetectionConfig | None = None) -> None:
        self.config = config or DetectionConfig()

    # -- public API ---------------------------------------------------------
    def evaluate(self, events: Sequence[SecurityEvent]) -> list[Detection]:
        """Evaluate all rules against failed-login events.

        Only the last ``window_seconds`` seconds (relative to the newest event)
        are considered. Events from different sites are never combined.
        """
        failures = sorted(events, key=lambda event: (event.occurred_at, event.id))
        if not failures:
            return []

        window_end = failures[-1].occurred_at
        window_start = window_end - timedelta(seconds=self.config.window_seconds)
        in_window = [
            event
            for event in failures
            if window_start <= event.occurred_at <= window_end
        ]

        by_site: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in in_window:
            by_site[event.site_id].append(event)

        detections: list[Detection] = []
        for site_id in sorted(by_site):
            site_events = by_site[site_id]
            detections.extend(self._source_ip_rules(site_id, site_events))
            detections.extend(self._account_rules(site_id, site_events))
        return detections

    # -- rules --------------------------------------------------------------
    def _source_ip_rules(
        self, site_id: str, events: list[SecurityEvent]
    ) -> list[Detection]:
        by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in events:
            by_ip[event.source_ip].append(event)

        detections: list[Detection] = []
        for source_ip in sorted(by_ip):
            attempts = by_ip[source_ip]
            usernames = sorted({event.username for event in attempts})

            if len(attempts) >= self.config.brute_force_threshold:
                detections.append(
                    self._brute_force(site_id, source_ip, attempts, usernames)
                )
            if len(usernames) >= self.config.password_spraying_threshold:
                detections.append(
                    self._password_spraying(site_id, source_ip, attempts, usernames)
                )
        return detections

    def _account_rules(
        self, site_id: str, events: list[SecurityEvent]
    ) -> list[Detection]:
        by_username: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in events:
            by_username[event.username].append(event)

        detections: list[Detection] = []
        for username in sorted(by_username):
            attempts = by_username[username]
            if len(attempts) >= self.config.repeated_failures_threshold:
                detections.append(self._repeated_failures(site_id, username, attempts))
        return detections

    def _brute_force(
        self,
        site_id: str,
        source_ip: str,
        attempts: list[SecurityEvent],
        usernames: list[str],
    ) -> Detection:
        evidence = self._evidence(
            RULE_BRUTE_FORCE,
            attempts,
            self.config.brute_force_threshold,
            extra={"source_ip": source_ip},
        )
        return Detection(
            rule=RULE_BRUTE_FORCE,
            rule_label=RULE_LABELS[RULE_BRUTE_FORCE],
            severity="high",
            title=f"Possible brute force from {source_ip}",
            description=(
                f"{len(attempts)} failed login attempts from {source_ip} within "
                f"{self.config.window_seconds} seconds "
                f"(threshold {self.config.brute_force_threshold}) affecting "
                f"{_account_list(usernames)}. This is suspicious activity, not proof "
                "that an account was compromised."
            ),
            source_ip=source_ip,
            username=None,
            evidence=evidence,
            dedup_key=f"{RULE_BRUTE_FORCE}:{site_id}:{source_ip}",
        )

    def _password_spraying(
        self,
        site_id: str,
        source_ip: str,
        attempts: list[SecurityEvent],
        usernames: list[str],
    ) -> Detection:
        evidence = self._evidence(
            RULE_PASSWORD_SPRAYING,
            attempts,
            self.config.password_spraying_threshold,
            extra={"source_ip": source_ip},
        )
        return Detection(
            rule=RULE_PASSWORD_SPRAYING,
            rule_label=RULE_LABELS[RULE_PASSWORD_SPRAYING],
            severity="high",
            title=f"Possible password spraying from {source_ip}",
            description=(
                f"Failed logins against {len(usernames)} distinct usernames from "
                f"{source_ip} within {self.config.window_seconds} seconds "
                f"(threshold {self.config.password_spraying_threshold} usernames). "
                "This pattern is suspicious; it does not prove an account was compromised."
            ),
            source_ip=source_ip,
            username=None,
            evidence=evidence,
            dedup_key=f"{RULE_PASSWORD_SPRAYING}:{site_id}:{source_ip}",
        )

    def _repeated_failures(
        self, site_id: str, username: str, attempts: list[SecurityEvent]
    ) -> Detection:
        evidence = self._evidence(
            RULE_REPEATED_FAILURES,
            attempts,
            self.config.repeated_failures_threshold,
            extra={"username": username},
        )
        source_ips = sorted({event.source_ip for event in attempts})
        return Detection(
            rule=RULE_REPEATED_FAILURES,
            rule_label=RULE_LABELS[RULE_REPEATED_FAILURES],
            severity="medium",
            title=f"Repeated login failures for account '{username}'",
            description=(
                f"{len(attempts)} failed login attempts for '{username}' within "
                f"{self.config.window_seconds} seconds from "
                f"{len(source_ips)} source IP(s) "
                f"(threshold {self.config.repeated_failures_threshold}). This is "
                "suspicious activity; verify with the account owner before acting."
            ),
            source_ip=None,
            username=username,
            evidence=evidence,
            dedup_key=f"{RULE_REPEATED_FAILURES}:{site_id}:{username}",
        )

    # -- evidence -----------------------------------------------------------
    def _evidence(
        self,
        rule: str,
        attempts: Sequence[SecurityEvent],
        threshold: int,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ordered = sorted(attempts, key=lambda event: (event.occurred_at, event.id))
        timeline = ordered[-20:]  # keep the payload readable for large bursts
        evidence: dict[str, Any] = {
            "rule": rule,
            "rule_label": RULE_LABELS[rule],
            "window_seconds": self.config.window_seconds,
            "threshold": threshold,
            "failed_attempts": len(ordered),
            "distinct_username_count": len({event.username for event in ordered}),
            "usernames": sorted({event.username for event in ordered}),
            "source_ips": sorted({event.source_ip for event in ordered}),
            "first_attempt_at": format_ts(ordered[0].occurred_at),
            "last_attempt_at": format_ts(ordered[-1].occurred_at),
            "event_ids": [event.id for event in ordered],
            "timeline": [
                {
                    "event_id": event.id,
                    "timestamp": format_ts(event.occurred_at),
                    "username": event.username,
                    "source_ip": event.source_ip,
                }
                for event in timeline
            ],
            "note": (
                "Derived from stored failed-login events inside a rolling time "
                "window. Indicators describe suspicious activity only."
            ),
        }
        if extra:
            evidence.update(extra)
        return evidence


def _account_list(usernames: Sequence[str], limit: int = 5) -> str:
    shown = ", ".join(usernames[:limit])
    if len(usernames) > limit:
        shown += ", …"
    return shown
