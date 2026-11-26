"""Unit tests for the threat rules beyond failed logins.

Each test builds ``SecurityEvent`` objects directly, so the rules are checked
without a database or a web server.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from backend.detection import (
    RULE_CREDENTIAL_STUFFING,
    RULE_DATA_EXFILTRATION,
    RULE_MALWARE_OUTBREAK,
    RULE_MALWARE_PERSISTENCE,
    RULE_PHISHING_CAMPAIGN,
    RULE_PHISHING_CREDENTIAL_SUBMISSION,
    RULE_PHISHING_LINK_CLICKED,
    RULE_RANSOMWARE_BURST,
    RULE_RANSOMWARE_EXTENSION,
    RULE_RANSOMWARE_NOTE,
    RULE_SHADOW_COPY_DELETION,
    RULE_WEBSHELL_UPLOAD,
    RULE_WEB_SCANNING,
    DetectionEngine,
    SecurityEvent,
)

BASE = datetime(2026, 11, 22, 12, 0, 0, tzinfo=timezone.utc)


def make_event(
    event_id: int,
    event_type: str,
    *,
    offset_seconds: float = 0,
    metadata: dict | None = None,
    host: str = "",
    source_ip: str = "192.0.2.15",
    username: str = "n/a",
    site_id: str = "demo-site",
) -> SecurityEvent:
    return SecurityEvent(
        id=event_id,
        site_id=site_id,
        username=username,
        source_ip=source_ip,
        occurred_at=BASE + timedelta(seconds=offset_seconds),
        event_type=event_type,
        host=host,
        metadata=metadata or {},
    )


def rules(detections) -> list[str]:
    return [detection.rule for detection in detections]


def phishing_report(
    event_id: int,
    *,
    domain: str = "evil.example",
    offset_seconds: float = 0,
    recipient: str = "alice",
) -> SecurityEvent:
    return make_event(
        event_id,
        "phishing_reported",
        offset_seconds=offset_seconds,
        username=recipient,
        metadata={
            "sender_domain": domain,
            "url": f"https://{domain}/account/verify",
            "sender": f"it@{domain}",
        },
    )


def file_events(count: int, extension: str = ".docx", host: str = "WS-01"):
    return [
        make_event(
            index,
            "file_activity",
            offset_seconds=index * 0.5,
            host=host,
            metadata={"path": f"C:/data/report-{index}{extension}", "action": "renamed"},
        )
        for index in range(1, count + 1)
    ]


# ---------------------------------------------------------------------------
# Phishing
# ---------------------------------------------------------------------------
def test_three_reports_from_one_domain_create_a_campaign():
    events = [
        phishing_report(1, offset_seconds=0, recipient="alice"),
        phishing_report(2, offset_seconds=30, recipient="bob"),
        phishing_report(3, offset_seconds=60, recipient="carol"),
    ]
    detections = DetectionEngine().evaluate(events)
    campaign = [item for item in detections if item.rule == RULE_PHISHING_CAMPAIGN]
    assert len(campaign) == 1
    detection = campaign[0]
    assert detection.category == "phishing"
    assert detection.severity == "high"
    assert detection.mitre == "T1566.002"
    assert detection.evidence["sender_domain"] == "evil.example"
    assert detection.evidence["report_count"] == 3
    assert detection.evidence["recipients"] == ["alice", "bob", "carol"]


def test_two_reports_are_below_the_campaign_threshold():
    events = [phishing_report(1), phishing_report(2, offset_seconds=10)]
    assert RULE_PHISHING_CAMPAIGN not in rules(DetectionEngine().evaluate(events))


def test_reports_from_different_domains_are_not_combined():
    events = [
        phishing_report(1, domain="one.example"),
        phishing_report(2, domain="one.example"),
        phishing_report(3, domain="two.example"),
        phishing_report(4, domain="two.example"),
    ]
    assert RULE_PHISHING_CAMPAIGN not in rules(DetectionEngine().evaluate(events))


def test_opening_a_reported_phishing_link_is_detected():
    events = [
        phishing_report(1),
        make_event(
            2,
            "http_request",
            offset_seconds=20,
            source_ip="198.51.100.44",
            username="alice",
            metadata={"path": "/account/verify", "status": 200, "url": "https://evil.example/account/verify"},
        ),
    ]
    detections = DetectionEngine().evaluate(events)
    clicked = [item for item in detections if item.rule == RULE_PHISHING_LINK_CLICKED]
    assert len(clicked) == 1
    assert clicked[0].category == "phishing"
    assert clicked[0].evidence["phishing_host"] == "evil.example"
    assert clicked[0].evidence["clicked_from"] == ["198.51.100.44"]


def test_login_after_phishing_click_is_critical():
    events = [
        phishing_report(1),
        make_event(
            2,
            "login_success",
            offset_seconds=45,
            username="alice",
            source_ip="198.51.100.44",
            metadata={"referrer": "https://evil.example/account/verify"},
        ),
    ]
    detections = DetectionEngine().evaluate(events)
    submission = [
        item for item in detections if item.rule == RULE_PHISHING_CREDENTIAL_SUBMISSION
    ]
    assert len(submission) == 1
    assert submission[0].severity == "critical"
    assert submission[0].username == "alice"
    assert submission[0].evidence["compromised_accounts"] == ["alice"]


# ---------------------------------------------------------------------------
# Ransomware
# ---------------------------------------------------------------------------
def test_ransomware_burst_needs_the_file_threshold():
    engine = DetectionEngine()
    assert RULE_RANSOMWARE_BURST not in rules(engine.evaluate(file_events(49)))
    detections = engine.evaluate(file_events(50))
    burst = [item for item in detections if item.rule == RULE_RANSOMWARE_BURST]
    assert len(burst) == 1
    assert burst[0].severity == "critical"
    assert burst[0].category == "ransomware"
    assert burst[0].evidence["distinct_files"] == 50
    assert burst[0].evidence["threshold"] == 50
    assert burst[0].evidence["host"] == "WS-01"


def test_ransomware_extensions_are_flagged_without_a_full_burst():
    detections = DetectionEngine().evaluate(file_events(3, extension=".locked"))
    extension = [item for item in detections if item.rule == RULE_RANSOMWARE_EXTENSION]
    assert len(extension) == 1
    assert extension[0].severity == "high"
    assert extension[0].evidence["extensions"] == [".locked"]
    assert RULE_RANSOMWARE_BURST not in rules(detections)


def test_ransom_note_is_detected():
    note = make_event(
        1,
        "file_activity",
        host="WS-01",
        metadata={"path": "C:/data/HOW_TO_RESTORE_FILES.txt", "action": "created"},
    )
    detections = DetectionEngine().evaluate([note])
    assert RULE_RANSOMWARE_NOTE in rules(detections)
    assert detections[0].evidence["note_files"] == ["HOW_TO_RESTORE_FILES.txt"]


def test_shadow_copy_deletion_is_critical():
    process = make_event(
        1,
        "process_started",
        host="WS-01",
        metadata={
            "process": "vssadmin.exe",
            "command_line": "vssadmin delete shadows /all /quiet",
        },
    )
    detections = DetectionEngine().evaluate([process])
    assert rules(detections) == [RULE_SHADOW_COPY_DELETION]
    assert detections[0].severity == "critical"
    assert detections[0].evidence["commands"] == ["vssadmin delete shadows /all /quiet"]


def test_file_activity_on_different_hosts_is_not_one_burst():
    events = []
    for index in range(1, 41):
        events.append(
            make_event(
                index,
                "file_activity",
                offset_seconds=index * 0.5,
                host=f"WS-{index % 2}",
                metadata={"path": f"C:/data/doc-{index}.docx", "action": "modified"},
            )
        )
    assert RULE_RANSOMWARE_BURST not in rules(DetectionEngine().evaluate(events))


# ---------------------------------------------------------------------------
# Malware
# ---------------------------------------------------------------------------
def test_malware_outbreak_across_three_hosts():
    events = [
        make_event(
            index,
            "malware_detected",
            host=f"WS-0{index}",
            source_ip=f"10.0.0.{index}",
            metadata={"signature": "Trojan:Win32/Emotet", "path": "C:/tmp/x.exe"},
        )
        for index in range(1, 4)
    ]
    detections = DetectionEngine().evaluate(events)
    outbreak = [item for item in detections if item.rule == RULE_MALWARE_OUTBREAK]
    assert len(outbreak) == 1
    assert outbreak[0].category == "malware"
    assert outbreak[0].evidence["host_count"] == 3


def test_two_hosts_are_not_an_outbreak():
    events = [
        make_event(
            index,
            "malware_detected",
            host=f"WS-0{index}",
            metadata={"signature": "Trojan:Win32/Emotet"},
        )
        for index in range(1, 3)
    ]
    assert RULE_MALWARE_OUTBREAK not in rules(DetectionEngine().evaluate(events))


def test_persistence_command_is_detected():
    process = make_event(
        1,
        "process_started",
        host="WS-02",
        metadata={
            "process": "reg.exe",
            "command_line": "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Updater /d C:\\x.exe",
        },
    )
    detections = DetectionEngine().evaluate([process])
    assert rules(detections) == [RULE_MALWARE_PERSISTENCE]
    assert detections[0].mitre == "T1547"


# ---------------------------------------------------------------------------
# Web attacks
# ---------------------------------------------------------------------------
def test_webshell_upload_is_critical_and_notes_later_access():
    events = [
        make_event(
            1,
            "file_uploaded",
            host="www.demo-site.test",
            source_ip="203.0.113.9",
            metadata={"filename": "shell.php", "path": "/var/www/uploads/shell.php"},
        ),
        make_event(
            2,
            "http_request",
            offset_seconds=10,
            host="www.demo-site.test",
            source_ip="203.0.113.9",
            metadata={"path": "/uploads/shell.php", "status": 200},
        ),
    ]
    detections = DetectionEngine().evaluate(events)
    webshell = [item for item in detections if item.rule == RULE_WEBSHELL_UPLOAD]
    assert len(webshell) == 1
    assert webshell[0].severity == "critical"
    assert webshell[0].evidence["uploaded_files"] == ["shell.php"]
    assert webshell[0].evidence["requested_after_upload"] is True


def test_image_upload_is_not_a_webshell():
    events = [
        make_event(
            1,
            "file_uploaded",
            host="www.demo-site.test",
            metadata={"filename": "avatar.png", "path": "/var/www/uploads/avatar.png"},
        )
    ]
    assert RULE_WEBSHELL_UPLOAD not in rules(DetectionEngine().evaluate(events))


def test_web_scanning_needs_the_threshold():
    def scan(count: int):
        return [
            make_event(
                index,
                "http_request",
                offset_seconds=index * 0.2,
                source_ip="198.51.100.7",
                metadata={"path": f"/admin/config-{index}.php", "status": 404},
            )
            for index in range(1, count + 1)
        ]

    engine = DetectionEngine()
    assert RULE_WEB_SCANNING not in rules(engine.evaluate(scan(19)))
    detections = engine.evaluate(scan(20))
    scanning = [item for item in detections if item.rule == RULE_WEB_SCANNING]
    assert len(scanning) == 1
    assert scanning[0].severity == "medium"
    assert scanning[0].evidence["not_found_count"] == 20


# ---------------------------------------------------------------------------
# Exfiltration and credential stuffing
# ---------------------------------------------------------------------------
def test_data_exfiltration_sums_transfers_per_destination():
    events = [
        make_event(
            index,
            "data_transfer",
            offset_seconds=index * 10,
            host="DB-01",
            metadata={"destination": "198.51.100.200:443", "bytes_out": 60_000_000},
        )
        for index in range(1, 3)
    ]
    detections = DetectionEngine().evaluate(events)
    exfil = [item for item in detections if item.rule == RULE_DATA_EXFILTRATION]
    assert len(exfil) == 1
    assert exfil[0].evidence["total_bytes"] == 120_000_000
    assert exfil[0].evidence["destination"] == "198.51.100.200:443"


def test_small_transfers_stay_below_the_threshold():
    events = [
        make_event(
            1,
            "data_transfer",
            metadata={"destination": "198.51.100.200:443", "bytes_out": 5_000_000},
        )
    ]
    assert RULE_DATA_EXFILTRATION not in rules(DetectionEngine().evaluate(events))


def test_credential_stuffing_needs_many_accounts_and_many_ips():
    def attempts(usernames: int, ips: int):
        events = []
        event_id = 1
        for ip_index in range(ips):
            for user_index in range(usernames):
                events.append(
                    make_event(
                        event_id,
                        "login_failed",
                        offset_seconds=event_id,
                        username=f"user{user_index}",
                        source_ip=f"198.51.100.{ip_index + 1}",
                    )
                )
                event_id += 1
        return events

    engine = DetectionEngine()
    # Many accounts from a single IP is spraying, not stuffing.
    assert RULE_CREDENTIAL_STUFFING not in rules(engine.evaluate(attempts(5, 1)))
    detections = engine.evaluate(attempts(5, 5))
    stuffing = [item for item in detections if item.rule == RULE_CREDENTIAL_STUFFING]
    assert len(stuffing) == 1
    assert stuffing[0].severity == "high"
    assert stuffing[0].evidence["distinct_username_count"] == 5


# ---------------------------------------------------------------------------
# Isolation and window control
# ---------------------------------------------------------------------------
def test_login_rules_still_fire_when_other_events_are_present():
    events = [
        make_event(index, "login_failed", offset_seconds=index, username="john")
        for index in range(1, 6)
    ] + file_events(10)
    detected = rules(DetectionEngine().evaluate(events))
    assert "brute_force" in detected
    assert RULE_RANSOMWARE_BURST not in detected
    assert RULE_RANSOMWARE_EXTENSION not in detected


def test_window_end_stops_old_events_from_firing_again():
    events = [phishing_report(1), phishing_report(2, offset_seconds=10)]
    later = BASE + timedelta(hours=2)
    assert DetectionEngine().evaluate(events, window_end=later) == []
