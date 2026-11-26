"""End-to-end tests for the non-login event types through the real API."""

from __future__ import annotations

from backend.timeutils import format_ts, utcnow


def post_threat(client, api_key: str, **payload):
    body = {"site_id": "demo-site", "timestamp": format_ts(utcnow())}
    body.update(payload)
    return client.post("/api/events", json=body, headers={"X-API-Key": api_key})


def incidents(bundle, **params):
    response = bundle.client.get(
        "/api/dashboard/incidents", headers=bundle.auth, query_string=params
    )
    assert response.status_code == 200
    return response.get_json()


# ---------------------------------------------------------------------------
# Phishing
# ---------------------------------------------------------------------------
def test_phishing_reports_create_a_campaign_incident(bundle):
    responses = [
        post_threat(
            bundle.client,
            bundle.api_key,
            event_type="phishing_reported",
            username=recipient,
            source_ip="192.0.2.80",
            metadata={
                "sender_domain": "secure-login-verify.example",
                "url": "https://secure-login-verify.example/account/verify",
            },
        )
        for recipient in ("alice", "bob", "carol")
    ]
    assert all(response.status_code == 201 for response in responses)
    created = responses[-1].get_json()["incidents_created"]
    assert [item["rule"] for item in created] == ["phishing_campaign"]

    result = incidents(bundle, rule="phishing_campaign")
    assert result["total"] == 1
    incident = result["items"][0]
    assert incident["category"] == "phishing"
    assert incident["mitre_technique"] == "T1566.002"
    assert incident["severity"] == "high"
    assert incident["evidence"]["sender_domain"] == "secure-login-verify.example"
    assert incident["evidence"]["report_count"] == 3


def test_phishing_requires_a_sender_domain(bundle):
    response = post_threat(
        bundle.client,
        bundle.api_key,
        event_type="phishing_reported",
        username="alice",
        source_ip="192.0.2.80",
        metadata={"url": "https://evil.example/x"},
    )
    assert response.status_code == 400
    assert "sender_domain" in response.get_json()["message"]


# ---------------------------------------------------------------------------
# Ransomware
# ---------------------------------------------------------------------------
def test_ransomware_file_burst_creates_a_critical_incident(bundle):
    last = None
    for index in range(1, 51):
        last = post_threat(
            bundle.client,
            bundle.api_key,
            event_type="file_activity",
            source_ip="10.30.0.7",
            metadata={
                "host": "WS-07",
                "path": f"C:/data/report-{index}.docx.locked",
                "action": "renamed",
            },
        )
        assert last.status_code == 201

    created_rules = [item["rule"] for item in last.get_json()["incidents_created"]]
    assert "ransomware_encryption_burst" in created_rules

    burst = incidents(bundle, rule="ransomware_encryption_burst")["items"][0]
    assert burst["severity"] == "critical"
    assert burst["category"] == "ransomware"
    assert burst["mitre_technique"] == "T1486"
    assert burst["evidence"]["host"] == "WS-07"
    assert burst["evidence"]["distinct_files"] == 50


def test_file_activity_requires_a_valid_action(bundle):
    response = post_threat(
        bundle.client,
        bundle.api_key,
        event_type="file_activity",
        source_ip="10.30.0.7",
        metadata={"host": "WS-07", "path": "C:/data/a.docx", "action": "encrypted"},
    )
    assert response.status_code == 400
    assert "action" in response.get_json()["message"]


# ---------------------------------------------------------------------------
# Malware, web attacks, exfiltration
# ---------------------------------------------------------------------------
def test_malware_outbreak_across_hosts(bundle):
    for index in range(1, 4):
        response = post_threat(
            bundle.client,
            bundle.api_key,
            event_type="malware_detected",
            source_ip=f"10.40.0.{index}",
            metadata={
                "host": f"WS-0{index}",
                "signature": "Trojan:Win32/Emotet.Demo",
                "path": "C:/Users/Public/update.exe",
            },
        )
        assert response.status_code == 201

    result = incidents(bundle, category="malware")
    assert result["total"] == 1
    assert result["items"][0]["rule_name"] == "malware_outbreak"
    assert result["items"][0]["evidence"]["host_count"] == 3


def test_webshell_upload_is_reported(bundle):
    response = post_threat(
        bundle.client,
        bundle.api_key,
        event_type="file_uploaded",
        source_ip="203.0.113.9",
        metadata={
            "host": "www.demo-site.test",
            "filename": "shell.php",
            "path": "/var/www/uploads/shell.php",
        },
    )
    assert response.status_code == 201
    created = response.get_json()["incidents_created"]
    assert [item["rule"] for item in created] == ["webshell_upload"]
    assert created[0]["severity"] == "critical"


def test_data_transfer_requires_a_numeric_size(bundle):
    response = post_threat(
        bundle.client,
        bundle.api_key,
        event_type="data_transfer",
        source_ip="10.50.0.2",
        metadata={"destination": "198.51.100.200:443", "bytes_out": -1},
    )
    assert response.status_code == 400

    response = post_threat(
        bundle.client,
        bundle.api_key,
        event_type="data_transfer",
        source_ip="10.50.0.2",
        metadata={"destination": "198.51.100.200:443", "bytes_out": "lots"},
    )
    assert response.status_code == 400


def test_data_transfer_rejects_non_finite_sizes(bundle):
    for value in ("inf", "-inf", "nan", "1e999", "Infinity", "NaN"):
        response = post_threat(
            bundle.client,
            bundle.api_key,
            event_type="data_transfer",
            source_ip="10.50.0.2",
            metadata={"destination": "198.51.100.200:443", "bytes_out": value},
        )
        assert response.status_code == 400, f"unexpected status for {value!r}: {response.status_code}"


def test_data_transfer_accepts_finite_sizes(bundle):
    response = post_threat(
        bundle.client,
        bundle.api_key,
        event_type="data_transfer",
        source_ip="10.50.0.2",
        metadata={"destination": "198.51.100.200:443", "bytes_out": 1},
    )
    assert response.status_code == 201


def test_exfiltration_incident_from_three_transfers(bundle):
    for _ in range(3):
        response = post_threat(
            bundle.client,
            bundle.api_key,
            event_type="data_transfer",
            source_ip="10.50.0.2",
            metadata={
                "host": "DB-01",
                "destination": "198.51.100.200:443",
                "bytes_out": 60_000_000,
            },
        )
        assert response.status_code == 201

    # The incident is raised by the second transfer (120 MB crosses the 100 MB
    # threshold); the third is still stored but suppressed by the dedup window.
    result = incidents(bundle, category="exfiltration")
    assert result["total"] == 1
    assert result["items"][0]["evidence"]["total_bytes"] == 120_000_000


# ---------------------------------------------------------------------------
# Dashboard catalog and filters
# ---------------------------------------------------------------------------
def test_dashboard_category_filter(bundle):
    for recipient in ("alice", "bob", "carol"):
        post_threat(
            bundle.client,
            bundle.api_key,
            event_type="phishing_reported",
            username=recipient,
            source_ip="192.0.2.80",
            metadata={"sender_domain": "evil.example", "url": "https://evil.example/x"},
        )

    assert incidents(bundle, category="phishing")["total"] == 1
    assert incidents(bundle, category="ransomware")["total"] == 0

    response = bundle.client.get(
        "/api/dashboard/incidents",
        headers=bundle.auth,
        query_string={"category": "not-a-category"},
    )
    assert response.status_code == 400


def test_overview_exposes_the_rule_catalog(bundle):
    overview = bundle.client.get(
        "/api/dashboard/overview", headers=bundle.auth
    ).get_json()

    names = {rule["name"] for rule in overview["rule_catalog"]}
    assert {"brute_force", "phishing_campaign", "ransomware_encryption_burst"} <= names
    assert len(names) == 16

    categories = {item["name"] for item in overview["categories"]}
    assert categories == {
        "credential_access",
        "phishing",
        "ransomware",
        "malware",
        "web_attack",
        "exfiltration",
    }

    event_types = {item["name"] for item in overview["event_types"]}
    assert "phishing_reported" in event_types
    assert "data_transfer" in event_types


def test_unknown_event_type_is_rejected(bundle):
    response = post_threat(
        bundle.client,
        bundle.api_key,
        event_type="ddos",
        username="john",
        source_ip="192.0.2.15",
    )
    assert response.status_code == 400
    assert "event_type must be one of" in response.get_json()["message"]
