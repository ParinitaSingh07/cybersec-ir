"""Tests for the event ingestion API, dashboard API and persistence."""

from __future__ import annotations

import sqlite3
from datetime import timedelta

from backend import db as db_module
from backend.app import create_app
from backend.timeutils import format_ts, utcnow
from support import (
    DASHBOARD_PASSWORD,
    DASHBOARD_USER,
    basic_auth_headers,
    post_event,
)


def _events_total(bundle, **params):
    response = bundle.client.get(
        "/api/dashboard/overview", headers=bundle.auth, query_string=params
    )
    assert response.status_code == 200
    return response.get_json()["stats"]["total_events"]


def _incidents(bundle, **params):
    response = bundle.client.get(
        "/api/dashboard/incidents", headers=bundle.auth, query_string=params
    )
    assert response.status_code == 200
    return response.get_json()


# ---------------------------------------------------------------------------
# Public routes and dashboard protection
# ---------------------------------------------------------------------------
def test_health_is_public(bundle):
    response = bundle.client.get("/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_dashboard_routes_require_basic_auth(bundle):
    assert bundle.client.get("/api/dashboard/overview").status_code == 401
    assert bundle.client.get("/").status_code == 401
    assert bundle.client.get("/api/dashboard/incidents").status_code == 401

    response = bundle.client.get("/api/dashboard/overview", headers=bundle.auth)
    assert response.status_code == 200


def test_wrong_dashboard_password_is_rejected(bundle):
    response = bundle.client.get(
        "/api/dashboard/overview",
        headers=basic_auth_headers(password="not-the-password"),
    )
    assert response.status_code == 401


def test_malformed_basic_auth_header_is_rejected_not_500(bundle):
    # A malformed Basic credential must yield 401, never a 500.
    for header in ("Basic !!!", "Basic !!", "Basic ", "Basic YWJj=", "Basic invalid==="):
        response = bundle.client.get(
            "/api/dashboard/overview",
            headers={"Authorization": header},
        )
        assert response.status_code == 401, f"unexpected status for {header!r}: {response.status_code}"


def test_non_json_event_body_is_rejected_with_400(bundle):
    # The ingestion endpoint must reject a non-JSON body as 400 (invalid_json),
    # not let it fall through to a 500.
    responses = []
    responses.append(
        bundle.client.post(
            "/api/events",
            data="not json",
            content_type="text/plain",
            headers={"X-API-Key": bundle.api_key},
        )
    )
    responses.append(
        bundle.client.post(
            "/api/events",
            data="",
            content_type="application/json",
            headers={"X-API-Key": bundle.api_key},
        )
    )
    responses.append(
        bundle.client.post(
            "/api/events",
            data="   ",
            content_type="application/json",
            headers={"X-API-Key": bundle.api_key},
        )
    )
    assert all(response.status_code == 400 for response in responses)
    assert all(
        response.get_json()["error"] == "invalid_json" for response in responses
    )
    assert _events_total(bundle) == 0


def test_malformed_json_event_body_is_rejected_with_400(bundle):
    # JSON that parses but is not an object is rejected before storage.
    response = bundle.client.post(
        "/api/events",
        data='[1, 2, 3]',
        content_type="application/json",
        headers={"X-API-Key": bundle.api_key},
    )
    assert response.status_code == 400
    assert _events_total(bundle) == 0


# ---------------------------------------------------------------------------
# Event ingestion validation
# ---------------------------------------------------------------------------
def test_invalid_api_key_is_rejected_and_nothing_is_stored(bundle):
    response = post_event(bundle.client, "csir_this_key_is_wrong")
    assert response.status_code == 401
    assert _events_total(bundle) == 0


def test_missing_api_key_is_rejected(bundle):
    response = bundle.client.post("/api/events", json={})
    assert response.status_code == 401


def test_missing_source_ip_is_rejected(bundle):
    payload = {
        "event_type": "login_failed",
        "username": "john",
        "timestamp": format_ts(utcnow()),
    }
    response = bundle.client.post(
        "/api/events", json=payload, headers={"X-API-Key": bundle.api_key}
    )
    assert response.status_code == 400
    assert "source_ip" in response.get_json()["message"]


def test_invalid_source_ip_is_rejected(bundle):
    response = post_event(bundle.client, bundle.api_key, source_ip="not-an-ip")
    assert response.status_code == 400
    assert _events_total(bundle) == 0


def test_site_id_mismatch_is_rejected(bundle):
    response = post_event(bundle.client, bundle.api_key, site_id="someone-elses-site")
    assert response.status_code == 400


def test_password_fields_cannot_be_sent_or_stored(bundle):
    response = post_event(
        bundle.client, bundle.api_key, metadata={"password": "hunter2"}
    )
    assert response.status_code == 400
    assert "credential material" in response.get_json()["message"]

    response = post_event(bundle.client, bundle.api_key, password="hunter2")
    assert response.status_code == 400

    assert _events_total(bundle) == 0
    with sqlite3.connect(bundle.database_path) as connection:
        rows = connection.execute("SELECT metadata_json FROM events").fetchall()
    assert all("hunter2" not in (row[0] or "") for row in rows)


def test_unknown_fields_are_rejected(bundle):
    response = post_event(bundle.client, bundle.api_key, attack_type="DDoS")
    assert response.status_code == 400
    assert "Unexpected field" in response.get_json()["message"]


def test_event_metadata_is_stored(bundle):
    response = post_event(
        bundle.client, bundle.api_key, metadata={"endpoint": "/login", "attempt": 1}
    )
    assert response.status_code == 201
    events = bundle.client.get("/api/dashboard/events", headers=bundle.auth).get_json()
    assert events["total"] == 1
    assert events["items"][0]["metadata"] == {"endpoint": "/login", "attempt": 1}


def test_payload_size_limit(tmp_path):
    database_path = str(tmp_path / "size.db")
    app = create_app(
        {
            "database_path": database_path,
            "dashboard_user": DASHBOARD_USER,
            "dashboard_password": DASHBOARD_PASSWORD,
            "max_content_length": 1024,
        }
    )
    _, api_key = db_module.create_site(database_path, "demo-site", "Demo")
    client = app.test_client()
    response = client.post(
        "/api/events",
        data="x" * 5000,
        content_type="application/json",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 413


def test_event_rate_limit(tmp_path):
    database_path = str(tmp_path / "rate.db")
    app = create_app(
        {
            "database_path": database_path,
            "dashboard_user": DASHBOARD_USER,
            "dashboard_password": DASHBOARD_PASSWORD,
            "event_rate_limit": 2,
            "event_rate_window_seconds": 60,
        }
    )
    _, api_key = db_module.create_site(database_path, "demo-site", "Demo")
    client = app.test_client()

    assert post_event(client, api_key, username="a").status_code == 201
    assert post_event(client, api_key, username="b").status_code == 201
    assert post_event(client, api_key, username="c").status_code == 429


# ---------------------------------------------------------------------------
# Detection through the real API
# ---------------------------------------------------------------------------
def test_successful_login_is_informational_only(bundle):
    response = post_event(bundle.client, bundle.api_key, event_type="login_success")
    assert response.status_code == 201
    assert response.get_json()["incidents_created"] == []

    overview = bundle.client.get("/api/dashboard/overview", headers=bundle.auth).get_json()
    assert overview["stats"]["total_events"] == 1
    assert overview["stats"]["total_incidents"] == 0


def test_five_failed_logins_create_brute_force_incident(bundle):
    responses = [
        post_event(bundle.client, bundle.api_key, username="john") for _ in range(5)
    ]
    assert all(response.status_code == 201 for response in responses)
    created_rules = [item["rule"] for item in responses[-1].get_json()["incidents_created"]]
    assert "brute_force" in created_rules

    incidents = _incidents(bundle)
    brute = [item for item in incidents["items"] if item["rule_name"] == "brute_force"]
    assert len(brute) == 1
    incident = brute[0]
    assert incident["severity"] == "high"
    assert incident["status"] == "open"
    assert incident["source_ip"] == "192.0.2.15"
    assert incident["evidence"]["failed_attempts"] == 5
    assert len(incident["evidence"]["event_ids"]) == 5
    assert incident["evidence"]["timeline"]


def test_five_usernames_create_password_spraying_incident(bundle):
    for index in range(5):
        response = post_event(
            bundle.client, bundle.api_key, username=f"sprayed-user-{index}"
        )
        assert response.status_code == 201

    incidents = _incidents(bundle)
    spraying = [
        item for item in incidents["items"] if item["rule_name"] == "password_spraying"
    ]
    assert len(spraying) == 1
    assert spraying[0]["evidence"]["distinct_username_count"] == 5


def test_three_failures_create_repeated_failures_incident(bundle):
    for _ in range(3):
        response = post_event(bundle.client, bundle.api_key, username="john")
        assert response.status_code == 201

    incidents = _incidents(bundle, rule="repeated_failures")
    assert incidents["total"] == 1
    assert incidents["items"][0]["severity"] == "medium"


def test_duplicate_incidents_are_suppressed(bundle):
    for _ in range(5):
        post_event(bundle.client, bundle.api_key, username="john")

    before = _incidents(bundle)
    brute_before = [item for item in before["items"] if item["rule_name"] == "brute_force"]
    assert len(brute_before) == 1

    extra = post_event(bundle.client, bundle.api_key, username="john")
    assert extra.status_code == 201
    assert extra.get_json()["incidents_created"] == []

    after = _incidents(bundle)
    brute_after = [item for item in after["items"] if item["rule_name"] == "brute_force"]
    assert len(brute_after) == 1
    assert after["total"] == before["total"]


def test_out_of_window_attempts_do_not_create_incidents(bundle):
    start = utcnow() - timedelta(minutes=15)
    for index in range(5):
        timestamp = format_ts(start + timedelta(seconds=index * 180))
        response = post_event(
            bundle.client, bundle.api_key, username="john", timestamp=timestamp
        )
        assert response.status_code == 201

    assert _incidents(bundle)["total"] == 0


# ---------------------------------------------------------------------------
# Dashboard filtering and investigation workflow
# ---------------------------------------------------------------------------
def test_dashboard_filters_and_statistics(bundle):
    for _ in range(5):
        post_event(bundle.client, bundle.api_key, username="john")
    post_event(bundle.client, bundle.api_key, event_type="login_success", username="john")

    overview = bundle.client.get("/api/dashboard/overview", headers=bundle.auth).get_json()
    assert overview["stats"]["total_events"] == 6
    assert overview["stats"]["total_incidents"] == 2  # brute_force + repeated_failures
    assert overview["stats"]["high_severity"] == 1
    assert overview["stats"]["open"] == 2
    assert overview["sites"][0]["site_id"] == "demo-site"
    assert {row["rule_name"] for row in overview["incidents_by_rule"]} == {
        "brute_force",
        "repeated_failures",
    }

    assert _incidents(bundle, status="open")["total"] == 2
    assert _incidents(bundle, status="resolved")["total"] == 0
    assert _incidents(bundle, severity="high")["total"] == 1
    assert _incidents(bundle, rule="repeated_failures")["total"] == 1
    assert _incidents(bundle, site_id="other-site")["total"] == 0


def test_incident_investigation_and_resolution(bundle):
    for _ in range(5):
        post_event(bundle.client, bundle.api_key, username="john")
    incident = _incidents(bundle, rule="brute_force")["items"][0]

    response = bundle.client.put(
        f"/api/dashboard/incidents/{incident['id']}",
        json={"status": "investigating"},
        headers=bundle.auth,
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "investigating"

    response = bundle.client.put(
        f"/api/dashboard/incidents/{incident['id']}",
        json={"status": "resolved"},
        headers=bundle.auth,
    )
    assert response.status_code == 200
    assert response.get_json()["resolved_at"] is not None

    details = bundle.client.get(
        f"/api/dashboard/incidents/{incident['id']}", headers=bundle.auth
    )
    assert details.status_code == 200
    assert details.get_json()["status"] == "resolved"

    invalid = bundle.client.put(
        f"/api/dashboard/incidents/{incident['id']}",
        json={"status": "deleted"},
        headers=bundle.auth,
    )
    assert invalid.status_code == 400

    missing = bundle.client.put(
        "/api/dashboard/incidents/99999",
        json={"status": "resolved"},
        headers=bundle.auth,
    )
    assert missing.status_code == 404


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------
def test_database_persistence_across_app_restarts(bundle):
    post_event(bundle.client, bundle.api_key, username="john")

    restarted = create_app(
        {
            "database_path": bundle.database_path,
            "dashboard_user": DASHBOARD_USER,
            "dashboard_password": DASHBOARD_PASSWORD,
        }
    )
    client = restarted.test_client()

    # The site, its key and its event survived the restart.
    assert post_event(client, bundle.api_key, username="john").status_code == 201
    overview = client.get("/api/dashboard/overview", headers=bundle.auth).get_json()
    assert overview["stats"]["total_events"] == 2
    assert overview["sites"][0]["site_id"] == "demo-site"
