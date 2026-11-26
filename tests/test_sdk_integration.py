"""Integration tests: SDK -> live backend -> demo website -> dashboard."""

from __future__ import annotations

import http.server
import sqlite3
import threading
from types import SimpleNamespace

import pytest
import requests
from werkzeug.serving import make_server

from backend import db as db_module
from backend.app import create_app
from cybersec_ir import CyberSecMonitor
from demo_website.app import create_app as create_demo_app
from support import DASHBOARD_PASSWORD, DASHBOARD_USER


@pytest.fixture
def live_backend(tmp_path):
    database_path = str(tmp_path / "live.db")
    app = create_app(
        {
            "database_path": database_path,
            "dashboard_user": DASHBOARD_USER,
            "dashboard_password": DASHBOARD_PASSWORD,
            "event_rate_limit": 1000,
        }
    )
    site_id, api_key = db_module.create_site(database_path, "demo-site", "Demo Website")

    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield SimpleNamespace(
            url=f"http://127.0.0.1:{server.server_port}",
            database_path=database_path,
            site_id=site_id,
            api_key=api_key,
            auth=(DASHBOARD_USER, DASHBOARD_PASSWORD),
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_sdk_reports_delivery_failure_without_raising():
    monitor = CyberSecMonitor(
        api_url="http://127.0.0.1:1", api_key="csir_unreachable", timeout=0.2, max_retries=0
    )
    result = monitor.log_login(username="john", status="failed", source_ip="192.0.2.15")
    assert result.delivered is False
    assert result.error


def test_sdk_rejects_password_arguments_implicitly():
    # The SDK has no password parameter at all: passing one must fail loudly
    # instead of being silently forwarded.
    monitor = CyberSecMonitor(api_url="http://127.0.0.1:1", api_key="key", max_retries=0)
    with pytest.raises(TypeError):
        monitor.log_login(username="john", status="failed", source_ip="192.0.2.15", password="x")


def test_demo_website_triggers_real_brute_force_incident(live_backend, tmp_path):
    demo_app = create_demo_app(
        {
            "DATABASE_PATH": str(tmp_path / "demo.db"),
            "SECRET_KEY": "test-secret",
            "CYBERSEC_API_URL": live_backend.url,
            "CYBERSEC_API_KEY": live_backend.api_key,
            "CYBERSEC_SITE_ID": live_backend.site_id,
        }
    )
    client = demo_app.test_client()

    register = client.post(
        "/register",
        data={
            "username": "john",
            "password": "correct-horse-battery",
            "confirm_password": "correct-horse-battery",
        },
        follow_redirects=True,
    )
    assert register.status_code == 200

    for _ in range(5):
        failed = client.post(
            "/login", data={"username": "john", "password": "wrong-password"}
        )
        assert failed.status_code == 401

    incidents = requests.get(
        f"{live_backend.url}/api/dashboard/incidents",
        auth=live_backend.auth,
        timeout=5,
    ).json()
    brute = [item for item in incidents["items"] if item["rule_name"] == "brute_force"]
    assert len(brute) == 1

    incident = brute[0]
    assert incident["severity"] == "high"
    assert incident["site_id"] == live_backend.site_id
    assert incident["status"] == "open"
    assert incident["source_ip"] == "127.0.0.1"
    assert incident["evidence"]["failed_attempts"] == 5
    assert len(incident["evidence"]["event_ids"]) == 5
    assert incident["evidence"]["usernames"] == ["john"]

    # A correct password still records an informational event and does not
    # create another high-severity incident.
    success = client.post(
        "/login",
        data={"username": "john", "password": "correct-horse-battery"},
        follow_redirects=True,
    )
    assert success.status_code == 200

    events = requests.get(
        f"{live_backend.url}/api/dashboard/events",
        params={"event_type": "login_success"},
        auth=live_backend.auth,
        timeout=5,
    ).json()
    assert events["total"] == 1
    assert events["items"][0]["username"] == "john"

    incidents_after = requests.get(
        f"{live_backend.url}/api/dashboard/incidents",
        auth=live_backend.auth,
        timeout=5,
    ).json()
    assert len([i for i in incidents_after["items"] if i["rule_name"] == "brute_force"]) == 1

    # The demo password is never transmitted or stored by the monitoring side.
    with sqlite3.connect(live_backend.database_path) as connection:
        rows = connection.execute("SELECT metadata_json FROM events").fetchall()
    assert all("password" not in (row[0] or "").lower() for row in rows)


def test_sdk_does_not_follow_redirects(live_backend):
    # Spin up a tiny redirect shim on an ephemeral port that 302s to a
    # different handler on the same shim. The shim records whether it ever
    # received the API key on the redirected-to path.
    import threading

    leak_log: list[str] = []

    class Shim(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", f"{self.server.server_address[0]}:{self.server.server_port}/leak")
                self.end_headers()
            elif self.path == "/leak":
                leak_log.append(
                    self.headers.get("X-API-Key", "") or "(missing)"
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"event_id": 1}')
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args) -> None:
            return

    shim = http.server.HTTPServer(("127.0.0.1", 0), Shim)
    thread = threading.Thread(target=shim.serve_forever, daemon=True)
    thread.start()
    try:
        monitor = CyberSecMonitor(
            api_url=f"http://127.0.0.1:{shim.server_port}",
            api_key="csir_secret_redirected",
            site_id=live_backend.site_id,
            timeout=2.0,
            max_retries=0,
        )
        result = monitor.log_login(
            username="john", status="failed", source_ip="192.0.2.15"
        )
        assert result.delivered is False
        # The client must not have followed the redirect to /leak, so the
        # API key must not have reached the redirected handler.
        assert leak_log == [], f"SDK followed a redirect: {leak_log!r}"
    finally:
        shim.shutdown()
        thread.join(timeout=5)
