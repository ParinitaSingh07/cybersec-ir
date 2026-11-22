"""Shared test helpers (not a test module)."""

from __future__ import annotations

import base64
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.timeutils import format_ts, utcnow  # noqa: E402

DASHBOARD_USER = "test-analyst"
DASHBOARD_PASSWORD = "test-password"


def basic_auth_headers(
    username: str = DASHBOARD_USER, password: str = DASHBOARD_PASSWORD
) -> dict[str, str]:
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def event_payload(**overrides):
    payload = {
        "site_id": "demo-site",
        "event_type": "login_failed",
        "username": "john",
        "source_ip": "192.0.2.15",
        "timestamp": format_ts(utcnow()),
    }
    payload.update(overrides)
    return payload


def post_event(client, api_key: str, **overrides):
    return client.post(
        "/api/events",
        json=event_payload(**overrides),
        headers={"X-API-Key": api_key},
    )
