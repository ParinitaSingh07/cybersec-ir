from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from backend import db as db_module  # noqa: E402
from backend.app import create_app  # noqa: E402
from support import DASHBOARD_PASSWORD, DASHBOARD_USER, basic_auth_headers  # noqa: E402


@pytest.fixture
def bundle(tmp_path):
    database_path = str(tmp_path / "cybersec.db")
    app = create_app(
        {
            "database_path": database_path,
            "dashboard_user": DASHBOARD_USER,
            "dashboard_password": DASHBOARD_PASSWORD,
            "event_rate_limit": 1000,
        }
    )
    app.config.update(TESTING=True)
    site_id, api_key = db_module.create_site(database_path, "demo-site", "Demo Website")
    return SimpleNamespace(
        app=app,
        client=app.test_client(),
        cfg=app.extensions["cybersec_config"],
        database_path=database_path,
        site_id=site_id,
        api_key=api_key,
        auth=basic_auth_headers(),
    )
