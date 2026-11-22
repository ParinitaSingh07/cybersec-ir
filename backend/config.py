"""Configuration for the CyberSec IR backend.

Every value can be overridden through an environment variable so that no secret
or tuning parameter has to live in the source code. ``backend/.env`` is loaded
automatically when python-dotenv is installed (real environment variables always
win). See ``backend/.env.example`` for the full list.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
FRONTEND_DIR = PROJECT_ROOT / "frontend"
DEFAULT_DATABASE_PATH = BACKEND_DIR / "cybersec_ir.db"


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}") from exc


@dataclass
class DetectionConfig:
    """Thresholds used by the detection engine.

    All time windows are expressed in seconds. Changing a threshold changes how
    sensitive the corresponding rule is; the defaults are the ones documented
    in the README.
    """

    window_seconds: int = 60
    brute_force_threshold: int = 5
    password_spraying_threshold: int = 5
    repeated_failures_threshold: int = 3
    dedup_cooldown_seconds: int = 300
    max_events_scanned: int = 500

    def validate(self) -> None:
        if self.window_seconds <= 0:
            raise ValueError("DETECTION_WINDOW_SECONDS must be greater than 0")
        if self.brute_force_threshold < 2:
            raise ValueError("BRUTE_FORCE_THRESHOLD must be at least 2")
        if self.password_spraying_threshold < 2:
            raise ValueError("PASSWORD_SPRAY_THRESHOLD must be at least 2")
        if self.repeated_failures_threshold < 2:
            raise ValueError("REPEATED_FAILURE_THRESHOLD must be at least 2")
        if self.dedup_cooldown_seconds < 0:
            raise ValueError("DEDUP_COOLDOWN_SECONDS must be 0 or greater")
        if self.max_events_scanned < 10:
            raise ValueError("MAX_EVENTS_SCANNED must be at least 10")


@dataclass
class AppConfig:
    """Runtime configuration for the Flask application."""

    database_path: str = str(DEFAULT_DATABASE_PATH)
    dashboard_user: str | None = None
    dashboard_password: str | None = None
    max_content_length: int = 16 * 1024
    event_rate_limit: int = 120
    event_rate_window_seconds: int = 60
    allowed_clock_skew_seconds: int = 300
    detection: DetectionConfig = field(default_factory=DetectionConfig)

    @classmethod
    def from_env(cls) -> "AppConfig":
        try:  # optional dependency, listed in backend/requirements.txt
            from dotenv import load_dotenv

            load_dotenv(BACKEND_DIR / ".env")
        except ImportError:  # pragma: no cover - python-dotenv is installed in normal setups
            pass

        config = cls(
            database_path=os.getenv("DATABASE_PATH", str(DEFAULT_DATABASE_PATH)),
            dashboard_user=os.getenv("DASHBOARD_USER") or None,
            dashboard_password=os.getenv("DASHBOARD_PASSWORD") or None,
            max_content_length=_env_int("MAX_CONTENT_LENGTH_BYTES", 16 * 1024),
            event_rate_limit=_env_int("EVENT_RATE_LIMIT", 120),
            event_rate_window_seconds=_env_int("EVENT_RATE_WINDOW_SECONDS", 60),
            allowed_clock_skew_seconds=_env_int("ALLOWED_CLOCK_SKEW_SECONDS", 300),
            detection=DetectionConfig(
                window_seconds=_env_int("DETECTION_WINDOW_SECONDS", 60),
                brute_force_threshold=_env_int("BRUTE_FORCE_THRESHOLD", 5),
                password_spraying_threshold=_env_int("PASSWORD_SPRAY_THRESHOLD", 5),
                repeated_failures_threshold=_env_int("REPEATED_FAILURE_THRESHOLD", 3),
                dedup_cooldown_seconds=_env_int("DEDUP_COOLDOWN_SECONDS", 300),
                max_events_scanned=_env_int("MAX_EVENTS_SCANNED", 500),
            ),
        )
        config.detection.validate()
        return config
