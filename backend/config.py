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

    # Credential-access family (failed logins)
    window_seconds: int = 60
    brute_force_threshold: int = 5
    password_spraying_threshold: int = 5
    repeated_failures_threshold: int = 3
    stuffing_username_threshold: int = 5
    stuffing_ip_threshold: int = 5

    # Phishing family (reported emails)
    phishing_window_seconds: int = 600
    phishing_campaign_threshold: int = 3

    # Ransomware family (endpoint file and process telemetry)
    ransomware_window_seconds: int = 60
    ransomware_file_threshold: int = 50
    ransomware_extension_threshold: int = 3

    # Malware family (AV/EDR detections and process telemetry)
    malware_window_seconds: int = 1800
    malware_outbreak_threshold: int = 3

    # Web-attack family (HTTP requests and uploads)
    web_window_seconds: int = 60
    web_scan_threshold: int = 20

    # Exfiltration family (outbound transfers)
    exfiltration_window_seconds: int = 300
    exfiltration_bytes_threshold: int = 100_000_000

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
        if self.stuffing_username_threshold < 2:
            raise ValueError("STUFFING_USERNAME_THRESHOLD must be at least 2")
        if self.stuffing_ip_threshold < 2:
            raise ValueError("STUFFING_IP_THRESHOLD must be at least 2")
        if self.phishing_window_seconds <= 0:
            raise ValueError("PHISHING_WINDOW_SECONDS must be greater than 0")
        if self.phishing_campaign_threshold < 2:
            raise ValueError("PHISHING_CAMPAIGN_THRESHOLD must be at least 2")
        if self.ransomware_window_seconds <= 0:
            raise ValueError("RANSOMWARE_WINDOW_SECONDS must be greater than 0")
        if self.ransomware_file_threshold < 2:
            raise ValueError("RANSOMWARE_FILE_THRESHOLD must be at least 2")
        if self.ransomware_extension_threshold < 1:
            raise ValueError("RANSOMWARE_EXTENSION_THRESHOLD must be at least 1")
        if self.malware_window_seconds <= 0:
            raise ValueError("MALWARE_WINDOW_SECONDS must be greater than 0")
        if self.malware_outbreak_threshold < 2:
            raise ValueError("MALWARE_OUTBREAK_THRESHOLD must be at least 2")
        if self.web_window_seconds <= 0:
            raise ValueError("WEB_WINDOW_SECONDS must be greater than 0")
        if self.web_scan_threshold < 2:
            raise ValueError("WEB_SCAN_THRESHOLD must be at least 2")
        if self.exfiltration_window_seconds <= 0:
            raise ValueError("EXFILTRATION_WINDOW_SECONDS must be greater than 0")
        if self.exfiltration_bytes_threshold < 1:
            raise ValueError("EXFILTRATION_BYTES_THRESHOLD must be at least 1")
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
                stuffing_username_threshold=_env_int("STUFFING_USERNAME_THRESHOLD", 5),
                stuffing_ip_threshold=_env_int("STUFFING_IP_THRESHOLD", 5),
                phishing_window_seconds=_env_int("PHISHING_WINDOW_SECONDS", 600),
                phishing_campaign_threshold=_env_int("PHISHING_CAMPAIGN_THRESHOLD", 3),
                ransomware_window_seconds=_env_int("RANSOMWARE_WINDOW_SECONDS", 60),
                ransomware_file_threshold=_env_int("RANSOMWARE_FILE_THRESHOLD", 50),
                ransomware_extension_threshold=_env_int("RANSOMWARE_EXTENSION_THRESHOLD", 3),
                malware_window_seconds=_env_int("MALWARE_WINDOW_SECONDS", 1800),
                malware_outbreak_threshold=_env_int("MALWARE_OUTBREAK_THRESHOLD", 3),
                web_window_seconds=_env_int("WEB_WINDOW_SECONDS", 60),
                web_scan_threshold=_env_int("WEB_SCAN_THRESHOLD", 20),
                exfiltration_window_seconds=_env_int("EXFILTRATION_WINDOW_SECONDS", 300),
                exfiltration_bytes_threshold=_env_int("EXFILTRATION_BYTES_THRESHOLD", 100_000_000),
                dedup_cooldown_seconds=_env_int("DEDUP_COOLDOWN_SECONDS", 300),
                max_events_scanned=_env_int("MAX_EVENTS_SCANNED", 500),
            ),
        )
        config.detection.validate()
        return config
