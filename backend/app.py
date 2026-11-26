"""CyberSec IR Flask application.

Public routes
-------------
``GET  /health``                    liveness check
``POST /api/events``                authenticated event ingestion (X-API-Key)

Dashboard routes (HTTP Basic auth, configured via environment variables)
------------------------------------------------------------------------
``GET  /``                                     dashboard single-page app
``GET  /api/dashboard/overview``               statistics from stored records
``GET  /api/dashboard/incidents``              filtered incident list
``GET  /api/dashboard/incidents/<id>``         one incident with evidence
``PUT  /api/dashboard/incidents/<id>``         update investigation status
``GET  /api/dashboard/events``                 recent authentication events

There is no "simulate" endpoint: every incident is derived from events that
were actually received and stored.
"""

from __future__ import annotations

import logging
import sqlite3
from typing import Any

from flask import Flask, jsonify, request, send_from_directory

from backend import db, pipeline
from backend.auth import (
    RateLimiter,
    unauthorized_response,
    verify_basic_auth,
)
from backend.config import AppConfig, FRONTEND_DIR
from backend.detection import CATEGORY_LABELS, EVENT_LABELS, RULE_CATALOG
from backend.timeutils import format_ts, utcnow
from backend.validation import (
    ALLOWED_EVENT_TYPES,
    ValidationError,
    validate_event_payload,
)

log = logging.getLogger(__name__)


def _apply_overrides(config: AppConfig, overrides: dict[str, Any] | None) -> None:
    for key, value in (overrides or {}).items():
        if not hasattr(config, key):
            raise ValueError(f"Unknown configuration key: {key}")
        if key == "detection" and isinstance(value, dict):
            for detection_key, detection_value in value.items():
                if not hasattr(config.detection, detection_key):
                    raise ValueError(f"Unknown detection setting: {detection_key}")
                setattr(config.detection, detection_key, detection_value)
        else:
            setattr(config, key, value)
    config.detection.validate()


def _int_arg(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, min(value, maximum))


def create_app(config: dict[str, Any] | None = None) -> Flask:
    app_config = AppConfig.from_env()
    _apply_overrides(app_config, config)
    db.init_db(app_config.database_path)

    app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")
    app.config["MAX_CONTENT_LENGTH"] = app_config.max_content_length
    app.extensions["cybersec_config"] = app_config
    app.extensions["event_rate_limiter"] = RateLimiter(
        app_config.event_rate_limit, app_config.event_rate_window_seconds
    )

    # ------------------------------------------------------------------
    # Cross-cutting concerns
    # ------------------------------------------------------------------
    @app.before_request
    def protect_dashboard():  # type: ignore[no-untyped-def]
        # The ingestion API authenticates with its own site API key, and a
        # health check must stay reachable for load balancers.
        if request.path == "/health" or request.path == "/api/events":
            return None

        if not app_config.dashboard_user or not app_config.dashboard_password:
            return (
                jsonify(
                    {
                        "error": "dashboard_auth_not_configured",
                        "message": (
                            "Dashboard access is disabled until DASHBOARD_USER and "
                            "DASHBOARD_PASSWORD are set (see backend/.env.example)."
                        ),
                    }
                ),
                503,
            )

        if verify_basic_auth(
            request.headers.get("Authorization"),
            app_config.dashboard_user,
            app_config.dashboard_password,
        ):
            return None
        return unauthorized_response()

    @app.after_request
    def security_headers(response):  # type: ignore[no-untyped-def]
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(413)
    def payload_too_large(_error):  # type: ignore[no-untyped-def]
        return (
            jsonify(
                {
                    "error": "payload_too_large",
                    "message": (
                        "Request body exceeds the configured limit of "
                        f"{app_config.max_content_length} bytes."
                    ),
                }
            ),
            413,
        )

    @app.errorhandler(500)
    def internal_error(_error):  # type: ignore[no-untyped-def]
        log.exception("Unhandled server error on %s", request.path)
        if request.path.startswith("/api/"):
            return jsonify({"error": "internal_error", "message": "Unexpected server error."}), 500
        return "Internal server error", 500

    # ------------------------------------------------------------------
    # Public routes
    # ------------------------------------------------------------------
    @app.get("/health")
    def health():  # type: ignore[no-untyped-def]
        return jsonify({"status": "ok", "service": "cybersec-ir", "time": format_ts(utcnow())})

    @app.post("/api/events")
    def ingest_event():  # type: ignore[no-untyped-def]
        api_key = (request.headers.get("X-API-Key") or "").strip()
        if not api_key:
            return (
                jsonify(
                    {
                        "error": "missing_api_key",
                        "message": "Send your site API key in the X-API-Key header.",
                    }
                ),
                401,
            )

        site = db.get_site_by_api_key(app_config.database_path, api_key)
        if site is None:
            return jsonify({"error": "invalid_api_key", "message": "Invalid API key."}), 401

        limiter: RateLimiter = app.extensions["event_rate_limiter"]
        if not limiter.allow(site["site_id"]):
            return (
                jsonify(
                    {
                        "error": "rate_limited",
                        "message": "Too many events for this site; slow down and retry.",
                    }
                ),
                429,
            )

        payload = request.get_json(silent=True)
        if payload is None:
            return (
                jsonify(
                    {
                        "error": "invalid_json",
                        "message": "Request body must be valid JSON.",
                    }
                ),
                400,
            )

        try:
            event = validate_event_payload(
                payload,
                authenticated_site_id=site["site_id"],
                now=utcnow(),
                max_future_skew_seconds=app_config.allowed_clock_skew_seconds,
            )
        except ValidationError as exc:
            return jsonify({"error": "invalid_event", "message": str(exc)}), 400

        try:
            event_id = db.insert_event(
                app_config.database_path,
                site_id=site["site_id"],
                event_type=event["event_type"],
                username=event["username"],
                source_ip=event["source_ip"],
                occurred_at=event["occurred_at"],
                metadata=event["metadata"],
            )
            created = pipeline.process_event(app_config, site["site_id"], event)
        except sqlite3.Error:
            log.exception("Database error while ingesting event for site %s", site["site_id"])
            return jsonify({"error": "storage_error", "message": "Could not store event."}), 500

        return (
            jsonify(
                {
                    "event_id": event_id,
                    "site_id": site["site_id"],
                    "received_at": format_ts(utcnow()),
                    "incidents_created": created,
                }
            ),
            201,
        )

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------
    @app.get("/")
    def dashboard_index():  # type: ignore[no-untyped-def]
        response = send_from_directory(str(FRONTEND_DIR), "index.html")
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/dashboard/overview")
    def dashboard_overview():  # type: ignore[no-untyped-def]
        site_id = request.args.get("site_id") or None
        data = db.overview(app_config.database_path, site_id)
        # The rule catalog lets the dashboard show labels, categories and
        # ATT&CK techniques without duplicating them in JavaScript.
        data["rule_catalog"] = [
            {
                "name": rule.name,
                "label": rule.label,
                "category": rule.category,
                "category_label": rule.category_label,
                "severity": rule.severity,
                "mitre": rule.mitre,
                "summary": rule.summary,
            }
            for rule in RULE_CATALOG.values()
        ]
        data["categories"] = [
            {"name": name, "label": label}
            for name, label in CATEGORY_LABELS.items()
        ]
        data["event_types"] = [
            {"name": name, "label": label} for name, label in EVENT_LABELS.items()
        ]
        return jsonify(data)

    @app.get("/api/dashboard/incidents")
    def dashboard_incidents():  # type: ignore[no-untyped-def]
        status = request.args.get("status") or None
        if status and status not in db.INCIDENT_STATUSES:
            return (
                jsonify({"error": "invalid_status", "message": "Unknown incident status."}),
                400,
            )
        severity = request.args.get("severity") or None
        if severity and severity not in db.SEVERITIES:
            return jsonify({"error": "invalid_severity", "message": "Unknown severity."}), 400

        category = request.args.get("category") or None
        if category and category not in CATEGORY_LABELS:
            return (
                jsonify({"error": "invalid_category", "message": "Unknown incident category."}),
                400,
            )

        limit = _int_arg("limit", 100, 1, 200)
        offset = _int_arg("offset", 0, 0, 100_000)
        items, total = db.list_incidents(
            app_config.database_path,
            site_id=request.args.get("site_id") or None,
            status=status,
            severity=severity,
            category=category,
            rule=request.args.get("rule") or None,
            limit=limit,
            offset=offset,
        )
        return jsonify({"items": items, "total": total, "limit": limit, "offset": offset})

    @app.get("/api/dashboard/incidents/<int:incident_id>")
    def dashboard_incident(incident_id: int):  # type: ignore[no-untyped-def]
        incident = db.get_incident(app_config.database_path, incident_id)
        if incident is None:
            return jsonify({"error": "not_found", "message": "Incident not found."}), 404
        return jsonify(incident)

    @app.put("/api/dashboard/incidents/<int:incident_id>")
    def dashboard_update_incident(incident_id: int):  # type: ignore[no-untyped-def]
        payload = request.get_json(silent=True) or {}
        status = payload.get("status")
        if status not in db.INCIDENT_STATUSES:
            return (
                jsonify(
                    {
                        "error": "invalid_status",
                        "message": "status must be one of: "
                        + ", ".join(db.INCIDENT_STATUSES),
                    }
                ),
                400,
            )
        incident = db.update_incident_status(app_config.database_path, incident_id, status)
        if incident is None:
            return jsonify({"error": "not_found", "message": "Incident not found."}), 404
        return jsonify(incident)

    @app.get("/api/dashboard/events")
    def dashboard_events():  # type: ignore[no-untyped-def]
        event_type = request.args.get("event_type") or None
        if event_type and event_type not in ALLOWED_EVENT_TYPES:
            return (
                jsonify({"error": "invalid_event_type", "message": "Unknown event type."}),
                400,
            )
        limit = _int_arg("limit", 100, 1, 200)
        offset = _int_arg("offset", 0, 0, 100_000)
        items, total = db.list_events(
            app_config.database_path,
            site_id=request.args.get("site_id") or None,
            event_type=event_type,
            limit=limit,
            offset=offset,
        )
        return jsonify({"items": items, "total": total, "limit": limit, "offset": offset})

    return app


if __name__ == "__main__":  # pragma: no cover - convenience entry point
    import os

    logging.basicConfig(level=logging.INFO)
    application = create_app()
    application.run(
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "5000")),
        debug=os.getenv("FLASK_DEBUG") == "1",
    )
