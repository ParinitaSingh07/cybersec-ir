"""SQLite persistence layer.

Every function opens a short-lived connection, which keeps the code easy to
follow and safe to use from Flask's request threads. The database path is a
parameter rather than a global so tests can use temporary databases.
"""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from backend.timeutils import format_ts, utcnow

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"

INCIDENT_STATUSES = ("open", "investigating", "resolved")
SEVERITIES = ("critical", "high", "medium", "low")

# "High severity" on the dashboard means high or critical: a critical finding
# must never be hidden from the headline number.
HIGH_SEVERITY_CLAUSE = "severity IN ('high', 'critical')"
SITE_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")


class SiteAlreadyExistsError(ValueError):
    """Raised when registering a site_id that is already taken."""


def hash_api_key(api_key: str) -> str:
    """One-way hash of a site API key. The raw key is never stored."""
    return sha256(api_key.encode("utf-8")).hexdigest()


def connect(database_path: str) -> sqlite3.Connection:
    Path(database_path).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database_path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db(database_path: str) -> None:
    """Create the database file and tables if they do not exist yet."""
    with closing(connect(database_path)) as connection:
        connection.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        if _migrate(connection):
            _backfill_incident_metadata(connection)
        # Created here rather than in schema.sql: an older database only gains
        # the category column during the migration above.
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_incidents_category "
            "ON incidents (category, created_at)"
        )
        connection.commit()


def _migrate(connection: sqlite3.Connection) -> bool:
    """Add columns introduced after the first release to an existing database.

    ``ALTER TABLE ... ADD COLUMN`` has no ``IF NOT EXISTS`` in SQLite, so the
    current columns are read first. Running this on every start is harmless.
    Returns ``True`` when at least one column had to be added.
    """
    existing = {
        row["name"] for row in connection.execute("PRAGMA table_info(incidents)")
    }
    additions = {
        "category": "TEXT NOT NULL DEFAULT 'credential_access'",
        "mitre_technique": "TEXT NOT NULL DEFAULT ''",
    }
    added = False
    for column, definition in additions.items():
        if column not in existing:
            connection.execute(f"ALTER TABLE incidents ADD COLUMN {column} {definition}")
            added = True
    return added


def _backfill_incident_metadata(connection: sqlite3.Connection) -> None:
    """Fill category/ATT&CK for incidents created before those columns existed."""
    # Imported here so db.py stays independent of the rule engine at import time.
    from backend.detection import RULE_CATALOG

    for rule in RULE_CATALOG.values():
        connection.execute(
            "UPDATE incidents SET category = ?, mitre_technique = ? "
            "WHERE rule_name = ? AND (mitre_technique = '' OR category != ?)",
            (rule.category, rule.mitre, rule.name, rule.category),
        )


# ---------------------------------------------------------------------------
# Sites
# ---------------------------------------------------------------------------
def create_site(database_path: str, site_id: str, name: str | None = None) -> tuple[str, str]:
    """Register a website and return ``(site_id, api_key)``.

    The API key is shown exactly once: only its SHA-256 hash is persisted.
    """
    site_id = (site_id or "").strip()
    if not SITE_ID_PATTERN.match(site_id):
        raise ValueError(
            "site_id must be 2-64 characters: lowercase letters, numbers, dot, dash or underscore"
        )
    display_name = (name or site_id).strip() or site_id
    api_key = "csir_" + secrets.token_urlsafe(32)
    created_at = format_ts(utcnow())
    try:
        with closing(connect(database_path)) as connection, connection:
            connection.execute(
                "INSERT INTO sites (site_id, name, api_key_hash, created_at, is_active) "
                "VALUES (?, ?, ?, ?, 1)",
                (site_id, display_name, hash_api_key(api_key), created_at),
            )
    except sqlite3.IntegrityError as exc:
        raise SiteAlreadyExistsError(f"Site '{site_id}' is already registered") from exc
    return site_id, api_key


def rotate_site_key(database_path: str, site_id: str) -> str | None:
    """Generate a new API key for an existing site. Returns ``None`` if unknown."""
    api_key = "csir_" + secrets.token_urlsafe(32)
    with closing(connect(database_path)) as connection, connection:
        cursor = connection.execute(
            "UPDATE sites SET api_key_hash = ? WHERE site_id = ?",
            (hash_api_key(api_key), site_id),
        )
        if cursor.rowcount == 0:
            return None
    return api_key


def get_site_by_api_key(database_path: str, api_key: str) -> dict[str, Any] | None:
    with closing(connect(database_path)) as connection:
        row = connection.execute(
            "SELECT site_id, name, created_at FROM sites "
            "WHERE api_key_hash = ? AND is_active = 1",
            (hash_api_key(api_key),),
        ).fetchone()
    return dict(row) if row else None


# One query for "every site with its totals", shared by the CLI and the dashboard.
_SITE_SUMMARY_SQL = """
    SELECT s.site_id,
           s.name,
           s.created_at,
           (SELECT COUNT(*) FROM events e WHERE e.site_id = s.site_id)    AS event_count,
           (SELECT COUNT(*) FROM incidents i WHERE i.site_id = s.site_id) AS incident_count
    FROM sites s
    ORDER BY s.name
"""


def list_sites(database_path: str) -> list[dict[str, Any]]:
    with closing(connect(database_path)) as connection:
        rows = connection.execute(_SITE_SUMMARY_SQL).fetchall()
    return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------
def insert_event(
    database_path: str,
    *,
    site_id: str,
    event_type: str,
    username: str,
    source_ip: str,
    occurred_at: datetime,
    metadata: dict[str, Any] | None = None,
) -> int:
    metadata_json = json.dumps(metadata, sort_keys=True) if metadata else None
    with closing(connect(database_path)) as connection, connection:
        cursor = connection.execute(
            """
            INSERT INTO events
                (site_id, event_type, username, source_ip, occurred_at, received_at, metadata_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                site_id,
                event_type,
                username,
                source_ip,
                format_ts(occurred_at),
                format_ts(utcnow()),
                metadata_json,
            ),
        )
        return int(cursor.lastrowid)


def fetch_events_by_types(
    database_path: str,
    site_id: str,
    event_types: list[str],
    window_start_iso: str,
    window_end_iso: str,
    limit: int,
) -> list[dict[str, Any]]:
    """Stored events of the requested types inside a site and time window."""
    if not event_types:
        return []
    placeholders = ", ".join("?" for _ in event_types)
    with closing(connect(database_path)) as connection:
        rows = connection.execute(
            f"""
            SELECT id, site_id, event_type, username, source_ip, occurred_at, metadata_json
            FROM events
            WHERE site_id = ?
              AND event_type IN ({placeholders})
              AND occurred_at >= ?
              AND occurred_at <= ?
            ORDER BY occurred_at ASC, id ASC
            LIMIT ?
            """,
            (site_id, *event_types, window_start_iso, window_end_iso, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
    event = dict(row)
    raw_metadata = event.pop("metadata_json", None)
    try:
        event["metadata"] = json.loads(raw_metadata) if raw_metadata else {}
    except (TypeError, ValueError):
        event["metadata"] = {}
    return event


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------
def _row_to_incident(row: sqlite3.Row) -> dict[str, Any]:
    incident = dict(row)
    raw_evidence = incident.pop("evidence_json", None)
    try:
        incident["evidence"] = json.loads(raw_evidence) if raw_evidence else {}
    except (TypeError, ValueError):
        incident["evidence"] = {}
    return incident


def insert_incident(
    database_path: str,
    *,
    site_id: str,
    rule_name: str,
    severity: str,
    title: str,
    description: str,
    source_ip: str | None,
    username: str | None,
    evidence: dict[str, Any],
    dedup_key: str,
    category: str = "credential_access",
    mitre_technique: str = "",
    created_at: datetime | None = None,
) -> dict[str, Any]:
    created = format_ts(created_at or utcnow())
    with closing(connect(database_path)) as connection, connection:
        cursor = connection.execute(
            """
            INSERT INTO incidents
                (site_id, rule_name, severity, title, description, source_ip, username,
                 category, mitre_technique, evidence_json, status, dedup_key,
                 created_at, updated_at, resolved_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, NULL)
            """,
            (
                site_id,
                rule_name,
                severity,
                title,
                description,
                source_ip,
                username,
                category,
                mitre_technique,
                json.dumps(evidence, sort_keys=True),
                dedup_key,
                created,
                created,
            ),
        )
        incident_id = int(cursor.lastrowid)
    incident = get_incident(database_path, incident_id)
    assert incident is not None  # just inserted
    return incident


def get_incident(database_path: str, incident_id: int) -> dict[str, Any] | None:
    with closing(connect(database_path)) as connection:
        row = connection.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
    return _row_to_incident(row) if row else None


def find_incident_since(
    database_path: str, dedup_key: str, since_iso: str
) -> dict[str, Any] | None:
    """Most recent incident with this dedup key created at/after ``since_iso``."""
    with closing(connect(database_path)) as connection:
        row = connection.execute(
            "SELECT * FROM incidents WHERE dedup_key = ? AND created_at >= ? "
            "ORDER BY created_at DESC LIMIT 1",
            (dedup_key, since_iso),
        ).fetchone()
    return _row_to_incident(row) if row else None


def update_incident_status(
    database_path: str, incident_id: int, status: str
) -> dict[str, Any] | None:
    if status not in INCIDENT_STATUSES:
        raise ValueError(f"status must be one of {', '.join(INCIDENT_STATUSES)}")
    now = format_ts(utcnow())
    resolved_at = now if status == "resolved" else None
    with closing(connect(database_path)) as connection, connection:
        cursor = connection.execute(
            "UPDATE incidents SET status = ?, updated_at = ?, resolved_at = ? WHERE id = ?",
            (status, now, resolved_at, incident_id),
        )
        if cursor.rowcount == 0:
            return None
    return get_incident(database_path, incident_id)


def list_incidents(
    database_path: str,
    *,
    site_id: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    rule: str | None = None,
    category: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    clauses: list[str] = []
    params: list[Any] = []
    if site_id:
        clauses.append("site_id = ?")
        params.append(site_id)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if category:
        clauses.append("category = ?")
        params.append(category)
    if rule:
        clauses.append("rule_name = ?")
        params.append(rule)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with closing(connect(database_path)) as connection:
        total = connection.execute(
            f"SELECT COUNT(*) FROM incidents {where}", params
        ).fetchone()[0]
        rows = connection.execute(
            f"SELECT * FROM incidents {where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    return [_row_to_incident(row) for row in rows], int(total)


def list_events(
    database_path: str,
    *,
    site_id: str | None = None,
    event_type: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    clauses: list[str] = []
    params: list[Any] = []
    if site_id:
        clauses.append("site_id = ?")
        params.append(site_id)
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with closing(connect(database_path)) as connection:
        total = connection.execute(
            f"SELECT COUNT(*) FROM events {where}", params
        ).fetchone()[0]
        rows = connection.execute(
            f"SELECT * FROM events {where} ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    return [_row_to_event(row) for row in rows], int(total)


# ---------------------------------------------------------------------------
# Dashboard aggregation
# ---------------------------------------------------------------------------
def _where_with(where: str, clause: str) -> str:
    return f"{where} AND {clause}" if where else f"WHERE {clause}"


def overview(database_path: str, site_id: str | None = None) -> dict[str, Any]:
    """Statistics computed directly from stored events and incidents."""
    site_clause = "site_id = ?" if site_id else ""
    where = f"WHERE {site_clause}" if site_id else ""
    params: tuple[Any, ...] = (site_id,) if site_id else ()

    with closing(connect(database_path)) as connection:

        def scalar(sql: str, extra: tuple[Any, ...] = ()) -> Any:
            return connection.execute(sql, params + extra).fetchone()[0]

        total_events = scalar(f"SELECT COUNT(*) FROM events {where}") or 0
        total_incidents = scalar(f"SELECT COUNT(*) FROM incidents {where}") or 0
        high_severity = (
            scalar(
                f"SELECT COUNT(*) FROM incidents {_where_with(where, HIGH_SEVERITY_CLAUSE)}"
            )
            or 0
        )
        critical_severity = (
            scalar(
                f"SELECT COUNT(*) FROM incidents {_where_with(where, 'severity = ?')}",
                ("critical",),
            )
            or 0
        )
        active_clause = HIGH_SEVERITY_CLAUSE + " AND status != 'resolved'"
        active_where = _where_with(where, active_clause)
        active_high_severity = (
            scalar(f"SELECT COUNT(*) FROM incidents {active_where}") or 0
        )

        status_rows = connection.execute(
            f"SELECT status, COUNT(*) AS count FROM incidents {where} GROUP BY status",
            params,
        ).fetchall()
        status_counts = {row["status"]: row["count"] for row in status_rows}

        by_rule = [
            dict(row)
            for row in connection.execute(
                f"SELECT rule_name, COUNT(*) AS count FROM incidents {where} "
                f"GROUP BY rule_name ORDER BY count DESC, rule_name ASC",
                params,
            ).fetchall()
        ]
        by_severity = [
            dict(row)
            for row in connection.execute(
                f"SELECT severity, COUNT(*) AS count FROM incidents {where} "
                f"GROUP BY severity ORDER BY count DESC",
                params,
            ).fetchall()
        ]
        by_category = [
            dict(row)
            for row in connection.execute(
                f"SELECT category, COUNT(*) AS count FROM incidents {where} "
                f"GROUP BY category ORDER BY count DESC, category ASC",
                params,
            ).fetchall()
        ]
        events_by_type = [
            dict(row)
            for row in connection.execute(
                f"SELECT event_type, COUNT(*) AS count FROM events {where} "
                f"GROUP BY event_type ORDER BY count DESC",
                params,
            ).fetchall()
        ]

        last_event_at = scalar(f"SELECT MAX(occurred_at) FROM events {where}")
        last_incident_at = scalar(f"SELECT MAX(created_at) FROM incidents {where}")

        sites = [dict(row) for row in connection.execute(_SITE_SUMMARY_SQL).fetchall()]

    return {
        "stats": {
            "total_events": total_events,
            "total_incidents": total_incidents,
            "high_severity": high_severity,
            "critical_severity": critical_severity,
            "active_high_severity": active_high_severity,
            "open": status_counts.get("open", 0),
            "investigating": status_counts.get("investigating", 0),
            "resolved": status_counts.get("resolved", 0),
            "last_event_at": last_event_at,
            "last_incident_at": last_incident_at,
        },
        "incidents_by_rule": by_rule,
        "incidents_by_severity": by_severity,
        "incidents_by_category": by_category,
        "events_by_type": events_by_type,
        "sites": sites,
    }
