# Architecture

This document explains how the pieces fit together, why the design looks the way it does,
and where the trust boundaries are. It is written to be defensible in a viva.

## 1. Component overview

```
Event sources ──HTTP──► Ingestion API ──► SQLite ──► Rule engine ──► Incidents
  (SDK)                  (Flask)                   (6 families)        │
                                                                       ▼
                                                 Dashboard API ◄──── SQLite
                                                       │
                                                       ▼
                                                Dashboard UI (browser)
```

Independently runnable pieces:

1. **Backend** (`backend/`) — Flask app. Owns persistence and detection.
2. **SDK** (`cybersec_ir/`) — a dependency-light client used by monitored systems.
3. **Demo website** (`demo_website/`) — a separate Flask app with its own user database.
4. **Scenario tools** (`scripts/`) — send real events through the real API.

The demo site never imports `backend`; it only imports `cybersec_ir`. This is the same
relationship an external developer would have with the platform.

### Why sensors instead of a scanner

A detection platform is only as good as its telemetry. Instead of pretending to scan files
or inspect packets, the project defines a small event vocabulary that real sensors can
produce:

| Sensor | Event types it sends |
| --- | --- |
| Web application (SDK) | `login_failed`, `login_success`, `http_request`, `file_uploaded` |
| Mail gateway / "report phishing" button | `phishing_reported` |
| Endpoint agent (AV/EDR-style) | `malware_detected`, `file_activity`, `process_started` |
| Firewall / proxy | `data_transfer` |

The engine correlates those reports. That is the same division of labour as a SIEM: the
sensor sees, the platform correlates.

## 2. Data model

`schema.sql` defines three tables.

### `sites`
| Column | Purpose |
| --- | --- |
| `site_id` | Human-readable identifier used in every event/incident |
| `name` | Display name |
| `api_key_hash` | SHA-256 of the API key; the raw key is shown once at registration |
| `created_at`, `is_active` | Lifecycle |

### `events`
| Column | Purpose |
| --- | --- |
| `site_id` | Which sensor reported it (foreign key) |
| `event_type` | One of the nine types in §3 |
| `username` | Account involved, or `n/a` for telemetry without one |
| `source_ip` | Normalised IPv4/IPv6 string |
| `occurred_at` | When it happened, as reported |
| `received_at` | When the backend stored it |
| `metadata_json` | Flat, type-specific facts (host, path, signature, bytes, …) |

Indexes: `(site_id, occurred_at)` and `(site_id, event_type, occurred_at)` — exactly the
access patterns used by the window queries.

Host identity is stored as `metadata.host`, falling back to `source_ip` when a sensor does
not report a machine name. This avoids a schema change for every new sensor while keeping
grouping explicit in the rules.

### `incidents`
| Column | Purpose |
| --- | --- |
| `rule_name` | One of the 16 rules in §4 |
| `category` | `credential_access`, `phishing`, `ransomware`, `malware`, `web_attack`, `exfiltration` |
| `mitre_technique` | ATT&CK technique id, e.g. `T1486` |
| `severity` | `critical`, `high`, `medium`, `low` |
| `title`, `description` | Human-readable finding, explicitly labelled suspicious activity |
| `source_ip`, `username` | The subject of the finding (often null for host-centric rules) |
| `evidence_json` | Full supporting evidence |
| `status` | `open`, `investigating`, `resolved` |
| `dedup_key` | `rule:site:subject` for duplicate suppression |
| `created_at`, `updated_at`, `resolved_at` | Timestamps |

SQLite is opened per operation with `PRAGMA foreign_keys = ON`. Timestamps are stored as
fixed-width UTC strings (`2026-11-22T12:00:00.123Z`) so lexicographic comparisons are
chronological comparisons.

### Migration

`init_db()` runs `schema.sql` (all statements are `IF NOT EXISTS`) and then checks
`PRAGMA table_info(incidents)`. Missing columns are added with `ALTER TABLE ... ADD COLUMN`;
SQLite has no `IF NOT EXISTS` for that, hence the explicit check. When columns are added,
existing rows are backfilled from the rule catalog so old incidents also show a category
and ATT&CK technique. Starting the app repeatedly is harmless.

## 3. Ingestion flow

`POST /api/events`:

1. **API key** — `X-API-Key` is hashed and looked up in `sites`; inactive/unknown keys get
   401. The site identity comes from the key, never from the payload.
2. **Rate limit** — in-memory sliding window per `site_id`. Returns 429.
3. **Body limit** — Flask's `MAX_CONTENT_LENGTH` produces 413 before large bodies are parsed.
4. **JSON parsing** — invalid JSON returns 400.
5. **Validation** (`validation.py`):
   - allow-listed top-level fields only;
   - `site_id` must match the authenticated site;
   - `event_type` restricted to the nine supported types;
   - username: required for login events, optional (defaults to `n/a`) elsewhere;
   - `source_ip` parsed with `ipaddress.ip_address`;
   - timestamp parsed as ISO-8601, normalised to UTC, future-skew checked;
   - metadata limited in size and scanned for credential-like names
     (`sha256` / `file_hash` are allow-listed because a file hash is not a secret);
   - **per-type required metadata** (e.g. `phishing_reported` needs `sender_domain`,
     `file_activity` needs `path` and a valid `action`, `data_transfer` needs a
     non-negative numeric `bytes_out`).
6. **Storage** — `db.insert_event()` writes the event.
7. **Detection** — `pipeline.process_event()` runs the rule engine for that site.
8. **Response** — `201` with the new `event_id` and any incidents created by this event.

The request is synchronous. For this scale it keeps the demonstration simple and the tests
deterministic; batching/queueing would be the next step for high volume.

### Which events a rule evaluation loads

`pipeline.RELATED_EVENT_TYPES` maps the arriving event to the stored types its rule family
needs. For example, an `http_request` loads `http_request`, `file_uploaded` and
`phishing_reported`; a `login_success` loads `login_success` and `phishing_reported` so a
credential submission can be correlated with a reported phishing URL.

The arriving event's timestamp is passed as `window_end`. Every window therefore ends at
the event that triggered the evaluation, which stops an old event from being re-evaluated
into a duplicate incident when a newer, unrelated event arrives.

## 4. Detection engine

`DetectionEngine.evaluate(events, window_end=None)` is a pure function over
`SecurityEvent` values, which is why the rule tests need no database or HTTP server.

Algorithm:

1. Discard events whose type is not in the vocabulary.
2. `window_end` = the supplied value (the arriving event) or the newest event.
3. For each family, select its event types inside `[window_end - family_window, window_end]`.
4. Group by the subject the rule cares about (site, IP, account, host, sender domain,
   signature, destination).
5. Emit a `Detection` per rule that crosses its threshold.

Families and windows:

| Family | Event types | Window | Rules |
| --- | --- | --- | --- |
| Credential access | `login_failed` | 60 s | brute force, spraying, repeated failures, stuffing |
| Phishing | `phishing_reported`, `http_request`, `login_success` | 600 s | campaign, link clicked, credential submission |
| Ransomware | `file_activity`, `process_started` | 60 s (30 min for process) | burst, extension, note, shadow copy deletion |
| Malware | `malware_detected`, `process_started` | 1800 s | outbreak, persistence |
| Web attack | `file_uploaded`, `http_request` | 60 s | webshell upload, scanning |
| Exfiltration | `data_transfer` | 300 s | volume per destination |

Because rules are re-evaluated over rolling windows, one burst can legitimately produce
several findings. Five failures from one IP against five accounts is both brute force *and*
spraying; a ransomware run produces a burst, an extension finding and a note. They describe
different aspects of the same activity, so they are separate indicators, not duplicates.

### Evidence

Every detection carries:

- rule name/label, category, ATT&CK technique, window length, threshold;
- the counts that crossed the threshold (attempts, files, hosts, bytes, 404s);
- affected subjects: usernames, IPs, hosts, sender domain, signature, destination;
- first/last timestamps, event IDs and a timeline capped at 20 events;
- rule-specific samples (file paths, commands, URLs), capped for readability;
- an explicit note that the finding describes suspicious activity only.

### Duplicate control

`dedup_key = "{rule}:{site_id}:{subject}"`, where the subject is the IP, account, host,
sender domain, signature or destination. Before inserting, the pipeline looks for an
incident with that key created within `dedup_cooldown_seconds`. If one exists, the detection
is dropped. This prevents an ongoing burst from creating hundreds of identical incidents
while still allowing a new incident when the pattern recurs after the cooldown.

## 5. Threat model and ATT&CK mapping

| Category | What the platform can claim | ATT&CK |
| --- | --- | --- |
| Credential access | Many failed logins or many accounts targeted | T1110 family |
| Phishing | Reports share a sender domain; a reported link was opened; a login followed a phishing referrer | T1566.002 |
| Ransomware | A host changed many files quickly, used ransomware extensions, dropped a note, or deleted backups | T1486, T1490 |
| Malware | The same signature appeared on several hosts; a persistence entry was created | T1204, T1547 |
| Web attack | An executable file was uploaded; a scanner generated 404 bursts | T1505.003, T1595 |
| Exfiltration | A large volume left one host for one destination | T1041 |

What it cannot claim: that an account was actually compromised, that a file was truly
encrypted, or that data reached an attacker. Those require host forensics and network
evidence. The dashboard says "suspicious activity" for that reason.

## 6. Trust boundaries

| Boundary | Trusted for | Not trusted for |
| --- | --- | --- |
| Sensor (API key holder) | Its own users, hosts and observations | Claiming another `site_id`; sending credentials |
| Browser / dashboard user | Nothing until Basic auth succeeds | API keys (never shipped to the browser) |
| `X-Forwarded-For` / `X-Real-IP` | Nothing — ignored by design | Client identity |
| Event metadata | Small diagnostic strings | Passwords, hashes, tokens (rejected, except file hashes) |

The design assumes each sensor is trusted to report *its own* telemetry. A compromised
sensor can fabricate events, so an API key must be scoped to one system and rotated if
leaked.

## 7. Dashboard

Served by the backend at `/`, so the browser talks to the same origin:

- `/` and every dashboard API route require HTTP Basic auth. Credentials come from
  `DASHBOARD_USER` / `DASHBOARD_PASSWORD`; if unset the app refuses dashboard access (503)
  instead of falling back to a default password.
- The page cannot leak a key because no key exists in the frontend.
- `GET /api/dashboard/overview` computes totals with SQL `COUNT`/`GROUP BY` over real rows
  and returns the rule catalog, category list and event-type list.
- Lists support `site_id`, `status`, `severity`, `category`, `rule`, `event_type` and
  pagination.
- `PUT /api/dashboard/incidents/<id>` enforces the status enum and sets `resolved_at`.
- All values are rendered through an HTML-escape helper to avoid stored XSS from
  attacker-controlled usernames, paths and URLs.
- Breakdowns are plain CSS bars built from the overview query. There is no charting
  library, so the page needs no CDN and works offline.
- The evidence modal renders any evidence key generically, so a new rule does not require
  a frontend change to be readable.

All dashboard API responses are `Cache-Control: no-store` because they contain security
data.

## 8. Why these choices

- **SQLite** — the original Supabase configuration could not be verified (no URL/key in the
  repository). SQLite removes external dependencies and makes the demo reproducible.
  `db.py` is the only module that knows SQL, so a Postgres adapter can replace it.
- **Pure-function rule engine** — easy to test, easy to explain, no hidden state.
- **Thresholds in config** — different sites have different traffic; nothing is hardcoded
  in the rules.
- **One event vocabulary instead of one table per sensor** — adding a sensor is a
  validation change plus a rule, not a migration.
- **Explicitly "suspicious"** — the system reports patterns, not verdicts.

## 9. Extension points

- **Add a rule**: add a `RuleDefinition` to `RULES`, implement a method in
  `DetectionEngine`, and return a `Detection` with a unique `dedup_key`. Add unit tests with
  fixed timestamps.
- **Add an event type**: extend `ALLOWED_EVENT_TYPES`, `REQUIRED_METADATA` and
  `RELATED_EVENT_TYPES`, then decide which family consumes it.
- **Replace storage**: keep the function signatures in `db.py`.
- **New sensor**: implement a reporter that calls `CyberSecMonitor.report_event()` with the
  existing types.
- **Multi-site operations**: the schema already carries `site_id` everywhere; the dashboard
  has a site filter.

## 10. Failure behaviour

- Backend unreachable from the SDK: `EventResult.delivered == False` with an error string;
  the monitored flow continues.
- Backend unreachable from the demo site: a flash message tells the operator, and the login
  itself still works.
- Invalid event: rejected with a specific message and **not stored**, so detection never
  sees malformed data.
- Duplicate burst: the incident is created once; later events are still stored as evidence
  but do not add incidents during the cooldown.
- Old database: migrated on start, with category/ATT&CK backfilled.
