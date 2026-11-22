# Architecture

This document explains how the pieces fit together, why the design looks the way it does,
and where the trust boundaries are. It is written to be defensible in a viva.

## 1. Component overview

```
Instrumented website ──HTTP──► Ingestion API ──► SQLite ──► Rule engine ──► Incidents
       (SDK)                     (Flask)                                  │
                                                                         ▼
                                              Dashboard API  ◄──── SQLite
                                                    │
                                                    ▼
                                             Dashboard UI (browser)
```

Three independently runnable pieces:

1. **Backend** (`backend/`) — Flask app. Owns persistence and detection.
2. **SDK** (`cybersec_ir/`) — a dependency-light client used by monitored sites.
3. **Demo website** (`demo_website/`) — a separate Flask app with its own user database.

The demo site never imports `backend`; it only imports `cybersec_ir`. This is the same
relationship an external developer would have with the platform.

## 2. Data model

`schema.sql` defines three tables:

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
| `site_id` | Which website reported it (foreign key) |
| `event_type` | `login_failed` or `login_success` |
| `username` | Account that was targeted |
| `source_ip` | Normalised IPv4/IPv6 string |
| `occurred_at` | When the login happened, as reported |
| `received_at` | When the backend stored it |
| `metadata_json` | Optional flat metadata (no credentials) |

Indexes: `(site_id, occurred_at)` and `(site_id, event_type, occurred_at)` — exactly the
access patterns used by the detection queries.

### `incidents`
| Column | Purpose |
| --- | --- |
| `rule_name` | `brute_force`, `password_spraying`, `repeated_failures` |
| `severity` | `high` or `medium` today (`low` supported by the schema) |
| `title`, `description` | Human-readable finding, explicitly labelled suspicious activity |
| `source_ip`, `username` | The subject of the finding (one is usually null) |
| `evidence_json` | Full supporting evidence |
| `status` | `open`, `investigating`, `resolved` |
| `dedup_key` | `rule:site:subject` for duplicate suppression |
| `created_at`, `updated_at`, `resolved_at` | Timestamps |

SQLite is opened per operation with `PRAGMA foreign_keys = ON`. Timestamps are stored as
fixed-width UTC strings (`2026-11-22T12:00:00.123Z`) so lexicographic comparisons are
chronological comparisons.

## 3. Ingestion flow

`POST /api/events`:

1. **API key** — `X-API-Key` is hashed and looked up in `sites`; inactive/unknown keys get 401.
   The site identity comes from the key, never from the payload.
2. **Rate limit** — in-memory sliding window per `site_id`. Returns 429 with a clear message.
3. **Body limit** — Flask's `MAX_CONTENT_LENGTH` produces 413 before large bodies are parsed.
4. **JSON parsing** — invalid JSON returns 400.
5. **Validation** (`validation.py`):
   - allow-listed top-level fields only;
   - `site_id` must match the authenticated site;
   - `event_type` restricted to the two login outcomes;
   - username length/control-character checks;
   - `source_ip` parsed with `ipaddress.ip_address`;
   - timestamp parsed as ISO-8601, normalised to UTC, future-skew checked;
   - metadata limited in size and scanned for credential-like names.
6. **Storage** — `db.insert_event()` writes the event.
7. **Detection** — `pipeline.process_event()` runs the rule engine for that site.
8. **Response** — `201` with the new `event_id` and any incidents created by this event.

The request is synchronous. For this scale that keeps the demonstration simple and makes
tests deterministic; batching/queueing would be the next step for high volume.

## 4. Detection engine

`DetectionEngine.evaluate(events)` is a pure function over `SecurityEvent` values, which is
why the rule tests need no database or HTTP server.

Algorithm:

1. Sort failures by `(occurred_at, id)`.
2. Let `window_end` be the newest event; `window_start = window_end - window_seconds`.
3. Keep events inside `[window_start, window_end]`.
4. Group by site (events from different sites never combine).
5. Group that site's window by source IP:
   - attempt count ≥ `brute_force_threshold` → **brute force** (high);
   - distinct username count ≥ `password_spraying_threshold` → **password spraying** (high).
6. Group the window by username:
   - attempt count ≥ `repeated_failures_threshold` → **repeated failures** (medium).

Because rules are re-evaluated over a rolling window, the same burst can legitimately
produce multiple findings (for example five attempts from one IP against five accounts is
both brute force *and* spraying). They are separate indicators, not duplicates.

### Evidence
Each detection carries:

- rule name/label, window length, threshold;
- failed attempt count, distinct username count;
- affected usernames and source IPs;
- first/last attempt timestamps, event IDs;
- a timeline capped at the latest 20 events;
- an explicit note that the finding describes suspicious activity only.

### Duplicate control
`dedup_key = "{rule}:{site_id}:{subject}"` where subject is the IP or username. Before
inserting, the pipeline looks for an incident with that key created within
`dedup_cooldown_seconds`. If one exists, the new detection is counted but not stored. This
prevents an ongoing burst from creating hundreds of identical incidents while still
allowing a new incident when the same pattern recurs after the cooldown.

## 5. Trust boundaries

| Boundary | Trusted for | Not trusted for |
| --- | --- | --- |
| Monitored website (API key holder) | Its own users' usernames and source IPs | Claiming another `site_id`; sending credentials |
| Browser / dashboard user | Nothing until Basic auth succeeds | API keys (never shipped to the browser) |
| `X-Forwarded-For` / `X-Real-IP` | Nothing — ignored by the design | Client identity |
| Event metadata | Small diagnostic strings | Passwords, hashes, tokens (rejected) |

The design assumption is that the integrating server is trusted to report *its own* login
attempts. If that server is compromised, it can fabricate events; the API key scope should
therefore be one website only.

## 6. Dashboard

Served by the backend at `/`, so the browser talks to the same origin:

- `/` and every dashboard API route require HTTP Basic auth. Credentials come from
  `DASHBOARD_USER` / `DASHBOARD_PASSWORD`; if unset the app refuses dashboard access
  (`503`) instead of falling back to a default password.
- The page cannot leak a key because no key exists in the frontend.
- `GET /api/dashboard/overview` computes totals with SQL `COUNT`/`GROUP BY` over real rows.
- Lists support `site_id`, `status`, `severity`, `rule`, `event_type` and pagination.
- `PUT /api/dashboard/incidents/<id>` enforces the status enum and sets `resolved_at`.
- The UI renders all values through an HTML-escape helper to avoid stored XSS from
  attacker-controlled usernames.
- No fake buttons remain: refresh, auto-refresh, tabs, filters, Investigate/Resolve/Reopen
  and Evidence all call the API.
- Breakdowns are plain CSS bars built from the overview query. There is no charting
  library, so the page needs no CDN and works offline.

All dashboard API responses are `Cache-Control: no-store` because they contain security
data.

## 7. Why these choices

- **SQLite** — the original Supabase configuration could not be verified (no URL/key in the
  repository). SQLite removes external dependencies and makes the demo reproducible.
  `db.py` is the only module that knows about SQL, so a Postgres adapter can replace it.
- **Pure-function rule engine** — easy to test, easy to explain, no hidden state.
- **Rule thresholds in config** — different sites have different traffic; nothing is
  hardcoded in the rules.
- **Synchronous detection** — with a 60-second window and a few hundred events at most, the
  query cost is trivial. A queue would be over-engineering for this scope.
- **Explicitly "suspicious"** — the system reports patterns, not verdicts.

## 8. Extension points

- Add a rule: implement a method in `DetectionEngine` and return a `Detection` with a
  unique `dedup_key`. Add unit tests with fixed timestamps.
- Add an event type: extend `ALLOWED_EVENT_TYPES` and validation, then decide whether it
  participates in detection.
- Replace storage: keep the function signatures in `db.py`.
- Multi-site operations: the schema already carries `site_id` everywhere; the dashboard has
  a site filter.

## 9. Failure behaviour

- Backend unreachable from the SDK: `EventResult.delivered == False` with an error string;
  the monitored login flow continues.
- Backend unreachable from the demo site: a flash message tells the operator, and the login
  itself still works.
- Invalid event: rejected with a specific message and **not stored**, so detection never
  sees malformed data.
- Duplicate burst: the incident is created once; subsequent events are still stored as
  evidence but do not add incidents during the cooldown.
