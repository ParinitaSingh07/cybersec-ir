# 🛡️ CyberSec IR — Website Security Monitoring

CyberSec IR is a lightweight, event-driven security monitoring platform for Flask/Python
websites. Websites send it authentication events; a rule engine correlates those events in
rolling time windows and raises explainable, evidence-backed incidents in a SOC-style
dashboard.

It is no longer a random-alert simulator. Every incident in this project comes from real
events that were received through the API and matched a documented detection rule.

---

## 1. The three components

| Component | Directory | Purpose |
| --- | --- | --- |
| **Monitoring backend + dashboard** | `backend/`, `frontend/` | Receives events, detects suspicious patterns, stores incidents, serves the dashboard |
| **Reusable Python SDK** | `cybersec_ir/` | A few lines that instrument an existing Flask app |
| **Demo website** | `demo_website/` | A separate, independently runnable Flask site that uses the SDK and proves detection works |

The dashboard and the demo website are separate applications with separate databases.
The demo site does not import any detection code — it only reports what happened.

---

## 2. What changed from the original version

The repository started as a dashboard that generated random "attacks" from a fixed list
(`DDoS`, `Phishing`, `Malware`, `SQL Injection`) with a random severity and random IP.
No event was ever received; several UI controls were decorative.

| Before | Now |
| --- | --- |
| `/simulate-attack` invented alerts with `random.choice()` | Removed. Incidents exist only after real events match a rule |
| Random severity and IP | Severity is fixed per rule; IP comes from the reported event |
| Only a Supabase `incidents` table, anon key in requests, no error handling | SQLite schema for sites, events and incidents; no external service required |
| Open CORS on every route | No CORS; the dashboard is served by the same origin and protected by HTTP Basic auth |
| No authentication on any route | Site API keys for ingestion, Basic auth for the dashboard, secrets in env vars |
| Status/risk filters and Auto-Refresh did nothing | All filters, tabs, refresh, auto-refresh and status actions are wired to the API |
| No tests, no SDK, no demo site | 36 automated tests, a documented SDK and a runnable demo website |

> **Why SQLite and not the existing Supabase setup?** The original backend only used
> Supabase's REST API with an anon key, and the repository contained no URL or key, so the
> configuration could not be verified or reused. A local SQLite database gives a
> reproducible offline demonstration with no credentials. The schema is deliberately
> simple and can be ported later.

---

## 3. Architecture

```
   External Flask site (demo_website)
   ┌──────────────────────────────────┐
   │ register / login / logout        │
   │ password hashing (Werkzeug)      │
   │                                  │
   │ cybersec_ir.CyberSecMonitor      │
   │   log_login(username, status,    │
   │             source_ip)           │
   └───────────────┬──────────────────┘
                   │ HTTPS/HTTP  POST /api/events
                   │ X-API-Key: csir_...
                   ▼
   ┌──────────────────────────────────────────────────────────┐
   │ CyberSec IR backend (Flask)                              │
   │                                                          │
   │  api_key ──► site lookup ──► rate limit ──► validation   │
   │                                              │           │
   │                              SQLite events ◄─┘           │
   │                                   │                      │
   │                    detection engine (rolling windows)    │
   │                    ├─ brute force          (high)        │
   │                    ├─ password spraying    (high)        │
   │                    └─ repeated failures    (medium)      │
   │                                   │                      │
   │                    incidents + evidence JSON             │
   └───────────────┬──────────────────────────────────────────┘
                   │ HTTP Basic auth
                   ▼
   ┌──────────────────────────────────────────────────────────┐
   │ Dashboard (frontend/)                                    │
   │ stats · breakdowns · incidents · evidence · auth events  │
   │ filtering · investigation status · auto-refresh           │
   └──────────────────────────────────────────────────────────┘
```

Full design notes, trust boundaries and schema: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## 4. Directory structure

```
cybersec-ir/
├── backend/                    # monitoring backend (Flask)
│   ├── app.py                  # routes, request handling, dashboard API
│   ├── db.py                   # SQLite persistence
│   ├── detection.py            # rule engine (pure functions)
│   ├── pipeline.py             # event → detection → incident glue
│   ├── validation.py           # strict event payload validation
│   ├── auth.py                 # API-key/basic auth helpers, rate limiter
│   ├── config.py               # environment-driven configuration
│   ├── schema.sql              # tables + indexes
│   ├── timeutils.py            # UTC timestamp helpers
│   ├── __main__.py             # `python -m backend`
│   ├── requirements.txt
│   └── .env.example
├── cybersec_ir/                # reusable SDK package
│   ├── client.py               # CyberSecMonitor, EventResult
│   ├── exceptions.py
│   └── __init__.py
├── demo_website/               # separate Flask application
│   ├── app.py
│   ├── templates/              # base, login, register, dashboard
│   ├── static/style.css
│   ├── .env.example
│   └── README.md
├── frontend/                   # dashboard UI (served by the backend)
│   ├── index.html
│   ├── app.js
│   └── style.css
├── scripts/
│   ├── register_site.py        # create a site + API key
│   └── simulate_bruteforce.py  # optional HTTP test tool (real API, no fake alerts)
├── tests/
│   ├── test_detection.py       # rule engine unit tests
│   ├── test_api.py             # ingestion, dashboard, persistence
│   └── test_sdk_integration.py # SDK ↔ demo website ↔ backend, live HTTP
├── docs/ARCHITECTURE.md
├── pyproject.toml              # installs the cybersec_ir package
├── requirements-dev.txt
└── README.md
```

---

## 5. Setup

Requires Python 3.10+.

```bash
git clone <your-repository-url>
cd cybersec-ir

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pip install -e .                   # installs the cybersec_ir SDK (editable)
```

### 5.1 Configure and start the backend

```bash
cp backend/.env.example backend/.env
```

Edit `backend/.env` and **set `DASHBOARD_USER` and `DASHBOARD_PASSWORD`**. The dashboard
returns `503` until both are configured; nothing is hardcoded.

```bash
python -m backend
```

- Dashboard: <http://127.0.0.1:5000> (the browser asks for those credentials)
- Health: <http://127.0.0.1:5000/health>

### 5.2 Register the website and get an API key

```bash
python scripts/register_site.py --site-id demo-site --name "Demo Website"
```

It prints an API key **once** (`csir_...`), for example:

```
Registered site 'demo-site'.
API key (store it now, it is not shown again):

csir_7Qk...
```

Only a SHA-256 hash is stored. Use `--list` to list sites and `--rotate demo-site` to issue
a new key.

### 5.3 Configure and start the demo website

```bash
cp demo_website/.env.example demo_website/.env
```

Put the API key into `demo_website/.env` as `CYBERSEC_API_KEY=csir_...`, then:

```bash
python demo_website/app.py
```

- Demo site: <http://127.0.0.1:5001>

The demo works even without a key, but its banner warns that reporting is disabled and no
events will be detected.

---

## 6. Five-minute end-to-end demonstration

1. Start the backend (`python -m backend`) and the demo website
   (`python demo_website/app.py`).
2. Open <http://127.0.0.1:5001/register> and create a user, e.g. `john` /
   `correct-horse-battery`.
3. Sign in normally once → the backend receives a `login_success` event, **no incident**
   is created.
4. Sign out. Attempt to sign in as `john` with a wrong password **five times within a
   minute**. Each attempt returns "Invalid username or password".
5. Open the dashboard at <http://127.0.0.1:5000> and authenticate with
   `DASHBOARD_USER` / `DASHBOARD_PASSWORD`.
6. You should see:
   - Auth Events: 6 (5 failed + 1 success)
   - Incidents: 2 — **Brute Force** (high) and **Repeated Login Failures** (medium)
   - The affected account `john`, source IP `127.0.0.1`, rule names and timestamps
   - **Evidence** button → window, threshold, attempt count, supporting event timeline
   - **Investigate** / **Resolve** buttons update the incident status for real
7. Use the Status / Severity / Rule / Site filters and the *Recent Auth Events* tab.

Optional HTTP-only check (no browser needed):

```bash
python scripts/simulate_bruteforce.py \
  --api-url http://127.0.0.1:5000 \
  --api-key "$CYBERSEC_API_KEY" \
  --site-id demo-site \
  --username test-account \
  --attempts 6
```

This tool sends real events through the real API — it does not insert incidents directly.

---

## 7. SDK usage in an existing Flask app

```bash
pip install -e /path/to/cybersec-ir   # or: pip install cybersec-ir-sdk
```

```python
import os
from flask import Flask, request, session
from cybersec_ir import CyberSecMonitor

app = Flask(__name__)

monitor = CyberSecMonitor(
    api_url=os.environ["CYBERSEC_API_URL"],   # e.g. http://127.0.0.1:5000
    api_key=os.environ["CYBERSEC_API_KEY"],   # never put this in HTML/JS
    site_id="my-site",
)

@app.post("/login")
def login():
    username = request.form["username"]
    password = request.form["password"]

    if authenticate(username, password):
        session["user"] = username
        monitor.log_login(username, status="success", source_ip=request.remote_addr)
        return "ok"

    monitor.log_login(username, status="failed", source_ip=request.remote_addr)
    return "invalid credentials", 401
```

Key points:

- `source_ip` must be supplied by the integrating server (`request.remote_addr`).
  Forwarded headers are never trusted by the backend.
- Only the username, outcome, IP, timestamp and an optional small `metadata` dict are sent.
  **The SDK has no password parameter**, so a password cannot be forwarded by accident.
- Delivery failures are reported through the returned `EventResult`
  (`result.delivered`, `result.error`) and logged; they never break the login flow.
  Use `raise_on_error=True` if you prefer exceptions.
- No API key, token or secret belongs in browser JavaScript. Keep the monitor on the server.

---

## 8. Detection rules

All rules use **failed login events only**, real stored timestamps and a rolling window
(default 60 seconds, configurable).

| Rule | Condition | Severity |
| --- | --- | --- |
| `brute_force` | ≥ 5 failed attempts from the same IP within the window | high |
| `password_spraying` | ≥ 5 distinct usernames targeted from the same IP within the window | high |
| `repeated_failures` | ≥ 3 failed attempts against the same username within the window | medium |
| successful login | recorded as `login_success` | informational, no incident |

Design details:

- **Evidence**: each incident stores the threshold, window, attempt count, affected
  usernames/IPs, event IDs, first/last attempt time and a capped timeline.
- **Duplicate control**: an identical rule/subject (IP or account) does not create another
  incident inside `DEDUP_COOLDOWN_SECONDS` (default 300).
- **Site isolation**: events from different sites are never combined.
- **Language**: findings are labelled *suspicious activity*. The rules produce indicators
  for an analyst; they do not prove that an attack succeeded.

---

## 9. API reference

### Public

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/health` | none | Liveness check |
| `POST` | `/api/events` | `X-API-Key` | Ingest one authentication event |

Event body:

```json
{
  "site_id": "demo-site",
  "event_type": "login_failed",
  "username": "john",
  "source_ip": "192.0.2.15",
  "timestamp": "2026-11-22T12:00:00Z",
  "metadata": { "endpoint": "/login" }
}
```

- `event_type`: `login_failed` or `login_success`
- `timestamp`: ISO-8601, optional (server time is used if omitted); far-future timestamps
  are rejected
- `metadata`: optional, ≤ 20 flat scalar fields; credential-looking fields are rejected
- Unknown fields are rejected with `400`

Responses: `201` with `event_id` and `incidents_created`, `400` invalid event, `401`
missing/invalid key, `413` body too large, `429` rate limited.

### Dashboard (HTTP Basic auth)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Dashboard UI |
| `GET` | `/api/dashboard/overview` | Stats, rule/severity/type breakdowns, sites |
| `GET` | `/api/dashboard/incidents` | Incidents; filters: `site_id`, `status`, `severity`, `rule`, `limit`, `offset` |
| `GET` | `/api/dashboard/incidents/<id>` | One incident with evidence |
| `PUT` | `/api/dashboard/incidents/<id>` | `{"status": "open"\|"investigating"\|"resolved"}` |
| `GET` | `/api/dashboard/events` | Auth events; filters: `site_id`, `event_type`, `limit`, `offset` |

---

## 10. Configuration

All settings are environment variables (see `backend/.env.example`). Defaults in brackets.

| Variable | Meaning |
| --- | --- |
| `DASHBOARD_USER`, `DASHBOARD_PASSWORD` | Dashboard Basic-auth credentials (**required**) |
| `DATABASE_PATH` | SQLite file [`backend/cybersec_ir.db`] |
| `DETECTION_WINDOW_SECONDS` | Rolling window [60] |
| `BRUTE_FORCE_THRESHOLD` | Failed attempts per IP [5] |
| `PASSWORD_SPRAY_THRESHOLD` | Distinct usernames per IP [5] |
| `REPEATED_FAILURE_THRESHOLD` | Failed attempts per account [3] |
| `DEDUP_COOLDOWN_SECONDS` | Duplicate-incident suppression window [300] |
| `MAX_EVENTS_SCANNED` | Safety cap on events evaluated per ingestion [500] |
| `MAX_CONTENT_LENGTH_BYTES` | Request body limit [16384] |
| `EVENT_RATE_LIMIT`, `EVENT_RATE_WINDOW_SECONDS` | Per-site ingestion limit [120 / 60s] |
| `ALLOWED_CLOCK_SKEW_SECONDS` | Future-timestamp tolerance [300] |
| `HOST`, `PORT` | Bind address [127.0.0.1:5000] |

Nothing secret is committed: `.env` files and `*.db` are git-ignored.

---

## 11. Tests

```bash
python -m pytest
```

36 tests cover:

1. A normal successful login (recorded, no incident)
2. A single failed login (no incident)
3. Five failures from one IP → brute force
4. Five distinct usernames → password spraying
5. Three failures on one account → repeated failures
6. Window expiration (old attempts are ignored)
7. Duplicate-incident suppression
8. Invalid/missing API key rejection
9. Payload validation (bad IP, unknown fields, password material, size limit, rate limit)
10. Database persistence across application restarts
11. Dashboard protection, filters, statistics and investigation workflow
12. SDK graceful failure when the backend is unreachable
13. Full SDK integration: demo website → live backend → dashboard incident

The integration test starts a real HTTP server on an ephemeral port, so no external
services are needed.

---

## 12. Security notes and limitations

Implemented:

- Site API keys are random (`secrets.token_urlsafe(32)`), compared by hash, never stored raw.
- Dashboard access requires HTTP Basic auth from environment variables.
- No CORS; the dashboard is same-origin.
- The dashboard loads no third-party scripts or fonts (breakdowns are CSS bars), so it
  works without internet access.
- Strict payload allow-list; credential-looking fields are rejected before storage.
- Password hashes are never sent by the SDK and are never stored in event records.
- Per-site sliding-window rate limit and a request-body size limit.
- The source IP is the value reported by the integrating server; the backend never trusts
  `X-Forwarded-For`.
- Parameterised SQL everywhere; dashboard values are HTML-escaped before rendering.

Known limitations (deliberate, for a lightweight project):

- HTTP Basic auth is only confidential over HTTPS. Put the dashboard behind TLS in
  production.
- The rate limiter is in-process memory; a multi-worker/multi-host deployment needs a
  shared store.
- SQLite is single-node. It suits a demo and small deployments.
- API keys are not scoped to individual endpoints and do not expire automatically; rotate
  them with `scripts/register_site.py --rotate`.
- The demo website has no CSRF tokens or password-reset flow; it is a teaching demo, not a
  production identity provider.
- Detection is threshold-based by design. It can produce false positives on shared IPs
  (e.g. NAT) and cannot detect attacks that never produce failed logins.

---

## 13. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| Dashboard returns `503 dashboard_auth_not_configured` | Set `DASHBOARD_USER` and `DASHBOARD_PASSWORD` in `backend/.env`, restart |
| Demo shows "Event reporting is disabled" | `CYBERSEC_API_KEY` is empty in `demo_website/.env` |
| API returns `401 invalid_api_key` | Use the exact key printed by `register_site.py`; it must match `CYBERSEC_SITE_ID` |
| No incidents after five failures | Check that events arrive (`Recent Auth Events` tab) and that the attempts happened within 60 seconds; clock skew between hosts can move events out of the window |
| `429 rate_limited` | Raise `EVENT_RATE_LIMIT` or slow down the client |

---

## 14. Project scope

Deliberately **not** included: machine learning, AI chat assistants, malware scanning,
browser extensions, GeoIP enrichment, email/Slack alerting and multi-tenant user accounts.
The goal is a complete, explainable, end-to-end detection workflow.

Built for educational use.
