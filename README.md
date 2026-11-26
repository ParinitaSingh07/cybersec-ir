# 🛡️ CyberSec IR — Threat Detection & Incident Response

CyberSec IR is a lightweight, event-driven threat detection platform. Websites, mail
gateways, endpoint agents and firewalls send it **security events**; a rule engine
correlates those events in rolling time windows and raises explainable, evidence-backed
incidents in a SOC-style dashboard.

It detects **six threat families**: credential access, phishing, ransomware, malware,
web attacks and data exfiltration.

Nothing is simulated inside the dashboard. Every incident in this project comes from real
events received through the API that matched a documented rule.

---

## 1. The components

| Component | Directory | Purpose |
| --- | --- | --- |
| **Backend + dashboard** | `backend/`, `frontend/` | Receives events, detects patterns, stores incidents, serves the dashboard |
| **Reusable Python SDK** | `cybersec_ir/` | A few lines that instrument a website, mail gateway or endpoint agent |
| **Demo website** | `demo_website/` | A separate, independently runnable Flask site that uses the SDK |
| **Scenario tools** | `scripts/` | Send real login, phishing, ransomware, malware, webshell, scan and exfiltration events through the real API |

The dashboard and the demo website are separate applications with separate databases.
The demo site does not import any detection code — it only reports what happened.

---

## 2. Architecture

```
   Event sources (each holds a site API key)
   ┌────────────────────┬────────────────────┬────────────────────┐
   │ Flask website      │ Mail gateway       │ Endpoint agent     │
   │ logins, uploads    │ phishing reports   │ files, processes,  │
   │ HTTP requests      │                    │ AV detections      │
   └─────────┬──────────┴─────────┬──────────┴─────────┬──────────┘
             │  POST /api/events  │  X-API-Key: csir_… │
             └────────────────────┴────────────────────┘
                                  ▼
   ┌──────────────────────────────────────────────────────────┐
   │ CyberSec IR backend (Flask)                              │
   │                                                          │
   │  api_key ──► site lookup ──► rate limit ──► validation   │
   │                                              │           │
   │                              SQLite events ◄─┘           │
   │                                   │                      │
   │              detection engine (six rule families,        │
   │              each with its own rolling window)           │
   │                    ├─ credential access                  │
   │                    ├─ phishing                           │
   │                    ├─ ransomware                         │
   │                    ├─ malware                            │
   │                    ├─ web attacks                        │
   │                    └─ exfiltration                       │
   │                                   │                      │
   │                    incidents + evidence + ATT&CK id      │
   └───────────────┬──────────────────────────────────────────┘
                   │ HTTP Basic auth
                   ▼
   ┌──────────────────────────────────────────────────────────┐
   │ Dashboard (frontend/)                                    │
   │ stats · category/rule/status breakdowns · incidents ·    │
   │ evidence · event log · filtering · investigation status  │
   └──────────────────────────────────────────────────────────┘
```

The engine never scans files or sniffs traffic itself. It correlates **reports** from
sensors — exactly how a SIEM correlates log sources. That keeps the project honest: a
ransomware incident means "an endpoint agent reported a burst of file renames", not "this
project reverse-engineered a malware sample".

Full design notes, trust boundaries and schema: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## 3. Directory structure

```
cybersec-ir/
├── backend/
│   ├── app.py                  # routes, request handling, dashboard API
│   ├── db.py                   # SQLite persistence + schema migration
│   ├── detection.py            # rule engine (pure functions, 16 rules)
│   ├── pipeline.py             # event → detection → incident glue
│   ├── validation.py           # strict per-event-type payload validation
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
│   ├── simulate_bruteforce.py  # login failures through the real API
│   └── simulate_attack.py      # auth / phishing / ransomware / malware / webshell / scan / exfil / all
├── tests/
│   ├── test_detection.py       # credential-access rules
│   ├── test_detection_threats.py # phishing, ransomware, malware, web, exfil rules
│   ├── test_api.py             # ingestion, dashboard, persistence
│   ├── test_threat_api.py      # new event types end-to-end
│   └── test_sdk_integration.py # SDK ↔ demo website ↔ backend, live HTTP
├── docs/ARCHITECTURE.md
├── pyproject.toml              # installs the cybersec_ir package
├── requirements-dev.txt
└── README.md
```

---

## 4. Setup

Requires Python 3.10+.

```bash
git clone <your-repository-url>
cd cybersec-ir

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pip install -e .                   # installs the cybersec_ir SDK (editable)
```

### 4.1 Configure and start the backend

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

An existing database is migrated automatically on start: the `category` and
`mitre_technique` columns are added to `incidents` and backfilled for old rows.

### 4.2 Register the website and get an API key

```bash
python scripts/register_site.py --site-id demo-site --name "Demo Website"
```

It prints an API key **once** (`csir_...`). Only a SHA-256 hash is stored. Use `--list` to
list sites and `--rotate demo-site` to issue a new key.

### 4.3 Configure and start the demo website

```bash
cp demo_website/.env.example demo_website/.env
```

Put the API key into `demo_website/.env` as `CYBERSEC_API_KEY=csir_...`, then:

```bash
python demo_website/app.py
```

- Demo site: <http://127.0.0.1:5001>

---

## 5. Demonstrations

### 5.1 Credential access (browser)

1. Start the backend and the demo website.
2. Open <http://127.0.0.1:5001/register> and create a user.
3. Sign in once → `login_success`, **no incident**.
4. Sign out, then fail the password **five times within a minute**.
5. Open the dashboard and authenticate with `DASHBOARD_USER` / `DASHBOARD_PASSWORD`.
6. You should see **Brute Force** (high) and **Repeated Login Failures** (medium), each
   with an **Evidence** button showing the window, threshold, attempts and timeline.

### 5.2 Every rule family in one demo (one command each or all at once)

```bash
export CYBERSEC_API_KEY="csir_..."   # from step 4.2

python scripts/simulate_attack.py --api-key "$CYBERSEC_API_KEY" --scenario all

# or one family at a time
python scripts/simulate_attack.py --api-key "$CYBERSEC_API_KEY" --scenario auth
python scripts/simulate_attack.py --api-key "$CYBERSEC_API_KEY" --scenario phishing
python scripts/simulate_attack.py --api-key "$CYBERSEC_API_KEY" --scenario ransomware
python scripts/simulate_attack.py --api-key "$CYBERSEC_API_KEY" --scenario malware
python scripts/simulate_attack.py --api-key "$CYBERSEC_API_KEY" --scenario webshell
python scripts/simulate_attack.py --api-key "$CYBERSEC_API_KEY" --scenario scan
python scripts/simulate_attack.py --api-key "$CYBERSEC_API_KEY" --scenario exfil
```

Every event goes through the same validation, storage and detection pipeline as real
telemetry. What each scenario produces:

| Scenario | Incidents raised |
| --- | --- |
| `auth` | `brute_force` (high, twice: one per source IP), `password_spraying` (high), `repeated_failures` (medium), `credential_stuffing` (high) |
| `phishing` | `phishing_campaign` (high), `phishing_link_clicked` (high), `phishing_credential_submission` (critical) |
| `ransomware` | `shadow_copy_deletion` (critical), `ransomware_encryption_burst` (critical), `ransomware_extension` (high), `ransom_note` (high) |
| `malware` | `malware_outbreak` (high), `malware_persistence` (high) |
| `webshell` | `webshell_upload` (critical) |
| `scan` | `web_scanning` (medium) |
| `exfil` | `data_exfiltration` (high) |
| `all` | every row above, in that order, leaving the dashboard with incidents in all six categories |

The ransomware scenario creates real files in `artifacts/ransomware-demo/` (git-ignored),
renames them to `.locked` and drops a note, so you can show the directory next to the
dashboard. Nothing outside that scratch directory is touched.

Login-only check without a browser:

```bash
python scripts/simulate_bruteforce.py \
  --api-url http://127.0.0.1:5000 \
  --api-key "$CYBERSEC_API_KEY" \
  --site-id demo-site \
  --username test-account \
  --attempts 6
```

---

## 6. SDK usage

```python
import os
from flask import Flask, request, session
from cybersec_ir import CyberSecMonitor

app = Flask(__name__)
monitor = CyberSecMonitor(
    api_url=os.environ["CYBERSEC_API_URL"],
    api_key=os.environ["CYBERSEC_API_KEY"],   # never put this in HTML/JS
    site_id="my-site",
)

@app.post("/login")
def login():
    username = request.form["username"]
    if authenticate(username, request.form["password"]):
        session["user"] = username
        monitor.log_login(username, status="success", source_ip=request.remote_addr)
        return "ok"
    monitor.log_login(username, status="failed", source_ip=request.remote_addr)
    return "invalid credentials", 401
```

Other sensors use the same client:

```python
# Mail gateway / "report phishing" button
monitor.log_phishing_report(
    "secure-login-verify.example",
    source_ip=request.remote_addr,
    url="https://secure-login-verify.example/account/verify",
    recipient=username,
)

# Endpoint agent
monitor.log_file_activity(r"C:\data\report.docx.locked", "renamed",
                          source_ip="10.0.0.7", host="WS-07")
monitor.log_process_started("vssadmin.exe", source_ip="10.0.0.7", host="WS-07",
                            command_line="vssadmin delete shadows /all /quiet")
monitor.log_malware_detection("Trojan:Win32/Emotet", source_ip="10.0.0.7",
                              host="WS-07", path="C:/Users/Public/update.exe")

# Web server / reverse proxy
monitor.log_http_request("/uploads/shell.php", source_ip=request.remote_addr,
                         host="www.example.com", status=200, method="POST")
monitor.log_file_upload("shell.php", source_ip=request.remote_addr,
                        host="www.example.com", path="/var/www/uploads/shell.php")

# Firewall / proxy
monitor.log_data_transfer("198.51.100.200:443", 60_000_000,
                          source_ip="10.0.0.9", host="DB-01")
```

`report_event(event_type, source_ip=..., metadata={...})` is the generic form.

Key points:

- `source_ip` must be supplied by the integrating sensor (`request.remote_addr`).
  Forwarded headers are never trusted by the backend.
- **The SDK has no password parameter**, so a password cannot be forwarded by accident.
- Delivery failures are reported through `EventResult` (`result.delivered`,
  `result.error`) and never break the calling application. Use `raise_on_error=True` for
  exceptions.

---

## 7. Detection rules

Each family has its own rolling window and thresholds, all configurable. Findings are
labelled *suspicious activity*: they are indicators for an analyst, not proof that an
attack succeeded.

### Credential access (failed logins, 60 s window)

| Rule | Condition | Severity | ATT&CK |
| --- | --- | --- | --- |
| `brute_force` | ≥ 5 failures from one IP | high | T1110.001 |
| `password_spraying` | ≥ 5 distinct usernames from one IP | high | T1110.003 |
| `repeated_failures` | ≥ 3 failures against one account | medium | T1110 |
| `credential_stuffing` | ≥ 5 accounts **and** ≥ 5 IPs | high | T1110.004 |

### Phishing (reported emails, 10 min window)

| Rule | Condition | Severity | ATT&CK |
| --- | --- | --- | --- |
| `phishing_campaign` | ≥ 3 reports share a sender domain | high | T1566.002 |
| `phishing_link_clicked` | a reported URL is requested by a user | high | T1566.002 |
| `phishing_credential_submission` | a login succeeds with a referrer from a reported URL | critical | T1566.002 |

### Ransomware (endpoint file/process telemetry)

| Rule | Condition | Severity | ATT&CK |
| --- | --- | --- | --- |
| `ransomware_encryption_burst` | ≥ 50 distinct files changed on one host in 60 s | critical | T1486 |
| `ransomware_extension` | ≥ 3 files renamed to `.locked`, `.encrypted`, `.crypt`, … | high | T1486 |
| `ransomware_note` | a file named like a ransom instruction appears | high | T1486 |
| `shadow_copy_deletion` | `vssadmin`/`wbadmin`/`wmic` deletes backups | critical | T1490 |

### Malware (AV/EDR detections, 30 min window)

| Rule | Condition | Severity | ATT&CK |
| --- | --- | --- | --- |
| `malware_outbreak` | same signature on ≥ 3 hosts | high | T1204 |
| `malware_persistence` | Run key, scheduled task, cron or launchd entry created | high | T1547 |

### Web attacks (HTTP telemetry, 60 s window)

| Rule | Condition | Severity | ATT&CK |
| --- | --- | --- | --- |
| `webshell_upload` | a `.php`, `.jsp`, `.aspx`, `.exe`, … file is uploaded | critical | T1505.003 |
| `web_scanning` | ≥ 20 responses with status 404 from one IP | medium | T1595 |

### Exfiltration (outbound transfers, 5 min window)

| Rule | Condition | Severity | ATT&CK |
| --- | --- | --- | --- |
| `data_exfiltration` | ≥ 100 MB to one destination | high | T1041 |

Design details:

- **Evidence**: every incident stores the threshold, window, counts, affected
  hosts/accounts/IPs/files, event IDs, first/last timestamps and a capped timeline.
- **Duplicate control**: the same rule for the same subject (IP, host, account, domain,
  signature or destination) does not create another incident inside
  `DEDUP_COOLDOWN_SECONDS` (default 300).
- **Site isolation**: events from different sites are never combined.
- **Window anchoring**: the arriving event ends every window, so old events are never
  re-evaluated into duplicate incidents.

---

## 8. API reference

### Public

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/health` | none | Liveness check |
| `POST` | `/api/events` | `X-API-Key` | Ingest one security event |

Event body:

```json
{
  "site_id": "demo-site",
  "event_type": "file_activity",
  "source_ip": "10.0.0.7",
  "timestamp": "2026-11-22T12:00:00Z",
  "username": "j.doe",
  "metadata": { "host": "WS-07", "path": "C:/data/a.docx.locked", "action": "renamed" }
}
```

| `event_type` | Required metadata | Optional metadata |
| --- | --- | --- |
| `login_failed`, `login_success` | — (username required) | `endpoint`, `referrer`, `host` |
| `phishing_reported` | `sender_domain` | `url`, `sender`, `subject` |
| `malware_detected` | `signature` | `path`, `sha256`, `action`, `host` |
| `file_activity` | `path`, `action` (`created`/`modified`/`renamed`/`deleted`/`read`) | `host` |
| `process_started` | `process` | `command_line`, `parent`, `host` |
| `http_request` | `path` | `status`, `method`, `user_agent`, `url`, `host` |
| `file_uploaded` | `filename` | `path`, `host` |
| `data_transfer` | `destination`, `bytes_out` | `host` |

- `timestamp`: ISO-8601, optional (server time is used if omitted); far-future timestamps
  are rejected.
- `metadata`: optional, ≤ 20 flat scalar fields; credential-looking fields are rejected
  (`sha256` / `file_hash` are explicitly allowed).
- Unknown fields and unknown event types are rejected with `400`.

Responses: `201` with `event_id` and `incidents_created`, `400` invalid event, `401`
missing/invalid key, `413` body too large, `429` rate limited.

### Dashboard (HTTP Basic auth)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Dashboard UI |
| `GET` | `/api/dashboard/overview` | Stats, category/rule/severity breakdowns, sites, rule catalog |
| `GET` | `/api/dashboard/incidents` | Incidents; filters: `site_id`, `status`, `severity`, `category`, `rule`, `limit`, `offset` |
| `GET` | `/api/dashboard/incidents/<id>` | One incident with evidence |
| `PUT` | `/api/dashboard/incidents/<id>` | `{"status": "open"\|"investigating"\|"resolved"}` |
| `GET` | `/api/dashboard/events` | Security events; filters: `site_id`, `event_type`, `limit`, `offset` |

`/api/dashboard/overview` also returns `rule_catalog`, `categories` and `event_types`, so
the UI never duplicates rule metadata.

---

## 9. Configuration

All settings are environment variables (see `backend/.env.example`). Defaults in brackets.

| Variable | Meaning |
| --- | --- |
| `DASHBOARD_USER`, `DASHBOARD_PASSWORD` | Dashboard Basic-auth credentials (**required**) |
| `DATABASE_PATH` | SQLite file [`backend/cybersec_ir.db`] |
| `DETECTION_WINDOW_SECONDS` | Credential-access window [60] |
| `BRUTE_FORCE_THRESHOLD` | Failed attempts per IP [5] |
| `PASSWORD_SPRAY_THRESHOLD` | Distinct usernames per IP [5] |
| `REPEATED_FAILURE_THRESHOLD` | Failed attempts per account [3] |
| `STUFFING_USERNAME_THRESHOLD`, `STUFFING_IP_THRESHOLD` | Credential stuffing [5 / 5] |
| `PHISHING_WINDOW_SECONDS`, `PHISHING_CAMPAIGN_THRESHOLD` | Phishing campaign [600 / 3] |
| `RANSOMWARE_WINDOW_SECONDS`, `RANSOMWARE_FILE_THRESHOLD` | Encryption burst [60 / 50] |
| `RANSOMWARE_EXTENSION_THRESHOLD` | Files with ransomware extensions [3] |
| `MALWARE_WINDOW_SECONDS`, `MALWARE_OUTBREAK_THRESHOLD` | Outbreak across hosts [1800 / 3] |
| `WEB_WINDOW_SECONDS`, `WEB_SCAN_THRESHOLD` | 404 burst per IP [60 / 20] |
| `EXFILTRATION_WINDOW_SECONDS`, `EXFILTRATION_BYTES_THRESHOLD` | Outbound volume [300 / 100000000] |
| `DEDUP_COOLDOWN_SECONDS` | Duplicate-incident suppression window [300] |
| `MAX_EVENTS_SCANNED` | Safety cap on events evaluated per ingestion [500] |
| `MAX_CONTENT_LENGTH_BYTES` | Request body limit [16384] |
| `EVENT_RATE_LIMIT`, `EVENT_RATE_WINDOW_SECONDS` | Per-site ingestion limit [120 / 60s] |
| `ALLOWED_CLOCK_SKEW_SECONDS` | Future-timestamp tolerance [300] |
| `HOST`, `PORT` | Bind address [127.0.0.1:5000] |

Nothing secret is committed: `.env` files and `*.db` are git-ignored.

---

## 10. Tests

```bash
python -m pytest
```

68 tests cover:

1. A normal successful login (recorded, no incident)
2. A single failed login (no incident)
3. Brute force, password spraying, repeated failures and credential stuffing thresholds
4. Window expiration, window boundaries and site isolation
5. Duplicate-incident suppression
6. Invalid/missing API key rejection
7. Payload validation: bad IP, unknown fields, credential material, size limit, rate limit
8. Per-event-type validation: missing metadata, invalid file action, negative transfer size
9. Phishing campaign, clicked link and credential submission
10. Ransomware burst, extension, note and shadow-copy deletion thresholds
11. Malware outbreak across hosts and persistence detection
12. Webshell upload and 404 scanning thresholds
13. Data exfiltration volume per destination
14. Category filtering and the rule catalog exposed by the dashboard
15. Database persistence across application restarts
16. Dashboard protection, filters, statistics and investigation workflow
17. SDK graceful failure when the backend is unreachable
18. Full SDK integration: demo website → live backend → dashboard incident

The integration test starts a real HTTP server on an ephemeral port, so no external
services are needed.

---

## 11. Security notes and limitations

Implemented:

- Site API keys are random (`secrets.token_urlsafe(32)`), compared by hash, never stored raw.
- Dashboard access requires HTTP Basic auth from environment variables.
- No CORS; the dashboard is same-origin.
- The dashboard loads no third-party scripts or fonts (breakdowns are CSS bars), so it
  works without internet access.
- Strict per-event-type allow-list; credential-looking fields are rejected before storage.
- Password hashes are never sent by the SDK and are never stored in event records.
- Per-site sliding-window rate limit and a request-body size limit.
- The source IP is the value reported by the integrating sensor; `X-Forwarded-For` is
  never trusted.
- Parameterised SQL everywhere; dashboard values are HTML-escaped before rendering.

Known limitations (deliberate, for a lightweight project):

- HTTP Basic auth is only confidential over HTTPS. Put the dashboard behind TLS in
  production.
- Detection is threshold-based and depends entirely on the quality of the telemetry the
  sensors send. A sensor that does not report an action cannot be detected.
- File and process events are **reports**, not a live endpoint agent: the project ships a
  client library and a scenario tool, not a kernel driver or a file-system watcher.
- Signatures are matched as strings; there is no AV engine and no malware sandbox.
- The rate limiter is in-process memory; a multi-worker/multi-host deployment needs a
  shared store.
- SQLite is single-node. It suits a demo and small deployments.
- API keys are not scoped to individual endpoints and do not expire automatically; rotate
  them with `scripts/register_site.py --rotate`.
- The demo website has no CSRF tokens or password-reset flow; it is a teaching demo.
- Thresholds can produce false positives on shared IPs (e.g. NAT) and during legitimate
  bulk operations such as a backup job renaming many files.

---

## 12. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| Dashboard returns `503 dashboard_auth_not_configured` | Set `DASHBOARD_USER` and `DASHBOARD_PASSWORD` in `backend/.env`, restart |
| Demo shows "Event reporting is disabled" | `CYBERSEC_API_KEY` is empty in `demo_website/.env` |
| API returns `401 invalid_api_key` | Use the exact key printed by `register_site.py` |
| API returns `400 metadata must include …` | The event type is missing a required metadata field |
| No incidents after five failures | Check the *Events* tab and that attempts happened within the window |
| `429 rate_limited` | Raise `EVENT_RATE_LIMIT` or slow down the client |
| Old incidents show no ATT&CK technique | Restart the backend once; the migration backfills category/technique |

---

## 13. Project scope

Deliberately **not** included: machine learning, AI chat assistants, real malware samples,
live packet capture, GeoIP enrichment, email/Slack alerting and multi-tenant accounts.
The goal is a complete, explainable, end-to-end detection workflow across several threat
families.

Built for educational use.
