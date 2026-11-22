# Demo Website

A small, independent Flask site used to prove that the CyberSec IR SDK detects
real authentication activity. It is **not** part of the monitoring backend and
shares no database with it.

## What it does

- Registers users with `werkzeug.security.generate_password_hash` (salted, slow hashes).
- Logs in / out with a signed session cookie.
- Reports every login attempt through `cybersec_ir.CyberSecMonitor`:
  - `status="failed"` when the username does not exist or the password is wrong.
  - `status="success"` after a correct password.
- Sends only `username`, `status`, `source_ip` and a tiny metadata dict.
  The password is never passed to the SDK.

## Run it

From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e .
cp demo_website/.env.example demo_website/.env
# put the API key from scripts/register_site.py into demo_website/.env
python demo_website/app.py
```

Open <http://127.0.0.1:5001>, register an account, then try logging in with a
wrong password five times within a minute. The CyberSec IR dashboard should show
a suspicious brute-force incident with the supporting event evidence.

If `CYBERSEC_API_KEY` is empty the site still works, but the banner warns that
event reporting is disabled.
