#!/usr/bin/env python3
"""Send a realistic attack scenario through the real CyberSec IR API.

Every event below goes through the same validation, storage and detection
pipeline as telemetry from a real sensor. Nothing is inserted into the
database directly and no incident is fabricated: the rules decide.

Scenarios
---------
``phishing``    three reported emails from one sender, a clicked link and a
                login that submitted credentials afterwards
``ransomware``  shadow-copy deletion, 60 files renamed to ``.locked`` and a
                ransom note (real files are created in a scratch directory)
``malware``     the same signature on three hosts plus a Run-key persistence
``webshell``    a ``.php`` upload followed by a request for the uploaded file
``scan``        a burst of 404 responses from one address
``exfil``       large outbound transfers to one destination
``auth``        brute force, password spraying and credential stuffing
``all``         every scenario above, one after another

Example::

    python scripts/simulate_attack.py \\
        --api-url http://127.0.0.1:5000 \\
        --api-key "$CYBERSEC_API_KEY" \\
        --site-id demo-site \\
        --scenario ransomware
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cybersec_ir import CyberSecMonitor  # noqa: E402

PHISH_DOMAIN = "secure-login-verify.example"
PHISH_URL = f"https://{PHISH_DOMAIN}/account/verify"


def _report(label: str, result) -> bool:  # type: ignore[no-untyped-def]
    if not result.delivered:
        print(f"  {label}: NOT delivered - {result.error}", file=sys.stderr)
        return False
    rules = ", ".join(item["rule"] for item in result.incidents_created) or "none"
    print(f"  {label}: event {result.event_id}; incidents: {rules}")
    return True


def scenario_auth(monitor: CyberSecMonitor, ip: str) -> bool:
    print("Reporting failed logins: brute force, spraying and credential stuffing ...")
    ok = True
    for index in range(1, 7):
        ok &= _report(
            f"failed login admin #{index}",
            monitor.log_login("admin", "failed", source_ip=ip),
        )

    for username in ["svc-web", "svc-db", "svc-mail", "svc-backup", "svc-ci", "svc-vpn"]:
        ok &= _report(
            f"failed login {username}",
            monitor.log_login(username, "failed", source_ip="203.0.113.91"),
        )

    for index in range(1, 7):
        ok &= _report(
            f"stuffing attempt user{index}",
            monitor.log_login(f"user{index}", "failed", source_ip=f"198.18.0.{index}"),
        )
    return ok


def scenario_phishing(monitor: CyberSecMonitor, ip: str) -> bool:
    print("Reporting a phishing campaign, a click and a credential submission ...")
    ok = True
    for index, recipient in enumerate(["alice", "bob", "carol"], start=1):
        ok &= _report(
            f"report {index} ({recipient})",
            monitor.log_phishing_report(
                PHISH_DOMAIN,
                source_ip=ip,
                url=PHISH_URL,
                sender=f"it-support@{PHISH_DOMAIN}",
                subject="Your mailbox will be disabled",
                recipient=recipient,
            ),
        )

    ok &= _report(
        "link opened by alice",
        monitor.log_http_request(
            "/account/verify",
            source_ip="198.51.100.44",
            host="www.demo-site.test",
            status=200,
            url=PHISH_URL,
            username="alice",
            user_agent="Mozilla/5.0 (phishing click)",
        ),
    )
    ok &= _report(
        "alice signed in from the phishing page",
        monitor.log_login(
            username="alice",
            status="success",
            source_ip="198.51.100.44",
            metadata={"referrer": PHISH_URL, "endpoint": "/login"},
        ),
    )
    return ok


def _ensure_clean_scratchdir(workdir: Path, *, confirm_destroy: bool) -> None:
    """Prepare a scratch directory for the ransomware demo.

    The ransomware scenario creates real files only inside this directory, so the
    only destructive operation is removing a previous run's files. That is
    allowed only when the caller passes ``confirm_destroy=True``, which the CLI
    exposes as ``--yes-destroy-scratch``. Otherwise the function raises with the
    exact path that would have been deleted so the operator can decide.
    """
    if not workdir.exists():
        workdir.mkdir(parents=True, exist_ok=True)
        return

    resolved = workdir.resolve()
    if not confirm_destroy:
        raise SystemExit(
            f"Refusing to remove existing scratch directory: {resolved}\n"
            "The ransomware scenario re-creates real files there. To re-run it and "
            "replace the previous files, pass --yes-destroy-scratch.\n"
            "To keep the existing files, pass a different --workdir.\n"
        )
    print(f"Removing previous scratch directory: {resolved}")
    shutil.rmtree(resolved)
    resolved.mkdir(parents=True)


def scenario_ransomware(
    monitor: CyberSecMonitor, ip: str, host: str, workdir: Path, files: int,
    *, confirm_destroy: bool = False,
) -> bool:
    print(f"Preparing scratch directory with {files} files: {workdir}")
    _ensure_clean_scratchdir(workdir, confirm_destroy=confirm_destroy)
    documents = workdir / "documents"
    documents.mkdir(exist_ok=True)

    created = []
    for index in range(files):
        path = documents / f"report-{index:03d}.docx"
        path.write_text(f"demo document {index}\n", encoding="utf-8")
        created.append(path)

    print("Reporting backup deletion, file encryption and the ransom note ...")
    ok = _report(
        "shadow copies deleted",
        monitor.log_process_started(
            "vssadmin.exe",
            source_ip=ip,
            host=host,
            command_line="vssadmin delete shadows /all /quiet",
            parent="cmd.exe",
            username="SYSTEM",
        ),
    )

    for path in created:
        encrypted = path.with_suffix(path.suffix + ".locked")
        path.rename(encrypted)
        ok &= _report(
            f"encrypted {encrypted.name}",
            monitor.log_file_activity(
                str(encrypted), "renamed", source_ip=ip, host=host, username="SYSTEM"
            ),
        )

    note = documents / "HOW_TO_RESTORE_FILES.txt"
    note.write_text(
        "Your files are encrypted.\nThis is a demo ransom note.\n", encoding="utf-8"
    )
    ok &= _report(
        "ransom note dropped",
        monitor.log_file_activity(
            str(note), "created", source_ip=ip, host=host, username="SYSTEM"
        ),
    )
    return ok


def scenario_malware(monitor: CyberSecMonitor, ip: str) -> bool:
    print("Reporting the same signature on three hosts and a persistence entry ...")
    ok = True
    for index, host in enumerate(["WS-01", "WS-02", "WS-03"], start=1):
        ok &= _report(
            f"detection on {host}",
            monitor.log_malware_detection(
                "Trojan:Win32/Emotet.Demo",
                source_ip=f"10.20.0.{index}",
                host=host,
                path="C:/Users/Public/update.exe",
                sha256="a" * 64,
                username="j.doe",
            ),
        )
    ok &= _report(
        "Run key installed on WS-02",
        monitor.log_process_started(
            "reg.exe",
            source_ip="10.20.0.2",
            host="WS-02",
            command_line=(
                'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" '
                '/v Updater /d C:\\Users\\Public\\update.exe /f'
            ),
            username="j.doe",
        ),
    )
    return ok


def scenario_webshell(monitor: CyberSecMonitor, ip: str) -> bool:
    print("Reporting a webshell upload and a request for the uploaded file ...")
    ok = _report(
        "upload of shell.php",
        monitor.log_file_upload(
            "shell.php",
            source_ip=ip,
            host="www.demo-site.test",
            path="/var/www/uploads/shell.php",
            username="anonymous",
        ),
    )
    ok &= _report(
        "request for shell.php",
        monitor.log_http_request(
            "/uploads/shell.php",
            source_ip=ip,
            host="www.demo-site.test",
            status=200,
            method="POST",
            user_agent="curl/8.5.0",
        ),
    )
    return ok


def scenario_scan(monitor: CyberSecMonitor, ip: str, attempts: int) -> bool:
    print(f"Sending {attempts} requests for paths that do not exist ...")
    ok = True
    for index in range(1, attempts + 1):
        ok &= _report(
            f"404 #{index}",
            monitor.log_http_request(
                f"/admin/config-{index}.php",
                source_ip=ip,
                host="www.demo-site.test",
                status=404,
                user_agent="Nikto/2.5",
            ),
        )
    return ok


def scenario_exfil(monitor: CyberSecMonitor, ip: str) -> bool:
    print("Reporting large outbound transfers to one destination ...")
    ok = True
    for index in range(1, 4):
        ok &= _report(
            f"transfer {index}",
            monitor.log_data_transfer(
                "198.51.100.200:443",
                60_000_000,
                source_ip=ip,
                host="DB-01",
                username="svc_backup",
            ),
        )
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a CyberSec IR attack scenario")
    parser.add_argument("--api-url", default="http://127.0.0.1:5000")
    parser.add_argument("--api-key", required=True, help="Site API key (use an environment variable)")
    parser.add_argument("--site-id", default=None)
    parser.add_argument(
        "--scenario",
        choices=[
            "auth",
            "phishing",
            "ransomware",
            "malware",
            "webshell",
            "scan",
            "exfil",
            "all",
        ],
        default="phishing",
    )
    parser.add_argument("--source-ip", default="203.0.113.66",
                        help="Documentation-range IP used for the scenario")
    parser.add_argument("--host", default="WS-07", help="Host name for endpoint events")
    parser.add_argument("--files", type=int, default=60,
                        help="Number of files the ransomware scenario encrypts")
    parser.add_argument("--requests", type=int, default=25,
                        help="Number of requests the scan scenario sends")
    parser.add_argument(
        "--workdir",
        default=str(PROJECT_ROOT / "artifacts" / "ransomware-demo"),
        help="Scratch directory for the ransomware scenario",
    )
    parser.add_argument(
        "--yes-destroy-scratch",
        action="store_true",
        help="Remove any existing files in --workdir before the ransomware scenario runs",
    )
    args = parser.parse_args()

    monitor = CyberSecMonitor(
        api_url=args.api_url,
        api_key=args.api_key,
        site_id=args.site_id,
        timeout=5.0,
        max_retries=0,
    )

    def run_auth() -> bool:
        return scenario_auth(monitor, args.source_ip)

    def run_phishing() -> bool:
        return scenario_phishing(monitor, args.source_ip)

    def run_ransomware() -> bool:
        return scenario_ransomware(
            monitor,
            args.source_ip,
            args.host,
            Path(args.workdir),
            args.files,
            confirm_destroy=args.yes_destroy_scratch,
        )

    def run_malware() -> bool:
        return scenario_malware(monitor, args.source_ip)

    def run_webshell() -> bool:
        return scenario_webshell(monitor, args.source_ip)

    def run_scan() -> bool:
        return scenario_scan(monitor, args.source_ip, args.requests)

    def run_exfil() -> bool:
        return scenario_exfil(monitor, args.source_ip)

    runners = {
        "auth": run_auth,
        "phishing": run_phishing,
        "ransomware": run_ransomware,
        "malware": run_malware,
        "webshell": run_webshell,
        "scan": run_scan,
        "exfil": run_exfil,
    }
    order = ["auth", "phishing", "scan", "webshell", "ransomware", "malware", "exfil"]
    chosen = order if args.scenario == "all" else [args.scenario]

    ok = True
    for name in chosen:
        if len(chosen) > 1:
            print(f"\n=== {name} ===")
        ok &= runners[name]()

    if not ok:
        print("One or more events could not be delivered.", file=sys.stderr)
        return 1

    print("Done. Open the CyberSec IR dashboard and filter by category.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
