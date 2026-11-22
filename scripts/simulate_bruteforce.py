#!/usr/bin/env python3
"""Optional testing tool: send failed-login events through the real API.

This is NOT a simulation inside the dashboard. Every event goes through the
same validation, storage and detection pipeline as a real login attempt. It is
useful to verify a deployment without clicking through the demo website.

Example::

    python scripts/simulate_bruteforce.py \
        --api-url http://127.0.0.1:5000 \
        --api-key "$CYBERSEC_API_KEY" \
        --site-id demo-site \
        --username john \
        --attempts 6
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cybersec_ir import CyberSecMonitor  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Send test authentication events to CyberSec IR")
    parser.add_argument("--api-url", default="http://127.0.0.1:5000")
    parser.add_argument("--api-key", required=True, help="Site API key (use an environment variable)")
    parser.add_argument("--site-id", default=None)
    parser.add_argument("--username", default="test-account")
    parser.add_argument("--source-ip", default="203.0.113.10",
                        help="Documentation-range IP used for this test")
    parser.add_argument("--attempts", type=int, default=5)
    parser.add_argument("--status", choices=["failed", "success"], default="failed")
    args = parser.parse_args()

    if args.attempts < 1:
        parser.error("--attempts must be at least 1")

    monitor = CyberSecMonitor(
        api_url=args.api_url,
        api_key=args.api_key,
        site_id=args.site_id,
        timeout=5.0,
        max_retries=0,
    )

    print(f"Sending {args.attempts} '{args.status}' login event(s) for '{args.username}' ...")
    for index in range(1, args.attempts + 1):
        result = monitor.log_login(
            username=args.username,
            status=args.status,
            source_ip=args.source_ip,
            metadata={"tool": "simulate_bruteforce", "attempt": index},
        )
        if result.delivered:
            rules = ", ".join(item["rule"] for item in result.incidents_created) or "none"
            print(f"  #{index}: delivered (event {result.event_id}); incidents created: {rules}")
        else:
            print(f"  #{index}: NOT delivered - {result.error}", file=sys.stderr)
            return 1

    print("Done. Open the CyberSec IR dashboard to inspect incidents and evidence.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
