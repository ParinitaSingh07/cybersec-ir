#!/usr/bin/env python3
"""Register a website with the CyberSec IR backend and print its API key.

Usage::

    python scripts/register_site.py --site-id demo-site --name "Demo Website"
    python scripts/register_site.py --list
    python scripts/register_site.py --rotate demo-site

The API key is printed once and only a SHA-256 hash is stored in the database.
Keep the key in the monitored website's environment (never in HTML/JavaScript).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend import db  # noqa: E402
from backend.config import AppConfig  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage CyberSec IR website registrations")
    parser.add_argument("--site-id", help="Site identifier, e.g. demo-site")
    parser.add_argument("--name", help="Human readable site name")
    parser.add_argument("--rotate", metavar="SITE_ID", help="Rotate the API key of an existing site")
    parser.add_argument("--list", action="store_true", help="List registered sites")
    args = parser.parse_args()

    config = AppConfig.from_env()
    db.init_db(config.database_path)

    if args.list:
        sites = db.list_sites(config.database_path)
        if not sites:
            print("No sites registered.")
            return 0
        print(f"{'SITE ID':<20} {'NAME':<28} {'EVENTS':>7} {'INCIDENTS':>10}")
        for site in sites:
            print(
                f"{site['site_id']:<20} {site['name']:<28} "
                f"{site['event_count']:>7} {site['incident_count']:>10}"
            )
        return 0

    if args.rotate:
        api_key = db.rotate_site_key(config.database_path, args.rotate)
        if api_key is None:
            print(f"Site '{args.rotate}' is not registered.", file=sys.stderr)
            return 1
        print(f"New API key for '{args.rotate}' (store it now, it is not shown again):\n")
        print(api_key)
        return 0

    if not args.site_id:
        parser.error("--site-id is required (or use --list / --rotate)")
    try:
        site_id, api_key = db.create_site(config.database_path, args.site_id, args.name)
    except db.SiteAlreadyExistsError as exc:
        print(f"{exc}. Use --rotate {args.site_id} to issue a new key.", file=sys.stderr)
        return 1

    print(f"Registered site '{site_id}'.")
    print("API key (store it now, it is not shown again):\n")
    print(api_key)
    print("\nSet it on the monitored website as CYBERSEC_API_KEY.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
