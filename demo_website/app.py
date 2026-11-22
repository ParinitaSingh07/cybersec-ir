"""Standalone demo website that integrates the CyberSec IR SDK.

This is a separate Flask application with its own local database. It has no
knowledge of CyberSec IR's detection rules: it only reports what happened
(login succeeded or failed, for which account, from which IP) and the central
backend decides whether that pattern is suspicious.

Run it with::

    python demo_website/app.py

Environment variables (see demo_website/.env.example):
    CYBERSEC_API_URL, CYBERSEC_API_KEY, CYBERSEC_SITE_ID,
    DEMO_SECRET_KEY, DEMO_DATABASE_PATH, DEMO_PORT
"""

from __future__ import annotations

import os
import re
import secrets
import sqlite3
import sys
from contextlib import closing
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

DEMO_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DEMO_DIR.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cybersec_ir import CyberSecMonitor  # noqa: E402

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


def init_db(database_path: str) -> None:
    Path(database_path).parent.mkdir(parents=True, exist_ok=True)
    with closing(connect(database_path)) as connection:
        connection.executescript(SCHEMA)
        connection.commit()


def connect(database_path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    return connection


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def client_ip() -> str:
    # request.remote_addr is the real peer as seen by this server. Forwarded
    # headers are deliberately ignored: a client can set them arbitrarily.
    return request.remote_addr or "127.0.0.1"


def create_app(config: dict | None = None) -> Flask:
    try:  # optional convenience for local development
        from dotenv import load_dotenv

        load_dotenv(DEMO_DIR / ".env")
    except ImportError:
        pass

    app = Flask(__name__)
    app.config.update(
        # A random per-process key is safer than a hardcoded default. Set
        # DEMO_SECRET_KEY to keep sessions across restarts.
        SECRET_KEY=os.getenv("DEMO_SECRET_KEY") or secrets.token_hex(32),
        DATABASE_PATH=os.getenv("DEMO_DATABASE_PATH", str(DEMO_DIR / "demo.db")),
        CYBERSEC_API_URL=os.getenv("CYBERSEC_API_URL", "http://127.0.0.1:5000"),
        CYBERSEC_API_KEY=os.getenv("CYBERSEC_API_KEY", ""),
        CYBERSEC_SITE_ID=os.getenv("CYBERSEC_SITE_ID", "demo-site"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if config:
        app.config.update(config)

    init_db(app.config["DATABASE_PATH"])

    monitor = None
    if app.config["CYBERSEC_API_KEY"]:
        monitor = CyberSecMonitor(
            api_url=app.config["CYBERSEC_API_URL"],
            api_key=app.config["CYBERSEC_API_KEY"],
            site_id=app.config["CYBERSEC_SITE_ID"],
            timeout=2.0,
            max_retries=0,
        )
    else:
        app.logger.warning(
            "CYBERSEC_API_KEY is not set: the demo works, but security events "
            "will NOT be reported to CyberSec IR."
        )
    app.extensions["cybersec_monitor"] = monitor

    # ------------------------------------------------------------------
    # Event reporting (the only place the SDK is used)
    # ------------------------------------------------------------------
    def report_login(username: str, status: str) -> None:
        if monitor is None:
            return
        result = monitor.log_login(
            username=username,
            status=status,
            source_ip=client_ip(),
            metadata={"endpoint": "/login", "demo": True},
        )
        if not result.delivered:
            app.logger.warning("Could not deliver login event to CyberSec IR: %s", result.error)
            flash("Note: the security monitor is currently unreachable.", "warning")

    @app.context_processor
    def inject_status() -> dict:
        return {
            "monitor_enabled": monitor is not None,
            "monitor_site_id": app.config["CYBERSEC_SITE_ID"],
        }

    # ------------------------------------------------------------------
    # Views
    # ------------------------------------------------------------------
    @app.get("/")
    def index():
        return redirect(url_for("dashboard" if session.get("user_id") else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            error = None
            if not USERNAME_PATTERN.match(username):
                error = (
                    "Username must be 3-64 characters: letters, numbers, dot, "
                    "dash or underscore."
                )
            elif len(password) < 8:
                error = "Password must be at least 8 characters."
            elif password != confirm_password:
                error = "Passwords do not match."

            if error is None:
                with closing(connect(app.config["DATABASE_PATH"])) as connection, connection:
                    try:
                        connection.execute(
                            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                            (username, generate_password_hash(password)),
                        )
                    except sqlite3.IntegrityError:
                        error = "That username is already taken."

            if error:
                flash(error, "error")
                return render_template("register.html", username=username), 400

            flash("Account created. Please sign in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html", username="")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""

            with closing(connect(app.config["DATABASE_PATH"])) as connection:
                user = connection.execute(
                    "SELECT * FROM users WHERE username = ?", (username,)
                ).fetchone()

            if user is None or not check_password_hash(user["password_hash"], password):
                if username:
                    report_login(username, "failed")
                flash("Invalid username or password.", "error")
                return render_template("login.html", username=username), 401

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            report_login(user["username"], "success")
            flash("Signed in successfully.", "success")
            return redirect(url_for("dashboard"))

        return render_template("login.html", username="")

    @app.post("/logout")
    def logout():
        session.clear()
        flash("Signed out.", "success")
        return redirect(url_for("login"))

    @app.get("/dashboard")
    @login_required
    def dashboard():
        return render_template("dashboard.html")

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "cybersec-ir-demo"}

    return app


if __name__ == "__main__":  # pragma: no cover - manual entry point
    application = create_app()
    application.run(
        host=os.getenv("DEMO_HOST", "127.0.0.1"),
        port=int(os.getenv("DEMO_PORT", "5001")),
        debug=os.getenv("DEMO_DEBUG") == "1",
    )
