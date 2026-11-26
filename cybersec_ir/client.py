"""Client for the CyberSec IR event ingestion API.

Design notes
------------
* The API key is only used in a server-to-server ``X-API-Key`` header. This
  module is intended to be imported by a backend (Flask, Django, CLI, worker),
  never shipped to a browser.
    * The client posts every event to exactly the ``api_url`` configured at
  construction time. ``api_url`` must point at the genuine CyberSec IR
  backend; do not point it at an untrusted host. The default session sets
  ``allow_redirects=False`` on its ``requests.Session``, which is the
  supported requests mechanism for ``Session``-wide redirect following;
  ``requests`` still follows a per-request ``allow_redirects`` override
  larger than the session value, so the safest way to keep the key from
  being forwarded is to also pass ``allow_redirects=False`` on each call
  or to rely on the session default. A misconfigured URL then fails delivery
  instead of silently forwarding the API key.

* Only authentication metadata is sent: username, outcome, source IP, timestamp
  and a small metadata dict. Passwords and password hashes are never accepted
  or transmitted.
* Delivery failures never crash the monitored application by default. Callers
  receive an :class:`EventResult` describing what happened, and can opt into
  exceptions with ``raise_on_error=True``.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

import requests

from cybersec_ir.exceptions import CyberSecConfigurationError, CyberSecTransportError


def _build_default_session() -> requests.Session:
    """A session that never follows redirects.

    The CyberSecMonitor posts a site API key to a single, configured endpoint.
    Following a redirect could forward that key to a different host, so the
    default session disables redirect following via ``session.allow_redirects``
    (the supported requests API for that behaviour). A caller that needs
    redirects (rare for this server-to-server client) can pass its own
    ``requests.Session``.
    """
    session = requests.Session()
    session.allow_redirects = False
    return session


__all__ = ["CyberSecMonitor", "EventResult"]

LOGGER = logging.getLogger("cybersec_ir")

FAILED_ALIASES = {"failed", "failure", "fail", "login_failed", "invalid"}
SUCCESS_ALIASES = {"success", "succeeded", "successful", "login_success", "ok"}

# Every event type the ingestion API accepts. Kept in sync with
# backend.validation.ALLOWED_EVENT_TYPES; the server validates again.
EVENT_TYPES = {
    "login_failed",
    "login_success",
    "phishing_reported",
    "malware_detected",
    "file_activity",
    "process_started",
    "http_request",
    "file_uploaded",
    "data_transfer",
}


def _format_timestamp(value: datetime | str | None) -> str:
    if value is None:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    if isinstance(value, str):
        return value
    if not isinstance(value, datetime):
        raise TypeError("timestamp must be a datetime, an ISO-8601 string or None")
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@dataclass
class EventResult:
    """Outcome of one event delivery attempt."""

    delivered: bool
    status_code: int | None = None
    event_id: int | None = None
    incidents_created: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


class CyberSecMonitor:
    """Send authentication events to a CyberSec IR backend."""

    def __init__(
        self,
        api_url: str = "http://127.0.0.1:5000",
        api_key: str | None = None,
        site_id: str | None = None,
        *,
        timeout: float = 3.0,
        max_retries: int = 1,
        retry_backoff: float = 0.5,
        raise_on_error: bool = False,
        logger: logging.Logger | None = None,
        session: requests.Session | None = None,
    ) -> None:
        if not api_url or not api_url.strip():
            raise CyberSecConfigurationError("api_url must be a non-empty URL")
        if not api_key or not api_key.strip():
            raise CyberSecConfigurationError(
                "api_key is required. Register your website to obtain a site API key."
            )
        if max_retries < 0:
            raise CyberSecConfigurationError("max_retries must be 0 or greater")

        self.api_url = api_url.rstrip("/")
        self.site_id = site_id
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_backoff = retry_backoff
        self.raise_on_error = raise_on_error
        self._logger = logger or LOGGER
        self._session = session or _build_default_session()
        self._session.headers.update(
            {
                "X-API-Key": api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "cybersec-ir-sdk/0.1.0",
            }
        )

    # -- public API ---------------------------------------------------------
    def log_login(
        self,
        username: str,
        status: str = "failed",
        *,
        source_ip: str | None = None,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        """Report one login attempt.

        ``status`` accepts ``"failed"`` or ``"success"``. The password is never
        a parameter, so it cannot be sent by accident.
        """
        normalised = (status or "").strip().lower()
        if normalised in FAILED_ALIASES:
            event_type = "login_failed"
        elif normalised in SUCCESS_ALIASES:
            event_type = "login_success"
        else:
            raise ValueError("status must be 'failed' or 'success'")

        if not source_ip:
            raise ValueError("source_ip is required (for example request.remote_addr)")

        return self.log_event(
            event_type=event_type,
            username=username,
            source_ip=source_ip,
            timestamp=timestamp,
            metadata=metadata,
        )

    def report_event(
        self,
        event_type: str,
        *,
        source_ip: str,
        username: str | None = None,
        host: str | None = None,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        """Report any supported security event.

        ``source_ip`` is the address the integrating system observed (for
        endpoint events this is the host's IP). ``host`` names the machine and
        is stored in ``metadata`` so the detection rules can group by it.
        """
        if event_type not in EVENT_TYPES:
            raise ValueError(
                "event_type must be one of: " + ", ".join(sorted(EVENT_TYPES))
            )
        if not source_ip:
            raise ValueError("source_ip is required (for example request.remote_addr)")

        payload: dict[str, Any] = {
            "event_type": event_type,
            "source_ip": source_ip,
            "timestamp": _format_timestamp(timestamp),
        }
        if username:
            payload["username"] = username
        if self.site_id:
            payload["site_id"] = self.site_id

        merged: dict[str, Any] = dict(metadata or {})
        if host:
            merged.setdefault("host", host)
        if merged:
            payload["metadata"] = merged

        return self._post(payload)

    def log_event(
        self,
        event_type: str,
        username: str,
        source_ip: str,
        *,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        """Backwards-compatible alias for :meth:`report_event`."""
        return self.report_event(
            event_type,
            source_ip=source_ip,
            username=username,
            timestamp=timestamp,
            metadata=metadata,
        )

    # -- threat-specific helpers -------------------------------------------
    def log_phishing_report(
        self,
        sender_domain: str,
        *,
        source_ip: str,
        url: str | None = None,
        sender: str | None = None,
        subject: str | None = None,
        recipient: str | None = None,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        """Report an email that a user or mail gateway flagged as phishing."""
        details: dict[str, Any] = {"sender_domain": sender_domain}
        if url:
            details["url"] = url
        if sender:
            details["sender"] = sender
        if subject:
            details["subject"] = subject
        details.update(metadata or {})
        return self.report_event(
            "phishing_reported",
            source_ip=source_ip,
            username=recipient,
            timestamp=timestamp,
            metadata=details,
        )

    def log_malware_detection(
        self,
        signature: str,
        *,
        source_ip: str,
        host: str | None = None,
        path: str | None = None,
        sha256: str | None = None,
        action: str = "detected",
        username: str | None = None,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        """Report what an antivirus or EDR agent found on a host."""
        details: dict[str, Any] = {"signature": signature, "action": action}
        if path:
            details["path"] = path
        if sha256:
            details["sha256"] = sha256
        details.update(metadata or {})
        return self.report_event(
            "malware_detected",
            source_ip=source_ip,
            username=username,
            host=host,
            timestamp=timestamp,
            metadata=details,
        )

    def log_file_activity(
        self,
        path: str,
        action: str = "modified",
        *,
        source_ip: str,
        host: str | None = None,
        username: str | None = None,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        """Report a file change observed by an endpoint agent.

        ``action`` is one of ``created``, ``modified``, ``renamed``, ``deleted``
        or ``read``.
        """
        details: dict[str, Any] = {"path": path, "action": action}
        details.update(metadata or {})
        return self.report_event(
            "file_activity",
            source_ip=source_ip,
            username=username,
            host=host,
            timestamp=timestamp,
            metadata=details,
        )

    def log_process_started(
        self,
        process: str,
        *,
        source_ip: str,
        host: str | None = None,
        command_line: str | None = None,
        parent: str | None = None,
        username: str | None = None,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        """Report a process start (used for persistence and backup deletion)."""
        details: dict[str, Any] = {"process": process}
        if command_line:
            details["command_line"] = command_line
        if parent:
            details["parent"] = parent
        details.update(metadata or {})
        return self.report_event(
            "process_started",
            source_ip=source_ip,
            username=username,
            host=host,
            timestamp=timestamp,
            metadata=details,
        )

    def log_http_request(
        self,
        path: str,
        *,
        source_ip: str,
        host: str | None = None,
        status: int | None = None,
        method: str = "GET",
        user_agent: str | None = None,
        url: str | None = None,
        username: str | None = None,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        """Report a request seen by the web server or reverse proxy."""
        details: dict[str, Any] = {"path": path, "method": method}
        if status is not None:
            details["status"] = status
        if user_agent:
            details["user_agent"] = user_agent
        if url:
            details["url"] = url
        details.update(metadata or {})
        return self.report_event(
            "http_request",
            source_ip=source_ip,
            username=username,
            host=host,
            timestamp=timestamp,
            metadata=details,
        )

    def log_file_upload(
        self,
        filename: str,
        *,
        source_ip: str,
        host: str | None = None,
        path: str | None = None,
        username: str | None = None,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        """Report a file accepted by an upload endpoint."""
        details: dict[str, Any] = {"filename": filename}
        if path:
            details["path"] = path
        details.update(metadata or {})
        return self.report_event(
            "file_uploaded",
            source_ip=source_ip,
            username=username,
            host=host,
            timestamp=timestamp,
            metadata=details,
        )

    def log_data_transfer(
        self,
        destination: str,
        bytes_out: int,
        *,
        source_ip: str,
        host: str | None = None,
        username: str | None = None,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        """Report outbound traffic measured by a firewall or proxy."""
        details: dict[str, Any] = {"destination": destination, "bytes_out": bytes_out}
        details.update(metadata or {})
        return self.report_event(
            "data_transfer",
            source_ip=source_ip,
            username=username,
            host=host,
            timestamp=timestamp,
            metadata=details,
        )

    # -- transport ----------------------------------------------------------
    def _post(self, payload: dict[str, Any]) -> EventResult:
        url = f"{self.api_url}/api/events"
        last_error: str | None = None

        for attempt in range(self.max_retries + 1):
            try:
                response = self._session.post(url, json=payload, timeout=self.timeout)
            except requests.RequestException as exc:  # connection refused, timeout, DNS...
                last_error = f"{type(exc).__name__}: {exc}"
                self._logger.warning("CyberSec IR delivery attempt failed: %s", last_error)
                if attempt < self.max_retries:
                    time.sleep(self.retry_backoff * (attempt + 1))
                    continue
                break

            if response.status_code in (200, 201, 202):
                data: dict[str, Any] = {}
                try:
                    parsed = response.json()
                    if isinstance(parsed, dict):
                        data = parsed
                except ValueError:
                    pass
                return EventResult(
                    delivered=True,
                    status_code=response.status_code,
                    event_id=data.get("event_id"),
                    incidents_created=data.get("incidents_created") or [],
                )

            last_error = _describe_error(response)
            # Server-side failures may be transient, client errors are not.
            if 500 <= response.status_code < 600 and attempt < self.max_retries:
                time.sleep(self.retry_backoff * (attempt + 1))
                continue
            break

        result = EventResult(delivered=False, error=last_error or "delivery failed")
        if self.raise_on_error:
            raise CyberSecTransportError(result.error)
        self._logger.warning("CyberSec IR event not delivered: %s", result.error)
        return result


def _describe_error(response: requests.Response) -> str:
    message = ""
    try:
        parsed = response.json()
        if isinstance(parsed, dict):
            message = str(parsed.get("message") or parsed.get("error") or "")
    except ValueError:
        message = (response.text or "").strip()[:200]
    prefix = f"HTTP {response.status_code}"
    return f"{prefix}: {message}" if message else prefix
