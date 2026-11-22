"""Client for the CyberSec IR event ingestion API.

Design notes
------------
* The API key is only used in a server-to-server ``X-API-Key`` header. This
  module is intended to be imported by a backend (Flask, Django, CLI, worker),
  never shipped to a browser.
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

__all__ = ["CyberSecMonitor", "EventResult"]

LOGGER = logging.getLogger("cybersec_ir")

FAILED_ALIASES = {"failed", "failure", "fail", "login_failed", "invalid"}
SUCCESS_ALIASES = {"success", "succeeded", "successful", "login_success", "ok"}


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
        self._session = session or requests.Session()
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

    def log_event(
        self,
        event_type: str,
        username: str,
        source_ip: str,
        *,
        timestamp: datetime | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> EventResult:
        if event_type not in {"login_failed", "login_success"}:
            raise ValueError("event_type must be 'login_failed' or 'login_success'")

        payload: dict[str, Any] = {
            "event_type": event_type,
            "username": username,
            "source_ip": source_ip,
            "timestamp": _format_timestamp(timestamp),
        }
        if self.site_id:
            payload["site_id"] = self.site_id
        if metadata:
            payload["metadata"] = dict(metadata)

        return self._post(payload)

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
