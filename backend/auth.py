"""API-key authentication, dashboard HTTP Basic auth and rate limiting.

The dashboard Basic-auth verifier treats any malformed ``Authorization`` header
as a failed login (returns ``False``), so a malformed Basic header yields HTTP
401 rather than a server error.
"""

from __future__ import annotations

import base64
import hmac
import threading
import time
from collections import defaultdict, deque
from typing import Callable

from flask import Response, jsonify


class RateLimiter:
    """In-memory sliding-window limiter.

    This is intentionally simple: it protects a single backend process from a
    runaway or malicious client. A multi-process deployment would move the
    counters into a shared store (e.g. Redis), which is out of scope here.
    """

    def __init__(
        self,
        limit: int,
        window_seconds: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if limit < 1 or window_seconds < 1:
            raise ValueError("rate limit and window must be positive integers")
        self.limit = limit
        self.window_seconds = window_seconds
        self._clock = clock
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = self._clock()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            if len(self._buckets) > 10_000:  # crude memory guard
                for stale_key in [
                    candidate
                    for candidate, entries in self._buckets.items()
                    if not entries or entries[-1] <= cutoff
                ]:
                    del self._buckets[stale_key]
            return True


def verify_basic_auth(header: str | None, username: str, password: str) -> bool:
    if not header or not header.lower().startswith("basic "):
        return False
    try:
        decoded = base64.b64decode(header.split(" ", 1)[1], validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    supplied_user, separator, supplied_password = decoded.partition(":")
    if not separator:
        return False
    # compare_digest keeps both comparisons constant-time.
    user_ok = hmac.compare_digest(supplied_user, username)
    password_ok = hmac.compare_digest(supplied_password, password)
    return user_ok and password_ok


def unauthorized_response() -> Response:
    response = jsonify(
        {
            "error": "authentication_required",
            "message": "Dashboard authentication required.",
        }
    )
    response.status_code = 401
    response.headers["WWW-Authenticate"] = 'Basic realm="CyberSec IR Dashboard", charset="UTF-8"'
    return response
