"""Exceptions raised by the CyberSec IR SDK."""

from __future__ import annotations


class CyberSecError(Exception):
    """Base class for all SDK errors."""


class CyberSecConfigurationError(CyberSecError, ValueError):
    """The monitor was configured with unusable values (e.g. no API key)."""


class CyberSecTransportError(CyberSecError):
    """The backend could not be reached or returned an unusable response."""
