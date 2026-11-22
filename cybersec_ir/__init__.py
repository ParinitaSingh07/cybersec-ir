"""Reusable Python SDK for the CyberSec IR website security monitor.

Typical integration inside an existing Flask app::

    from cybersec_ir import CyberSecMonitor

    monitor = CyberSecMonitor(
        api_url="http://127.0.0.1:5000",
        api_key=os.environ["CYBERSEC_API_KEY"],
    )
    monitor.log_login(username="john", status="failed", source_ip=request.remote_addr)
"""

from cybersec_ir.client import CyberSecMonitor, EventResult
from cybersec_ir.exceptions import (
    CyberSecConfigurationError,
    CyberSecError,
    CyberSecTransportError,
)

__version__ = "0.1.0"

__all__ = [
    "CyberSecMonitor",
    "EventResult",
    "CyberSecError",
    "CyberSecConfigurationError",
    "CyberSecTransportError",
    "__version__",
]
