"""CyberSec IR backend package.

The backend has four responsibilities:

* ``app``        - Flask application, HTTP routes and request validation.
* ``db``         - SQLite persistence (sites, authentication events, incidents).
* ``detection``  - Time-window rule engine that produces evidence-based findings.
* ``pipeline``   - Glue between an ingested event and the detection engine.
"""

__version__ = "2.0.0"
