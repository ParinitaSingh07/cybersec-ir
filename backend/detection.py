"""Rule-based detection engine for several threat families.

The engine is deliberately small and explainable:

* Every rule evaluates a rolling window that ends at the newest event (or at
  the event that triggered the evaluation).
* A finding is "suspicious activity", never a claim that an attack succeeded.
* Each finding carries the evidence (event ids, timestamps, hosts, accounts,
  file paths) that produced it so an analyst can verify why it exists.

The engine is a pure function over ``SecurityEvent`` objects, which makes the
rules straightforward to unit test without a database or a web server.

Threat families
---------------
``credential_access``  brute force, password spraying, repeated failures, stuffing
``phishing``           reported campaigns, clicked links, credential submission
``ransomware``         encryption bursts, ransomware extensions, notes, shadow copies
``malware``            signature outbreaks, persistence mechanisms
``web_attack``         webshell uploads, vulnerability scanning
``exfiltration``       large outbound transfers

The engine does not inspect files or network traffic itself. It correlates the
*reports* that an instrumented website, mail gateway, endpoint agent or proxy
sends to the ingestion API -- the same way a SIEM correlates log sources.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable, Sequence

from backend.config import DetectionConfig
from backend.timeutils import format_ts

# ---------------------------------------------------------------------------
# Event vocabulary
# ---------------------------------------------------------------------------
EVENT_LOGIN_FAILED = "login_failed"
EVENT_LOGIN_SUCCESS = "login_success"
EVENT_PHISHING_REPORTED = "phishing_reported"
EVENT_MALWARE_DETECTED = "malware_detected"
EVENT_FILE_ACTIVITY = "file_activity"
EVENT_PROCESS_STARTED = "process_started"
EVENT_HTTP_REQUEST = "http_request"
EVENT_FILE_UPLOADED = "file_uploaded"
EVENT_DATA_TRANSFER = "data_transfer"

EVENT_LABELS: dict[str, str] = {
    EVENT_LOGIN_FAILED: "Failed login",
    EVENT_LOGIN_SUCCESS: "Successful login",
    EVENT_PHISHING_REPORTED: "Phishing report",
    EVENT_MALWARE_DETECTED: "Malware detection",
    EVENT_FILE_ACTIVITY: "File activity",
    EVENT_PROCESS_STARTED: "Process started",
    EVENT_HTTP_REQUEST: "HTTP request",
    EVENT_FILE_UPLOADED: "File upload",
    EVENT_DATA_TRANSFER: "Data transfer",
}

# ---------------------------------------------------------------------------
# Categories
# ---------------------------------------------------------------------------
CATEGORY_CREDENTIAL_ACCESS = "credential_access"
CATEGORY_PHISHING = "phishing"
CATEGORY_RANSOMWARE = "ransomware"
CATEGORY_MALWARE = "malware"
CATEGORY_WEB_ATTACK = "web_attack"
CATEGORY_EXFILTRATION = "exfiltration"

CATEGORY_LABELS: dict[str, str] = {
    CATEGORY_CREDENTIAL_ACCESS: "Credential Access",
    CATEGORY_PHISHING: "Phishing",
    CATEGORY_RANSOMWARE: "Ransomware",
    CATEGORY_MALWARE: "Malware",
    CATEGORY_WEB_ATTACK: "Web Attack",
    CATEGORY_EXFILTRATION: "Exfiltration",
}

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
RULE_BRUTE_FORCE = "brute_force"
RULE_PASSWORD_SPRAYING = "password_spraying"
RULE_REPEATED_FAILURES = "repeated_failures"
RULE_CREDENTIAL_STUFFING = "credential_stuffing"
RULE_PHISHING_CAMPAIGN = "phishing_campaign"
RULE_PHISHING_LINK_CLICKED = "phishing_link_clicked"
RULE_PHISHING_CREDENTIAL_SUBMISSION = "phishing_credential_submission"
RULE_RANSOMWARE_BURST = "ransomware_encryption_burst"
RULE_RANSOMWARE_EXTENSION = "ransomware_extension"
RULE_RANSOMWARE_NOTE = "ransomware_note"
RULE_SHADOW_COPY_DELETION = "shadow_copy_deletion"
RULE_MALWARE_OUTBREAK = "malware_outbreak"
RULE_MALWARE_PERSISTENCE = "malware_persistence"
RULE_WEBSHELL_UPLOAD = "webshell_upload"
RULE_WEB_SCANNING = "web_scanning"
RULE_DATA_EXFILTRATION = "data_exfiltration"


@dataclass(frozen=True)
class RuleDefinition:
    """Static metadata for one rule: label, category, severity and ATT&CK id."""

    name: str
    label: str
    category: str
    severity: str
    mitre: str
    summary: str

    @property
    def category_label(self) -> str:
        return CATEGORY_LABELS[self.category]


RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        RULE_BRUTE_FORCE,
        "Brute Force",
        CATEGORY_CREDENTIAL_ACCESS,
        "high",
        "T1110.001",
        "Many failed logins from one source IP inside a short window.",
    ),
    RuleDefinition(
        RULE_PASSWORD_SPRAYING,
        "Password Spraying",
        CATEGORY_CREDENTIAL_ACCESS,
        "high",
        "T1110.003",
        "One source IP tries a few passwords against many accounts.",
    ),
    RuleDefinition(
        RULE_REPEATED_FAILURES,
        "Repeated Login Failures",
        CATEGORY_CREDENTIAL_ACCESS,
        "medium",
        "T1110",
        "Repeated failures against a single account.",
    ),
    RuleDefinition(
        RULE_CREDENTIAL_STUFFING,
        "Credential Stuffing",
        CATEGORY_CREDENTIAL_ACCESS,
        "high",
        "T1110.004",
        "Many accounts targeted from many source IPs at the same time.",
    ),
    RuleDefinition(
        RULE_PHISHING_CAMPAIGN,
        "Phishing Campaign",
        CATEGORY_PHISHING,
        "high",
        "T1566.002",
        "Several reports of phishing from the same sender domain.",
    ),
    RuleDefinition(
        RULE_PHISHING_LINK_CLICKED,
        "Phishing Link Clicked",
        CATEGORY_PHISHING,
        "high",
        "T1566.002",
        "A URL from a reported phishing email was requested by a user.",
    ),
    RuleDefinition(
        RULE_PHISHING_CREDENTIAL_SUBMISSION,
        "Credentials Submitted After Phishing",
        CATEGORY_PHISHING,
        "critical",
        "T1566.002",
        "A login succeeded with a referrer pointing at a reported phishing URL.",
    ),
    RuleDefinition(
        RULE_RANSOMWARE_BURST,
        "Ransomware Encryption Burst",
        CATEGORY_RANSOMWARE,
        "critical",
        "T1486",
        "One host modified or renamed a large number of files in seconds.",
    ),
    RuleDefinition(
        RULE_RANSOMWARE_EXTENSION,
        "Ransomware File Extensions",
        CATEGORY_RANSOMWARE,
        "high",
        "T1486",
        "Files were renamed to extensions used by ransomware families.",
    ),
    RuleDefinition(
        RULE_RANSOMWARE_NOTE,
        "Ransom Note Dropped",
        CATEGORY_RANSOMWARE,
        "high",
        "T1486",
        "Files named like ransom instructions appeared on a host.",
    ),
    RuleDefinition(
        RULE_SHADOW_COPY_DELETION,
        "Shadow Copy Deletion",
        CATEGORY_RANSOMWARE,
        "critical",
        "T1490",
        "A process tried to delete backups or shadow copies before encryption.",
    ),
    RuleDefinition(
        RULE_MALWARE_OUTBREAK,
        "Malware Outbreak",
        CATEGORY_MALWARE,
        "high",
        "T1204",
        "The same malware signature was detected on several hosts.",
    ),
    RuleDefinition(
        RULE_MALWARE_PERSISTENCE,
        "Malware Persistence",
        CATEGORY_MALWARE,
        "high",
        "T1547",
        "A process installed an auto-start entry (Run key, scheduled task, cron).",
    ),
    RuleDefinition(
        RULE_WEBSHELL_UPLOAD,
        "Webshell Upload",
        CATEGORY_WEB_ATTACK,
        "critical",
        "T1505.003",
        "A server-executable file was uploaded to the website.",
    ),
    RuleDefinition(
        RULE_WEB_SCANNING,
        "Web Vulnerability Scanning",
        CATEGORY_WEB_ATTACK,
        "medium",
        "T1595",
        "One source IP generated a burst of 404 responses.",
    ),
    RuleDefinition(
        RULE_DATA_EXFILTRATION,
        "Data Exfiltration",
        CATEGORY_EXFILTRATION,
        "high",
        "T1041",
        "A large volume of data left one host for a single destination.",
    ),
)

RULE_CATALOG: dict[str, RuleDefinition] = {rule.name: rule for rule in RULES}

# Backwards-compatible label map (the dashboard now reads the full catalog).
RULE_LABELS: dict[str, str] = {rule.name: rule.label for rule in RULES}

# ---------------------------------------------------------------------------
# Indicator lists
# ---------------------------------------------------------------------------
# Extensions commonly appended by ransomware families.
RANSOMWARE_EXTENSIONS = {
    ".locked",
    ".lock",
    ".encrypted",
    ".enc",
    ".crypt",
    ".crypto",
    ".crypted",
    ".ransom",
    ".wcry",
    ".wncry",
    ".wncryt",
    ".zepto",
    ".locky",
    ".cerber",
    ".thor",
    ".sage",
    ".ryk",
    ".aes",
    ".evil",
}

# File names ransomware drops next to encrypted data.
RANSOM_NOTE_MARKERS = (
    "decrypt",
    "how_to_restore",
    "how_to_decrypt",
    "restore_files",
    "unlock_files",
    "readme_ransom",
    "!readme",
    "ransom_note",
)

# Extensions a web server would execute, so an upload of one is a webshell.
EXECUTABLE_EXTENSIONS = {
    ".php",
    ".php3",
    ".php4",
    ".php5",
    ".phtml",
    ".phar",
    ".jsp",
    ".jspx",
    ".aspx",
    ".ashx",
    ".asmx",
    ".cgi",
    ".pl",
    ".py",
    ".sh",
    ".exe",
    ".dll",
}

# Commands that destroy recovery options before encryption.
SHADOW_COPY_PATTERNS = (
    "vssadmin delete shadows",
    "vssadmin.exe delete shadows",
    "wmic shadowcopy delete",
    "wbadmin delete catalog",
    "wbadmin delete systemstatebackup",
    "bcdedit /set recoveryenabled no",
    "bcdedit /set {default} recoveryenabled no",
)

# Commands that make a program run again after a reboot.
PERSISTENCE_PATTERNS = (
    "reg add",
    "reg.exe add",
    "schtasks /create",
    "schtasks.exe /create",
    "new-scheduledtask",
    "crontab -",
    "systemctl enable",
    "launchctl load",
    "launchctl bootstrap",
    "startup\\",
    "\\start menu\\programs\\startup",
)

FILE_CHANGE_ACTIONS = {"created", "modified", "renamed", "deleted"}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SecurityEvent:
    """One stored security event, reduced to the fields the rules need."""

    id: int
    site_id: str
    username: str
    source_ip: str
    occurred_at: datetime
    event_type: str = EVENT_LOGIN_FAILED
    host: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def machine(self) -> str:
        """Endpoint identity: the reported host name, else its IP address."""
        return self.host or self.source_ip


@dataclass(frozen=True)
class Detection:
    rule: str
    rule_label: str
    severity: str
    title: str
    description: str
    source_ip: str | None
    username: str | None
    evidence: dict[str, Any]
    dedup_key: str
    category: str = CATEGORY_CREDENTIAL_ACCESS
    mitre: str = ""


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
class DetectionEngine:
    def __init__(self, config: DetectionConfig | None = None) -> None:
        self.config = config or DetectionConfig()

    # -- public API ---------------------------------------------------------
    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        window_end: datetime | None = None,
    ) -> list[Detection]:
        """Evaluate every rule family against the supplied events.

        Each family uses its own rolling window, all ending at ``window_end``
        (default: the newest event). Events from different sites are never
        combined, and every family only reads the event types it understands.
        """
        candidates = [event for event in events if event.event_type in EVENT_LABELS]
        if not candidates:
            return []

        end = window_end or max(event.occurred_at for event in candidates)

        detections: list[Detection] = []
        detections.extend(
            self._auth_detections(
                self._select(
                    candidates, {EVENT_LOGIN_FAILED}, self.config.window_seconds, end
                )
            )
        )
        detections.extend(self._phishing_detections(candidates, end))
        detections.extend(self._ransomware_detections(candidates, end))
        detections.extend(self._malware_detections(candidates, end))
        detections.extend(self._web_detections(candidates, end))
        detections.extend(self._exfiltration_detections(candidates, end))
        return detections

    # -- selection helpers --------------------------------------------------
    def _select(
        self,
        events: Iterable[SecurityEvent],
        event_types: set[str],
        window_seconds: int,
        end: datetime,
    ) -> list[SecurityEvent]:
        start = end - timedelta(seconds=window_seconds)
        selected = [
            event
            for event in events
            if event.event_type in event_types and start <= event.occurred_at <= end
        ]
        return sorted(selected, key=lambda event: (event.occurred_at, event.id))

    def _detection(
        self,
        rule: str,
        *,
        title: str,
        description: str,
        evidence: dict[str, Any],
        dedup_key: str,
        source_ip: str | None = None,
        username: str | None = None,
        severity: str | None = None,
    ) -> Detection:
        definition = RULE_CATALOG[rule]
        return Detection(
            rule=rule,
            rule_label=definition.label,
            severity=severity or definition.severity,
            title=title,
            description=description,
            source_ip=source_ip,
            username=username,
            evidence=evidence,
            dedup_key=dedup_key,
            category=definition.category,
            mitre=definition.mitre,
        )

    # ------------------------------------------------------------------
    # Credential access (unchanged rules + credential stuffing)
    # ------------------------------------------------------------------
    def _auth_detections(self, events: list[SecurityEvent]) -> list[Detection]:
        by_site: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in events:
            by_site[event.site_id].append(event)

        detections: list[Detection] = []
        for site_id in sorted(by_site):
            site_events = by_site[site_id]
            detections.extend(self._source_ip_rules(site_id, site_events))
            detections.extend(self._account_rules(site_id, site_events))
            detections.extend(self._stuffing_rule(site_id, site_events))
        return detections

    def _source_ip_rules(
        self, site_id: str, events: list[SecurityEvent]
    ) -> list[Detection]:
        by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in events:
            by_ip[event.source_ip].append(event)

        detections: list[Detection] = []
        for source_ip in sorted(by_ip):
            attempts = by_ip[source_ip]
            usernames = sorted({event.username for event in attempts})

            if len(attempts) >= self.config.brute_force_threshold:
                detections.append(
                    self._brute_force(site_id, source_ip, attempts, usernames)
                )
            if len(usernames) >= self.config.password_spraying_threshold:
                detections.append(
                    self._password_spraying(site_id, source_ip, attempts, usernames)
                )
        return detections

    def _account_rules(
        self, site_id: str, events: list[SecurityEvent]
    ) -> list[Detection]:
        by_username: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in events:
            by_username[event.username].append(event)

        detections: list[Detection] = []
        for username in sorted(by_username):
            attempts = by_username[username]
            if len(attempts) >= self.config.repeated_failures_threshold:
                detections.append(self._repeated_failures(site_id, username, attempts))
        return detections

    def _stuffing_rule(
        self, site_id: str, events: list[SecurityEvent]
    ) -> list[Detection]:
        usernames = {event.username for event in events}
        source_ips = {event.source_ip for event in events}
        if (
            len(usernames) < self.config.stuffing_username_threshold
            or len(source_ips) < self.config.stuffing_ip_threshold
        ):
            return []
        return [self._credential_stuffing(site_id, events, usernames, source_ips)]

    def _brute_force(
        self,
        site_id: str,
        source_ip: str,
        attempts: list[SecurityEvent],
        usernames: list[str],
    ) -> Detection:
        evidence = self._evidence(
            RULE_BRUTE_FORCE,
            attempts,
            self.config.brute_force_threshold,
            extra={"source_ip": source_ip},
        )
        return self._detection(
            RULE_BRUTE_FORCE,
            severity="high",
            title=f"Possible brute force from {source_ip}",
            description=(
                f"{len(attempts)} failed login attempts from {source_ip} within "
                f"{self.config.window_seconds} seconds "
                f"(threshold {self.config.brute_force_threshold}) affecting "
                f"{_account_list(usernames)}. This is suspicious activity, not proof "
                "that an account was compromised."
            ),
            source_ip=source_ip,
            username=None,
            evidence=evidence,
            dedup_key=f"{RULE_BRUTE_FORCE}:{site_id}:{source_ip}",
        )

    def _password_spraying(
        self,
        site_id: str,
        source_ip: str,
        attempts: list[SecurityEvent],
        usernames: list[str],
    ) -> Detection:
        evidence = self._evidence(
            RULE_PASSWORD_SPRAYING,
            attempts,
            self.config.password_spraying_threshold,
            extra={"source_ip": source_ip},
        )
        return self._detection(
            RULE_PASSWORD_SPRAYING,
            severity="high",
            title=f"Possible password spraying from {source_ip}",
            description=(
                f"Failed logins against {len(usernames)} distinct usernames from "
                f"{source_ip} within {self.config.window_seconds} seconds "
                f"(threshold {self.config.password_spraying_threshold} usernames). "
                "This pattern is suspicious; it does not prove an account was compromised."
            ),
            source_ip=source_ip,
            username=None,
            evidence=evidence,
            dedup_key=f"{RULE_PASSWORD_SPRAYING}:{site_id}:{source_ip}",
        )

    def _repeated_failures(
        self, site_id: str, username: str, attempts: list[SecurityEvent]
    ) -> Detection:
        evidence = self._evidence(
            RULE_REPEATED_FAILURES,
            attempts,
            self.config.repeated_failures_threshold,
            extra={"username": username},
        )
        source_ips = sorted({event.source_ip for event in attempts})
        return self._detection(
            RULE_REPEATED_FAILURES,
            severity="medium",
            title=f"Repeated login failures for account '{username}'",
            description=(
                f"{len(attempts)} failed login attempts for '{username}' within "
                f"{self.config.window_seconds} seconds from "
                f"{len(source_ips)} source IP(s) "
                f"(threshold {self.config.repeated_failures_threshold}). This is "
                "suspicious activity; verify with the account owner before acting."
            ),
            source_ip=None,
            username=username,
            evidence=evidence,
            dedup_key=f"{RULE_REPEATED_FAILURES}:{site_id}:{username}",
        )

    def _credential_stuffing(
        self,
        site_id: str,
        attempts: list[SecurityEvent],
        usernames: set[str],
        source_ips: set[str],
    ) -> Detection:
        evidence = self._evidence(
            RULE_CREDENTIAL_STUFFING,
            attempts,
            self.config.stuffing_username_threshold,
            extra={
                "username_threshold": self.config.stuffing_username_threshold,
                "source_ip_threshold": self.config.stuffing_ip_threshold,
            },
        )
        return self._detection(
            RULE_CREDENTIAL_STUFFING,
            title=f"Possible credential stuffing against {len(usernames)} accounts",
            description=(
                f"{len(attempts)} failed logins against {len(usernames)} accounts from "
                f"{len(source_ips)} source IPs within {self.config.window_seconds} "
                f"seconds (thresholds {self.config.stuffing_username_threshold} "
                f"accounts and {self.config.stuffing_ip_threshold} IPs). Many accounts "
                "failing from many addresses at once suggests automated reuse of leaked "
                "credentials."
            ),
            source_ip=None,
            username=None,
            evidence=evidence,
            dedup_key=f"{RULE_CREDENTIAL_STUFFING}:{site_id}",
        )

    # ------------------------------------------------------------------
    # Phishing
    # ------------------------------------------------------------------
    def _phishing_detections(
        self, events: list[SecurityEvent], end: datetime
    ) -> list[Detection]:
        window = self.config.phishing_window_seconds
        reports = self._select(events, {EVENT_PHISHING_REPORTED}, window, end)
        if not reports:
            return []

        detections: list[Detection] = []

        by_domain: dict[str, list[SecurityEvent]] = defaultdict(list)
        for report in reports:
            domain = _sender_domain(report)
            if domain:
                by_domain[domain].append(report)
        for domain in sorted(by_domain):
            group = by_domain[domain]
            if len(group) >= self.config.phishing_campaign_threshold:
                detections.append(self._phishing_campaign(domain, group))

        clicks = self._phishing_clicks(reports, events, end)
        if clicks:
            detections.append(self._phishing_link_clicked(clicks))

        submissions = self._phishing_submissions(reports, events, end)
        if submissions:
            detections.append(self._phishing_credential_submission(submissions))

        return detections

    def _phishing_clicks(
        self,
        reports: list[SecurityEvent],
        events: list[SecurityEvent],
        end: datetime,
    ) -> list[tuple[SecurityEvent, SecurityEvent, str]]:
        requests = self._select(
            events, {EVENT_HTTP_REQUEST}, self.config.phishing_window_seconds, end
        )
        clicks: list[tuple[SecurityEvent, SecurityEvent, str]] = []
        for report in reports:
            url = str(report.metadata.get("url") or "").strip()
            host, path = _url_parts(url)
            if not host:
                continue
            for request in requests:
                request_host, request_path = _request_parts(request)
                if request_host == host and request_path == path:
                    clicks.append((report, request, url))
                    break
        return clicks

    def _phishing_submissions(
        self,
        reports: list[SecurityEvent],
        events: list[SecurityEvent],
        end: datetime,
    ) -> list[tuple[SecurityEvent, SecurityEvent, str]]:
        successes = self._select(
            events, {EVENT_LOGIN_SUCCESS}, self.config.phishing_window_seconds, end
        )
        submissions: list[tuple[SecurityEvent, SecurityEvent, str]] = []
        for report in reports:
            url = str(report.metadata.get("url") or "").strip()
            host, _ = _url_parts(url)
            if not host:
                continue
            for success in successes:
                referrer = str(success.metadata.get("referrer") or "").strip().lower()
                if referrer and host in referrer:
                    submissions.append((report, success, url))
                    break
        return submissions

    def _phishing_campaign(
        self, domain: str, reports: list[SecurityEvent]
    ) -> Detection:
        recipients = sorted({event.username for event in reports})
        evidence = self._generic_evidence(
            RULE_PHISHING_CAMPAIGN,
            reports,
            extra={
                "sender_domain": domain,
                "report_count": len(reports),
                "threshold": self.config.phishing_campaign_threshold,
                "window_seconds": self.config.phishing_window_seconds,
                "recipients": recipients,
                "reported_urls": sorted(
                    {
                        str(event.metadata.get("url"))
                        for event in reports
                        if event.metadata.get("url")
                    }
                ),
            },
        )
        return self._detection(
            RULE_PHISHING_CAMPAIGN,
            title=f"Phishing campaign from {domain}",
            description=(
                f"{len(reports)} phishing reports share the sender domain '{domain}' "
                f"within {self.config.phishing_window_seconds} seconds (threshold "
                f"{self.config.phishing_campaign_threshold}). Reports came from "
                f"{_account_list(recipients)}. A shared sender domain suggests one "
                "campaign rather than isolated messages."
            ),
            evidence=evidence,
            dedup_key=f"{RULE_PHISHING_CAMPAIGN}:{reports[0].site_id}:{domain}",
        )

    def _phishing_link_clicked(
        self, clicks: list[tuple[SecurityEvent, SecurityEvent, str]]
    ) -> Detection:
        reports = [report for report, _, _ in clicks]
        requests = [request for _, request, _ in clicks]
        urls = sorted({url for _, _, url in clicks})
        host, _ = _url_parts(urls[0])
        evidence = self._generic_evidence(
            RULE_PHISHING_LINK_CLICKED,
            reports + requests,
            extra={
                "phishing_host": host,
                "reported_urls": urls,
                "clicked_by": sorted(
                    {request.username for request in requests if request.username}
                ),
                "clicked_from": sorted({request.source_ip for request in requests}),
                "window_seconds": self.config.phishing_window_seconds,
            },
        )
        return self._detection(
            RULE_PHISHING_LINK_CLICKED,
            title=f"Phishing link from {host} was opened",
            description=(
                f"A URL that users reported as phishing ({urls[0]}) was requested "
                f"{len(requests)} time(s) within {self.config.phishing_window_seconds} "
                "seconds. Opening the link does not prove credentials were entered, "
                "but the user should be contacted and the page blocked."
            ),
            evidence=evidence,
            dedup_key=f"{RULE_PHISHING_LINK_CLICKED}:{reports[0].site_id}:{host}",
        )

    def _phishing_credential_submission(
        self, submissions: list[tuple[SecurityEvent, SecurityEvent, str]]
    ) -> Detection:
        reports = [report for report, _, _ in submissions]
        successes = [success for _, success, _ in submissions]
        urls = sorted({url for _, _, url in submissions})
        host, _ = _url_parts(urls[0])
        evidence = self._generic_evidence(
            RULE_PHISHING_CREDENTIAL_SUBMISSION,
            reports + successes,
            extra={
                "phishing_host": host,
                "reported_urls": urls,
                "compromised_accounts": sorted(
                    {success.username for success in successes}
                ),
                "submitted_from": sorted({success.source_ip for success in successes}),
                "referrers": sorted(
                    {
                        str(success.metadata.get("referrer"))
                        for success in successes
                        if success.metadata.get("referrer")
                    }
                ),
                "window_seconds": self.config.phishing_window_seconds,
            },
        )
        return self._detection(
            RULE_PHISHING_CREDENTIAL_SUBMISSION,
            title=f"Credentials submitted after phishing from {host}",
            description=(
                "A login succeeded while the browser referrer pointed at a URL that "
                f"was reported as phishing ({urls[0]}). This is the strongest phishing "
                "signal: treat the affected accounts as compromised, reset their "
                "passwords and revoke active sessions."
            ),
            username=", ".join(sorted({success.username for success in successes})),
            evidence=evidence,
            dedup_key=(
                f"{RULE_PHISHING_CREDENTIAL_SUBMISSION}:{reports[0].site_id}:{host}"
            ),
        )

    # ------------------------------------------------------------------
    # Ransomware
    # ------------------------------------------------------------------
    def _ransomware_detections(
        self, events: list[SecurityEvent], end: datetime
    ) -> list[Detection]:
        file_events = [
            event
            for event in self._select(
                events, {EVENT_FILE_ACTIVITY}, self.config.ransomware_window_seconds, end
            )
            if _action(event) in FILE_CHANGE_ACTIONS
        ]
        detections: list[Detection] = []

        by_host: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in file_events:
            by_host[event.machine].append(event)

        for host in sorted(by_host):
            group = by_host[host]
            paths = {_path(event) for event in group if _path(event)}
            encrypted = [
                event
                for event in group
                if _path_extension(_path(event)) in RANSOMWARE_EXTENSIONS
            ]
            encrypted_paths = {_path(event) for event in encrypted if _path(event)}

            if len(paths) >= self.config.ransomware_file_threshold:
                detections.append(self._ransomware_burst(host, group, encrypted_paths))
            if len(encrypted_paths) >= self.config.ransomware_extension_threshold:
                detections.append(
                    self._ransomware_extension(host, encrypted, encrypted_paths)
                )

            notes = [
                event for event in group if _is_ransom_note(_path(event))
            ]
            if notes:
                detections.append(self._ransom_note(host, notes))

        destructive = [
            event
            for event in self._select(
                events, {EVENT_PROCESS_STARTED}, self.config.malware_window_seconds, end
            )
            if _matches_any(_command_line(event), SHADOW_COPY_PATTERNS)
        ]
        by_host_process: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in destructive:
            by_host_process[event.machine].append(event)
        for host in sorted(by_host_process):
            detections.append(
                self._shadow_copy_deletion(host, by_host_process[host])
            )

        return detections

    def _ransomware_burst(
        self,
        host: str,
        events: list[SecurityEvent],
        encrypted_paths: set[str],
    ) -> Detection:
        paths = sorted({_path(event) for event in events if _path(event)})
        evidence = self._generic_evidence(
            RULE_RANSOMWARE_BURST,
            events,
            extra={
                "host": host,
                "distinct_files": len(paths),
                "threshold": self.config.ransomware_file_threshold,
                "window_seconds": self.config.ransomware_window_seconds,
                "actions": sorted({_action(event) for event in events}),
                "encrypted_files": len(encrypted_paths),
                "sample_paths": paths[:20],
            },
        )
        return self._detection(
            RULE_RANSOMWARE_BURST,
            title=f"Ransomware-like encryption burst on {host}",
            description=(
                f"{len(paths)} distinct files were modified, renamed or deleted on "
                f"{host} within {self.config.ransomware_window_seconds} seconds "
                f"(threshold {self.config.ransomware_file_threshold}). Mass file "
                "changes in a short burst match the encryption phase of ransomware. "
                "Isolate the host and check backups before doing anything else."
            ),
            source_ip=events[0].source_ip,
            username=None,
            evidence=evidence,
            dedup_key=f"{RULE_RANSOMWARE_BURST}:{events[0].site_id}:{host}",
        )

    def _ransomware_extension(
        self,
        host: str,
        events: list[SecurityEvent],
        encrypted_paths: set[str],
    ) -> Detection:
        extensions = sorted(
            {
                _path_extension(_path(event))
                for event in events
                if _path_extension(_path(event))
            }
        )
        evidence = self._generic_evidence(
            RULE_RANSOMWARE_EXTENSION,
            events,
            extra={
                "host": host,
                "extensions": extensions,
                "distinct_files": len(encrypted_paths),
                "threshold": self.config.ransomware_extension_threshold,
                "window_seconds": self.config.ransomware_window_seconds,
                "sample_paths": sorted(encrypted_paths)[:20],
            },
        )
        return self._detection(
            RULE_RANSOMWARE_EXTENSION,
            title=f"Ransomware extensions on {host}: {', '.join(extensions)}",
            description=(
                f"{len(encrypted_paths)} files on {host} now use extensions associated "
                f"with ransomware ({', '.join(extensions)}). Renaming files to a new "
                "extension is how most ransomware families mark encrypted data."
            ),
            source_ip=events[0].source_ip,
            evidence=evidence,
            dedup_key=f"{RULE_RANSOMWARE_EXTENSION}:{events[0].site_id}:{host}",
        )

    def _ransom_note(self, host: str, notes: list[SecurityEvent]) -> Detection:
        names = sorted({_basename(_path(event)) for event in notes})
        evidence = self._generic_evidence(
            RULE_RANSOMWARE_NOTE,
            notes,
            extra={
                "host": host,
                "note_files": names,
                "window_seconds": self.config.ransomware_window_seconds,
            },
        )
        return self._detection(
            RULE_RANSOMWARE_NOTE,
            title=f"Ransom note dropped on {host}",
            description=(
                f"Files named like ransom instructions appeared on {host} "
                f"({_account_list(names)}). Ransomware drops these notes so the victim "
                "can pay; their presence usually means encryption already happened."
            ),
            source_ip=notes[0].source_ip,
            evidence=evidence,
            dedup_key=f"{RULE_RANSOMWARE_NOTE}:{notes[0].site_id}:{host}",
        )

    def _shadow_copy_deletion(
        self, host: str, events: list[SecurityEvent]
    ) -> Detection:
        commands = sorted({_command_line(event) for event in events if _command_line(event)})
        evidence = self._generic_evidence(
            RULE_SHADOW_COPY_DELETION,
            events,
            extra={
                "host": host,
                "commands": commands[:10],
                "processes": sorted(
                    {
                        str(event.metadata.get("process"))
                        for event in events
                        if event.metadata.get("process")
                    }
                ),
                "window_seconds": self.config.malware_window_seconds,
            },
        )
        return self._detection(
            RULE_SHADOW_COPY_DELETION,
            title=f"Backup deletion attempted on {host}",
            description=(
                f"A process on {host} tried to delete shadow copies or backups "
                f"({_account_list(commands)}). Ransomware does this immediately before "
                "encrypting so victims cannot restore from local snapshots."
            ),
            source_ip=events[0].source_ip,
            evidence=evidence,
            dedup_key=f"{RULE_SHADOW_COPY_DELETION}:{events[0].site_id}:{host}",
        )

    # ------------------------------------------------------------------
    # Malware
    # ------------------------------------------------------------------
    def _malware_detections(
        self, events: list[SecurityEvent], end: datetime
    ) -> list[Detection]:
        window = self.config.malware_window_seconds
        detections: list[Detection] = []

        detections.extend(self._malware_outbreak_rules(events, end))

        processes = self._select(events, {EVENT_PROCESS_STARTED}, window, end)
        suspicious = [
            event
            for event in processes
            if _matches_any(_command_line(event), PERSISTENCE_PATTERNS)
        ]
        by_host: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in suspicious:
            by_host[event.machine].append(event)
        for host in sorted(by_host):
            detections.append(self._malware_persistence(host, by_host[host]))

        return detections

    def _malware_outbreak_rules(
        self, events: list[SecurityEvent], end: datetime
    ) -> list[Detection]:
        detected = self._select(
            events, {EVENT_MALWARE_DETECTED}, self.config.malware_window_seconds, end
        )
        by_signature: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in detected:
            signature = _signature(event)
            if signature:
                by_signature[signature].append(event)

        detections: list[Detection] = []
        for signature in sorted(by_signature):
            group = by_signature[signature]
            hosts = {event.machine for event in group}
            if len(hosts) >= self.config.malware_outbreak_threshold:
                detections.append(self._malware_outbreak(signature, group, hosts))
        return detections

    def _malware_outbreak(
        self, signature: str, events: list[SecurityEvent], hosts: set[str]
    ) -> Detection:
        evidence = self._generic_evidence(
            RULE_MALWARE_OUTBREAK,
            events,
            extra={
                "signature": signature,
                "host_count": len(hosts),
                "hosts": sorted(hosts),
                "threshold": self.config.malware_outbreak_threshold,
                "window_seconds": self.config.malware_window_seconds,
                "files": sorted(
                    {
                        str(event.metadata.get("path"))
                        for event in events
                        if event.metadata.get("path")
                    }
                )[:20],
            },
        )
        return self._detection(
            RULE_MALWARE_OUTBREAK,
            title=f"Malware '{signature}' detected on {len(hosts)} hosts",
            description=(
                f"The same detection ('{signature}') was reported by {len(hosts)} hosts "
                f"within {self.config.malware_window_seconds} seconds (threshold "
                f"{self.config.malware_outbreak_threshold}). One signature on several "
                "machines indicates lateral movement or a shared infection source "
                "rather than a single isolated file."
            ),
            evidence=evidence,
            dedup_key=f"{RULE_MALWARE_OUTBREAK}:{events[0].site_id}:{signature}",
        )

    def _malware_persistence(
        self, host: str, events: list[SecurityEvent]
    ) -> Detection:
        commands = sorted({_command_line(event) for event in events if _command_line(event)})
        evidence = self._generic_evidence(
            RULE_MALWARE_PERSISTENCE,
            events,
            extra={
                "host": host,
                "commands": commands[:10],
                "processes": sorted(
                    {
                        str(event.metadata.get("process"))
                        for event in events
                        if event.metadata.get("process")
                    }
                ),
                "window_seconds": self.config.malware_window_seconds,
            },
        )
        return self._detection(
            RULE_MALWARE_PERSISTENCE,
            title=f"Persistence mechanism installed on {host}",
            description=(
                f"A process on {host} created an auto-start entry "
                f"({_account_list(commands)}). Malware uses Run keys, scheduled tasks "
                "and cron jobs so it runs again after a reboot."
            ),
            source_ip=events[0].source_ip,
            evidence=evidence,
            dedup_key=f"{RULE_MALWARE_PERSISTENCE}:{events[0].site_id}:{host}",
        )

    # ------------------------------------------------------------------
    # Web attacks
    # ------------------------------------------------------------------
    def _web_detections(
        self, events: list[SecurityEvent], end: datetime
    ) -> list[Detection]:
        window = self.config.web_window_seconds
        requests = self._select(events, {EVENT_HTTP_REQUEST}, window, end)
        uploads = self._select(events, {EVENT_FILE_UPLOADED}, window, end)

        detections: list[Detection] = []

        by_host: dict[str, list[SecurityEvent]] = defaultdict(list)
        for upload in uploads:
            if _path_extension(_upload_name(upload)) in EXECUTABLE_EXTENSIONS:
                by_host[upload.machine].append(upload)
        for host in sorted(by_host):
            detections.append(
                self._webshell_upload(host, by_host[host], requests)
            )

        not_found = [request for request in requests if _status(request) == 404]
        by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
        for request in not_found:
            by_ip[request.source_ip].append(request)
        for source_ip in sorted(by_ip):
            if len(by_ip[source_ip]) >= self.config.web_scan_threshold:
                detections.append(self._web_scanning(source_ip, by_ip[source_ip]))

        return detections

    def _webshell_upload(
        self,
        host: str,
        uploads: list[SecurityEvent],
        requests: list[SecurityEvent],
    ) -> Detection:
        names = sorted({_upload_name(upload) for upload in uploads if _upload_name(upload)})
        executed = [
            request
            for request in requests
            if any(name.lower() in _request_parts(request)[1] for name in names)
        ]
        evidence = self._generic_evidence(
            RULE_WEBSHELL_UPLOAD,
            uploads + executed,
            extra={
                "host": host,
                "uploaded_files": names,
                "extensions": sorted(
                    {_path_extension(name) for name in names if _path_extension(name)}
                ),
                "requested_after_upload": bool(executed),
                "request_paths": sorted(
                    {_request_parts(request)[1] for request in executed}
                )[:10],
                "window_seconds": self.config.web_window_seconds,
            },
        )
        return self._detection(
            RULE_WEBSHELL_UPLOAD,
            title=f"Webshell upload on {host}",
            description=(
                f"The web server on {host} accepted a server-executable upload "
                f"({_account_list(names)}). Uploaded code that the server can execute "
                "is the usual way an attacker keeps access to a website after exploiting "
                "it."
                + (
                    " The uploaded file was requested afterwards, so it is probably live."
                    if executed
                    else " No request for the file was seen yet."
                )
            ),
            source_ip=uploads[0].source_ip,
            evidence=evidence,
            dedup_key=f"{RULE_WEBSHELL_UPLOAD}:{uploads[0].site_id}:{host}",
        )

    def _web_scanning(
        self, source_ip: str, requests: list[SecurityEvent]
    ) -> Detection:
        paths = sorted({_request_parts(request)[1] for request in requests})
        evidence = self._generic_evidence(
            RULE_WEB_SCANNING,
            requests,
            extra={
                "source_ip": source_ip,
                "not_found_count": len(requests),
                "threshold": self.config.web_scan_threshold,
                "window_seconds": self.config.web_window_seconds,
                "sample_paths": paths[:20],
                "user_agents": sorted(
                    {
                        str(request.metadata.get("user_agent"))
                        for request in requests
                        if request.metadata.get("user_agent")
                    }
                )[:5],
            },
        )
        return self._detection(
            RULE_WEB_SCANNING,
            title=f"Vulnerability scanning from {source_ip}",
            description=(
                f"{len(requests)} requests from {source_ip} returned 404 within "
                f"{self.config.web_window_seconds} seconds (threshold "
                f"{self.config.web_scan_threshold}). A burst of not-found responses is "
                "typical of an automated scanner probing for hidden files and known "
                "vulnerable paths."
            ),
            source_ip=source_ip,
            evidence=evidence,
            dedup_key=f"{RULE_WEB_SCANNING}:{requests[0].site_id}:{source_ip}",
        )

    # ------------------------------------------------------------------
    # Exfiltration
    # ------------------------------------------------------------------
    def _exfiltration_detections(
        self, events: list[SecurityEvent], end: datetime
    ) -> list[Detection]:
        transfers = self._select(
            events, {EVENT_DATA_TRANSFER}, self.config.exfiltration_window_seconds, end
        )
        by_destination: dict[str, list[SecurityEvent]] = defaultdict(list)
        for transfer in transfers:
            destination = str(transfer.metadata.get("destination") or "").strip().lower()
            if destination:
                by_destination[destination].append(transfer)

        detections: list[Detection] = []
        for destination in sorted(by_destination):
            group = by_destination[destination]
            total = sum(_as_number(transfer.metadata.get("bytes_out")) for transfer in group)
            if total >= self.config.exfiltration_bytes_threshold:
                detections.append(self._data_exfiltration(destination, group, total))
        return detections

    def _data_exfiltration(
        self, destination: str, transfers: list[SecurityEvent], total_bytes: float
    ) -> Detection:
        hosts = sorted({transfer.machine for transfer in transfers})
        evidence = self._generic_evidence(
            RULE_DATA_EXFILTRATION,
            transfers,
            extra={
                "destination": destination,
                "total_bytes": int(total_bytes),
                "total_megabytes": round(total_bytes / 1_000_000, 2),
                "threshold_bytes": self.config.exfiltration_bytes_threshold,
                "window_seconds": self.config.exfiltration_window_seconds,
                "hosts": hosts,
            },
        )
        return self._detection(
            RULE_DATA_EXFILTRATION,
            title=f"Large outbound transfer to {destination}",
            description=(
                f"{int(total_bytes) / 1_000_000:.1f} MB left {_account_list(hosts)} for "
                f"{destination} within {self.config.exfiltration_window_seconds} seconds "
                f"(threshold "
                f"{self.config.exfiltration_bytes_threshold / 1_000_000:.0f} MB). "
                "Large transfers to an unusual destination are a common sign of data "
                "being staged and stolen."
            ),
            evidence=evidence,
            dedup_key=f"{RULE_DATA_EXFILTRATION}:{transfers[0].site_id}:{destination}",
        )

    # ------------------------------------------------------------------
    # Evidence
    # ------------------------------------------------------------------
    def _evidence(
        self,
        rule: str,
        attempts: Sequence[SecurityEvent],
        threshold: int,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ordered = sorted(attempts, key=lambda event: (event.occurred_at, event.id))
        timeline = ordered[-20:]  # keep the payload readable for large bursts
        definition = RULE_CATALOG[rule]
        evidence: dict[str, Any] = {
            "rule": rule,
            "rule_label": definition.label,
            "category": definition.category,
            "category_label": definition.category_label,
            "mitre_technique": definition.mitre,
            "window_seconds": self.config.window_seconds,
            "threshold": threshold,
            "failed_attempts": len(ordered),
            "distinct_username_count": len({event.username for event in ordered}),
            "usernames": sorted({event.username for event in ordered}),
            "source_ips": sorted({event.source_ip for event in ordered}),
            "first_attempt_at": format_ts(ordered[0].occurred_at),
            "last_attempt_at": format_ts(ordered[-1].occurred_at),
            "event_ids": [event.id for event in ordered],
            "timeline": [
                {
                    "event_id": event.id,
                    "timestamp": format_ts(event.occurred_at),
                    "username": event.username,
                    "source_ip": event.source_ip,
                }
                for event in timeline
            ],
            "note": (
                "Derived from stored failed-login events inside a rolling time "
                "window. Indicators describe suspicious activity only."
            ),
        }
        if extra:
            evidence.update(extra)
        return evidence

    def _generic_evidence(
        self,
        rule: str,
        events: Sequence[SecurityEvent],
        extra: dict[str, Any] | None = None,
        timeline_limit: int = 20,
    ) -> dict[str, Any]:
        ordered = sorted(events, key=lambda event: (event.occurred_at, event.id))
        definition = RULE_CATALOG[rule]
        evidence: dict[str, Any] = {
            "rule": rule,
            "rule_label": definition.label,
            "category": definition.category,
            "category_label": definition.category_label,
            "mitre_technique": definition.mitre,
            "event_count": len(ordered),
            "hosts": sorted({event.machine for event in ordered}),
            "source_ips": sorted({event.source_ip for event in ordered}),
            "first_event_at": format_ts(ordered[0].occurred_at),
            "last_event_at": format_ts(ordered[-1].occurred_at),
            "event_ids": [event.id for event in ordered],
            "timeline": [
                {
                    "event_id": event.id,
                    "timestamp": format_ts(event.occurred_at),
                    "event_type": event.event_type,
                    "host": event.machine,
                    "username": event.username,
                    "source_ip": event.source_ip,
                }
                for event in ordered[-timeline_limit:]
            ],
            "note": (
                "Derived from stored security events inside a rolling time window. "
                "Indicators describe suspicious activity only."
            ),
        }
        if extra:
            evidence.update(extra)
        return evidence


# ---------------------------------------------------------------------------
# Small parsing helpers
# ---------------------------------------------------------------------------
def _account_list(names: Sequence[str], limit: int = 5) -> str:
    shown = ", ".join(str(name) for name in names[:limit])
    if len(names) > limit:
        shown += ", …"
    return shown


def _path(event: SecurityEvent) -> str:
    return str(event.metadata.get("path") or "")


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _path_extension(path: str) -> str:
    name = _basename(path)
    if "." not in name:
        return ""
    return "." + name.rsplit(".", 1)[-1].lower()


def _action(event: SecurityEvent) -> str:
    return str(event.metadata.get("action") or "").strip().lower()


def _command_line(event: SecurityEvent) -> str:
    return str(event.metadata.get("command_line") or "").strip().lower()


def _upload_name(event: SecurityEvent) -> str:
    return str(
        event.metadata.get("filename") or _basename(_path(event))
    ).strip()


def _status(event: SecurityEvent) -> int | None:
    raw = event.metadata.get("status")
    try:
        return int(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _as_number(value: Any) -> float:
    if isinstance(value, bool):
        return 0.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _signature(event: SecurityEvent) -> str:
    for key in ("signature", "sha256", "file_sha256", "threat_name"):
        value = event.metadata.get(key)
        if value:
            return str(value).strip().lower()
    return ""


def _sender_domain(event: SecurityEvent) -> str:
    domain = str(event.metadata.get("sender_domain") or "").strip().lower()
    if domain:
        return domain
    sender = str(event.metadata.get("sender") or "").strip().lower()
    if "@" in sender:
        return sender.rsplit("@", 1)[-1]
    return ""


def _matches_any(text: str, patterns: Sequence[str]) -> bool:
    return any(pattern in text for pattern in patterns)


def _is_ransom_note(path: str) -> bool:
    name = _basename(path).lower()
    return bool(name) and any(marker in name for marker in RANSOM_NOTE_MARKERS)


def _url_parts(url: str) -> tuple[str, str]:
    """Split a URL into ``(host, path)`` without any third-party dependency."""
    text = (url or "").strip().lower()
    if not text:
        return "", ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("#", 1)[0].split("?", 1)[0]
    host, _, path = text.partition("/")
    host = host.split(":", 1)[0]
    return host, "/" + path if path else "/"


def _request_parts(event: SecurityEvent) -> tuple[str, str]:
    url = str(event.metadata.get("url") or "").strip()
    if url:
        return _url_parts(url)
    host = str(event.metadata.get("host_header") or event.host or "").strip().lower()
    path = str(event.metadata.get("path") or "").strip()
    if not path.startswith("/"):
        path = "/" + path
    return host.split(":", 1)[0], path
