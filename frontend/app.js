/* ============================================================
   CyberSec IR dashboard logic

   The dashboard is served by the backend and talks only to the
   protected /api/dashboard/* routes. No API key or secret is
   present in this file: the browser authenticates with HTTP Basic
   auth, which the server prompts for on first load.

   Rule labels, threat categories and event types are supplied by
   /api/dashboard/overview, so the backend stays the single source
   of truth for the rule catalog.
   ============================================================ */

const RULE_CATALOG = {};
const CATEGORY_LABELS = {};
const EVENT_TYPE_LABELS = {};

const STATUS_LABELS = {
  open: "Open",
  investigating: "Investigating",
  resolved: "Resolved",
};

const SEVERITY_LABELS = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

const state = {
  tab: "incidents",
  site: "",
  status: "",
  severity: "",
  category: "",
  rule: "",
  eventType: "",
  autoRefresh: false,
  overview: null,
  incidents: [],
  events: [],
  incidentTotal: 0,
  eventTotal: 0,
  lastUpdated: null,
  lastEventAt: null,
};

const el = (id) => document.getElementById(id);
const incidentBody = el("incident-body");
const eventBody = el("event-body");

/* ---------- Utilities ---------- */
function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => {
    switch (character) {
      case "&": return "&amp;";
      case "<": return "&lt;";
      case ">": return "&gt;";
      case '"': return "&quot;";
      case "'": return "&#39;";
      default: return character;
    }
  });
}

function ruleLabel(name) {
  return (RULE_CATALOG[name] && RULE_CATALOG[name].label) || name;
}

function categoryLabel(name) {
  if (CATEGORY_LABELS[name]) return CATEGORY_LABELS[name];
  if (RULE_CATALOG[name] && RULE_CATALOG[name].category_label) {
    return RULE_CATALOG[name].category_label;
  }
  return name || "—";
}

function eventTypeLabel(name) {
  return EVENT_TYPE_LABELS[name] || name;
}

function humanizeKey(key) {
  return String(key)
    .replace(/_/g, " ")
    .replace(/\b\w/g, (character) => character.toUpperCase());
}

function formatTimestamp(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
}

function formatEvidenceValue(value) {
  if (value === null || value === undefined || value === "") return "—";
  if (Array.isArray(value)) {
    if (!value.length) return "—";
    const shown = value
      .slice(0, 8)
      .map((item) => (item !== null && typeof item === "object" ? JSON.stringify(item) : String(item)));
    return shown.join(", ") + (value.length > 8 ? `, … (+${value.length - 8} more)` : "");
  }
  if (typeof value === "object") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "Yes" : "No";
  return String(value);
}

function relativeTime(date) {
  const seconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function toQuery(params) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== "" && value !== null && value !== undefined) {
      search.set(key, value);
    }
  });
  const text = search.toString();
  return text ? `?${text}` : "";
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    ...options,
    headers: {
      Accept: "application/json",
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {}),
    },
  });

  const text = await response.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (error) {
    data = null;
  }

  if (!response.ok) {
    let message = data && data.message ? data.message : `Request failed (HTTP ${response.status})`;
    if (response.status === 401) {
      message = "Dashboard authentication required — reload the page and sign in.";
    }
    throw new Error(message);
  }
  return data;
}

function setStatus(message, isError = false) {
  const line = el("status-line");
  line.textContent = message;
  line.classList.toggle("status-line--error", Boolean(isError));
}

function setBusy(isBusy) {
  const button = el("btn-refresh");
  button.disabled = isBusy;
  button.classList.toggle("is-loading", isBusy);
}

function showToast(message, type = "success") {
  const container = el("toast-container");
  const toast = document.createElement("div");
  toast.className = `toast toast--${type === "error" ? "error" : "success"}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => {
    toast.classList.add("is-leaving");
    setTimeout(() => toast.remove(), 250);
  }, 3500);
}

function severityClass(severity) {
  if (severity === "critical") return "pill--risk-critical";
  if (severity === "high") return "pill--risk-high";
  if (severity === "medium") return "pill--risk-medium";
  return "pill--risk-low";
}

function statusClass(status) {
  if (status === "open") return "pill--open";
  if (status === "investigating") return "pill--investigating";
  return "pill--resolved";
}

/* ---------- Loading ---------- */
async function loadDashboard(options = {}) {
  const silent = Boolean(options.silent);
  if (!silent) setBusy(true);

  try {
    const siteParam = state.site ? { site_id: state.site } : {};
    const [overview, incidents, events] = await Promise.all([
      api(`/api/dashboard/overview${toQuery(siteParam)}`),
      api(
        `/api/dashboard/incidents${toQuery({
          ...siteParam,
          status: state.status,
          severity: state.severity,
          category: state.category,
          rule: state.rule,
          limit: 100,
        })}`
      ),
      api(
        `/api/dashboard/events${toQuery({
          ...siteParam,
          event_type: state.eventType,
          limit: 100,
        })}`
      ),
    ]);

    state.overview = overview;
    state.incidents = incidents.items || [];
    state.events = events.items || [];
    state.incidentTotal = incidents.total || 0;
    state.eventTotal = events.total || 0;
    state.lastUpdated = new Date();
    state.lastEventAt = overview.stats.last_event_at
      ? new Date(overview.stats.last_event_at)
      : null;

    (overview.rule_catalog || []).forEach((rule) => {
      RULE_CATALOG[rule.name] = rule;
    });
    (overview.categories || []).forEach((category) => {
      CATEGORY_LABELS[category.name] = category.label;
    });
    (overview.event_types || []).forEach((type) => {
      EVENT_TYPE_LABELS[type.name] = type.label;
    });

    renderAll();
    setStatus(`Updated ${state.lastUpdated.toLocaleTimeString()}`);
  } catch (error) {
    setStatus(error.message, true);
    if (!silent) {
      incidentBody.innerHTML = `<tr><td colspan="9" class="state-msg state-msg--error">${escapeHtml(
        error.message
      )}</td></tr>`;
      eventBody.innerHTML = `<tr><td colspan="7" class="state-msg state-msg--error">${escapeHtml(
        error.message
      )}</td></tr>`;
    }
  } finally {
    if (!silent) setBusy(false);
  }
}

function renderAll() {
  renderStats();
  renderBreakdowns();
  renderSiteOptions();
  renderCategoryOptions();
  renderRuleOptions();
  renderIncidents();
  renderEvents();
  el("incident-count").textContent = String(state.incidentTotal);
  el("event-count").textContent = String(state.eventTotal);
  tick();
}

/* ---------- Stats ---------- */
function renderStats() {
  const stats = state.overview.stats;
  el("stat-events-val").textContent = stats.total_events;
  el("stat-incidents-val").textContent = stats.total_incidents;
  el("stat-high-val").textContent = stats.high_severity;
  el("stat-open-val").textContent = stats.open;

  const systemStatus = el("system-status");
  if (stats.active_high_severity > 0) {
    systemStatus.textContent = "🔴 Suspicious activity detected";
    systemStatus.style.color = "#f87171";
  } else if (stats.open + stats.investigating > 0) {
    systemStatus.textContent = "🟡 Incidents awaiting review";
    systemStatus.style.color = "#fbbf24";
  } else {
    systemStatus.textContent = "🟢 No active incidents";
    systemStatus.style.color = "#34d399";
  }
}

function tick() {
  const node = el("last-activity");
  if (!state.lastEventAt) {
    node.textContent = "No security events received yet";
    return;
  }
  node.textContent = `Last security event: ${relativeTime(state.lastEventAt)}`;
}

/* ---------- Breakdown bars ---------- */
const RULE_COLORS = {
  brute_force: "red",
  password_spraying: "amber",
  repeated_failures: "blue",
  credential_stuffing: "amber",
  phishing_campaign: "red",
  phishing_link_clicked: "amber",
  phishing_credential_submission: "red",
  ransomware_encryption_burst: "red",
  ransomware_extension: "red",
  ransomware_note: "amber",
  shadow_copy_deletion: "red",
  malware_outbreak: "red",
  malware_persistence: "amber",
  webshell_upload: "red",
  web_scanning: "blue",
  data_exfiltration: "amber",
};

const CATEGORY_COLORS = {
  credential_access: "amber",
  phishing: "red",
  ransomware: "red",
  malware: "red",
  web_attack: "blue",
  exfiltration: "amber",
};

function renderBars(container, rows) {
  if (!rows.length) {
    container.innerHTML = `<p class="bars__empty">No incidents recorded yet.</p>`;
    return;
  }
  const max = Math.max(...rows.map((row) => row.count), 1);
  container.innerHTML = rows
    .map(
      (row) => `
        <div class="bar-row">
          <span class="bar-row__label" title="${escapeHtml(row.label)}">${escapeHtml(row.label)}</span>
          <span class="bar-row__track">
            <span class="bar-row__fill bar-row__fill--${row.color}"
              style="width:${Math.max(2, Math.round((row.count / max) * 100))}%"></span>
          </span>
          <span class="bar-row__value">${row.count}</span>
        </div>`
    )
    .join("");
}

function renderBreakdowns() {
  // Every panel shows the same numbers as the stat cards and filters, just as
  // proportions, so the relative size of each category/rule/status is visible
  // at a glance.
  renderBars(
    el("bars-by-category"),
    (state.overview.incidents_by_category || []).map((row) => ({
      label: categoryLabel(row.category),
      count: row.count,
      color: CATEGORY_COLORS[row.category] || "blue",
    }))
  );

  renderBars(
    el("bars-by-rule"),
    (state.overview.incidents_by_rule || []).map((row) => ({
      label: ruleLabel(row.rule_name),
      count: row.count,
      color: RULE_COLORS[row.rule_name] || "blue",
    }))
  );

  const stats = state.overview.stats;
  renderBars(el("bars-status"), [
    { label: "Open", count: stats.open, color: "amber" },
    { label: "Investigating", count: stats.investigating, color: "blue" },
    { label: "Resolved", count: stats.resolved, color: "green" },
  ]);
}

/* ---------- Dropdowns ---------- */
function renderSiteOptions() {
  const select = el("filter-site");
  const sites = state.overview.sites || [];
  const options = [`<option value="">All sites</option>`];
  sites.forEach((site) => {
    const selected = site.site_id === state.site ? " selected" : "";
    options.push(
      `<option value="${escapeHtml(site.site_id)}"${selected}>${escapeHtml(site.name)} (${site.event_count} events)</option>`
    );
  });
  select.innerHTML = options.join("");
}

function renderCategoryOptions() {
  const select = el("filter-category");
  const counts = {};
  (state.overview.incidents_by_category || []).forEach((row) => {
    counts[row.category] = row.count;
  });
  const options = [`<option value="">All categories</option>`];
  Object.entries(CATEGORY_LABELS).forEach(([name, label]) => {
    const selected = name === state.category ? " selected" : "";
    options.push(
      `<option value="${escapeHtml(name)}"${selected}>${escapeHtml(label)} (${counts[name] || 0})</option>`
    );
  });
  select.innerHTML = options.join("");
}

function renderRuleOptions() {
  const select = el("filter-rule");
  const counts = {};
  (state.overview.incidents_by_rule || []).forEach((row) => {
    counts[row.rule_name] = row.count;
  });
  const options = [`<option value="">All rules</option>`];
  Object.values(RULE_CATALOG).forEach((rule) => {
    const selected = rule.name === state.rule ? " selected" : "";
    options.push(
      `<option value="${escapeHtml(rule.name)}"${selected}>${escapeHtml(rule.label)} (${counts[rule.name] || 0})</option>`
    );
  });
  select.innerHTML = options.join("");
}

/* ---------- Incidents table ---------- */
function actionButtons(incident) {
  const id = Number(incident.id);
  const buttons = [];
  if (incident.status === "open") {
    buttons.push(
      `<button class="btn btn--sm btn--ghost" type="button" data-action="investigate" data-id="${id}">Investigate</button>`
    );
  }
  if (incident.status !== "resolved") {
    buttons.push(
      `<button class="btn btn--sm btn--resolve" type="button" data-action="resolve" data-id="${id}">Resolve</button>`
    );
  } else {
    buttons.push(
      `<button class="btn btn--sm btn--ghost" type="button" data-action="reopen" data-id="${id}">Reopen</button>`
    );
  }
  buttons.push(
    `<button class="btn btn--sm btn--ghost" type="button" data-action="evidence" data-id="${id}">Evidence</button>`
  );
  return `<div class="row-actions">${buttons.join("")}</div>`;
}

function renderIncidents() {
  if (!state.incidents.length) {
    incidentBody.innerHTML = `<tr><td colspan="9" class="state-msg">No incidents match these filters.</td></tr>`;
    return;
  }

  incidentBody.innerHTML = state.incidents
    .map((incident) => {
      const evidence = incident.evidence || {};
      const accounts =
        (evidence.usernames || []).join(", ") || incident.username || "—";
      const sourceIp =
        incident.source_ip || (evidence.source_ips || []).join(", ") || "—";
      const category = incident.category || (RULE_CATALOG[incident.rule_name] || {}).category;

      return `
        <tr>
          <td class="cell-id">#${incident.id}</td>
          <td>${escapeHtml(incident.site_id)}</td>
          <td>
            <div class="cell-stack">
              <span class="pill pill--threat" title="${escapeHtml(incident.rule_name)}">${escapeHtml(
                ruleLabel(incident.rule_name)
              )}</span>
              <span class="pill pill--category">${escapeHtml(categoryLabel(category))}</span>
            </div>
          </td>
          <td><span class="pill ${severityClass(incident.severity)}">${escapeHtml(
            SEVERITY_LABELS[incident.severity] || incident.severity
          )}</span></td>
          <td class="cell-ip">${escapeHtml(sourceIp)}</td>
          <td>${escapeHtml(accounts)}</td>
          <td>${escapeHtml(formatTimestamp(incident.created_at))}</td>
          <td><span class="pill ${statusClass(incident.status)}">${escapeHtml(
            STATUS_LABELS[incident.status] || incident.status
          )}</span></td>
          <td>${actionButtons(incident)}</td>
        </tr>`;
    })
    .join("");
}

/* ---------- Events table ---------- */
function eventPillClass(eventType) {
  if (eventType === "login_success") return "pill--resolved";
  if (eventType === "http_request") return "pill--investigating";
  return "pill--threat";
}

function renderEvents() {
  if (!state.events.length) {
    eventBody.innerHTML = `<tr><td colspan="7" class="state-msg">No security events match these filters.</td></tr>`;
    return;
  }

  eventBody.innerHTML = state.events
    .map((event) => {
      return `
        <tr>
          <td class="cell-id">#${event.id}</td>
          <td>${escapeHtml(event.site_id)}</td>
          <td><span class="pill ${eventPillClass(event.event_type)}">${escapeHtml(
            eventTypeLabel(event.event_type)
          )}</span></td>
          <td>${escapeHtml(event.username || "—")}</td>
          <td class="cell-ip">${escapeHtml(event.source_ip)}</td>
          <td>${escapeHtml(formatTimestamp(event.occurred_at))}</td>
          <td>${escapeHtml(formatTimestamp(event.received_at))}</td>
        </tr>`;
    })
    .join("");
}

/* ---------- Actions ---------- */
incidentBody.addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;

  const incidentId = Number(button.dataset.id);
  const action = button.dataset.action;

  if (action === "evidence") {
    openEvidence(incidentId);
    return;
  }

  const nextStatus =
    action === "investigate" ? "investigating" : action === "resolve" ? "resolved" : "open";

  button.disabled = true;
  try {
    await api(`/api/dashboard/incidents/${incidentId}`, {
      method: "PUT",
      body: JSON.stringify({ status: nextStatus }),
    });
    showToast(`Incident #${incidentId} marked ${STATUS_LABELS[nextStatus].toLowerCase()}.`);
    await loadDashboard({ silent: true });
  } catch (error) {
    showToast(error.message, "error");
    button.disabled = false;
  }
});

/* ---------- Evidence modal ---------- */
async function openEvidence(incidentId) {
  let incident = state.incidents.find((item) => Number(item.id) === incidentId);
  if (!incident) {
    try {
      incident = await api(`/api/dashboard/incidents/${incidentId}`);
    } catch (error) {
      showToast(error.message, "error");
      return;
    }
  }
  renderEvidence(incident);
  const modal = el("evidence-modal");
  modal.classList.remove("is-hidden");
  modal.setAttribute("aria-hidden", "false");
  el("modal-close").focus();
}

function renderEvidence(incident) {
  const evidence = incident.evidence || {};
  const rule = RULE_CATALOG[incident.rule_name] || {};
  const timeline = evidence.timeline || [];
  const usernames = evidence.usernames || [];
  const sourceIps = evidence.source_ips || [];
  const category = incident.category || rule.category;

  el("modal-title").textContent = `${ruleLabel(incident.rule_name)} — incident #${incident.id}`;

  const facts = [
    ["Site", incident.site_id],
    ["Threat category", categoryLabel(category)],
    ["MITRE ATT&CK", incident.mitre_technique || rule.mitre || "—"],
    ["Status", STATUS_LABELS[incident.status] || incident.status],
    ["Severity", SEVERITY_LABELS[incident.severity] || incident.severity],
    ["Source IP(s)", sourceIps.join(", ") || incident.source_ip || "—"],
    ["Account(s)", usernames.join(", ") || incident.username || "—"],
    ["Detected at", formatTimestamp(incident.created_at)],
    ["Resolved at", incident.resolved_at ? formatTimestamp(incident.resolved_at) : "—"],
  ];

  // Every other evidence field is shown generically, so a new rule does not
  // need a matching change in this file to be readable.
  const handled = new Set([
    "rule",
    "rule_label",
    "category",
    "category_label",
    "mitre_technique",
    "timeline",
    "event_ids",
    "note",
    "usernames",
    "source_ips",
  ]);
  Object.entries(evidence).forEach(([key, value]) => {
    if (handled.has(key)) return;
    facts.push([
      humanizeKey(key),
      key.endsWith("_at") ? formatTimestamp(value) : formatEvidenceValue(value),
    ]);
  });

  const factsHtml = facts
    .map(
      ([label, value]) => `
        <div class="evidence-item">
          <span class="evidence-item__label">${escapeHtml(label)}</span>
          <span class="evidence-item__value">${escapeHtml(value)}</span>
        </div>`
    )
    .join("");

  const timelineRows = timeline
    .map(
      (row) => `
        <tr>
          <td class="cell-id">#${row.event_id}</td>
          <td>${escapeHtml(formatTimestamp(row.timestamp))}</td>
          <td>${escapeHtml(row.event_type ? eventTypeLabel(row.event_type) : "—")}</td>
          <td>${escapeHtml(row.host || "—")}</td>
          <td>${escapeHtml(row.username || "—")}</td>
          <td class="cell-ip">${escapeHtml(row.source_ip || "—")}</td>
        </tr>`
    )
    .join("");

  el("modal-body").innerHTML = `
    <p class="modal__description">${escapeHtml(incident.description)}</p>
    <div class="evidence-grid">${factsHtml}</div>
    <h3 class="modal__section-title">Supporting events</h3>
    <div class="table-scroll">
      <table class="timeline">
        <thead>
          <tr><th>Event</th><th>Timestamp</th><th>Type</th><th>Host</th><th>Account</th><th>Source IP</th></tr>
        </thead>
        <tbody>${timelineRows || `<tr><td colspan="6">No timeline recorded.</td></tr>`}</tbody>
      </table>
    </div>
    <details class="raw-evidence">
      <summary>Raw evidence (JSON)</summary>
      <pre>${escapeHtml(JSON.stringify(evidence, null, 2))}</pre>
    </details>`;
}

function closeEvidence() {
  const modal = el("evidence-modal");
  modal.classList.add("is-hidden");
  modal.setAttribute("aria-hidden", "true");
}

el("modal-close").addEventListener("click", closeEvidence);
el("evidence-modal").addEventListener("click", (event) => {
  if (event.target === el("evidence-modal")) closeEvidence();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeEvidence();
});

/* ---------- Tabs ---------- */
function switchTab(tab) {
  state.tab = tab;
  document.querySelectorAll(".tab").forEach((node) => {
    const active = node.dataset.tab === tab;
    node.classList.toggle("is-active", active);
    node.setAttribute("aria-selected", active ? "true" : "false");
  });
  el("incidents-panel").classList.toggle("is-hidden", tab !== "incidents");
  el("events-panel").classList.toggle("is-hidden", tab !== "events");
  el("incident-filters").classList.toggle("is-hidden", tab !== "incidents");
  el("event-filters").classList.toggle("is-hidden", tab !== "events");
}

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => switchTab(tab.dataset.tab));
});

/* ---------- Filters ---------- */
el("filter-site").addEventListener("change", (event) => {
  state.site = event.target.value;
  loadDashboard();
});
el("filter-status").addEventListener("change", (event) => {
  state.status = event.target.value;
  loadDashboard();
});
el("filter-severity").addEventListener("change", (event) => {
  state.severity = event.target.value;
  loadDashboard();
});
el("filter-category").addEventListener("change", (event) => {
  state.category = event.target.value;
  loadDashboard();
});
el("filter-rule").addEventListener("change", (event) => {
  state.rule = event.target.value;
  loadDashboard();
});
el("filter-event-type").addEventListener("change", (event) => {
  state.eventType = event.target.value;
  loadDashboard();
});

/* ---------- Header buttons ---------- */
el("btn-refresh").addEventListener("click", () => loadDashboard());

el("btn-auto-refresh").addEventListener("click", () => {
  state.autoRefresh = !state.autoRefresh;
  el("btn-auto-refresh").classList.toggle("is-active", state.autoRefresh);
  el("auto-refresh-label").textContent = `Auto-Refresh: ${state.autoRefresh ? "ON" : "OFF"}`;
});

/* ---------- Init ---------- */
loadDashboard();
setInterval(tick, 1000);
setInterval(() => {
  if (state.autoRefresh) loadDashboard({ silent: true });
}, 10000);
