/* ============================================================
   CyberSec IR dashboard logic

   The dashboard is served by the backend and talks only to the
   protected /api/dashboard/* routes. No API key or secret is
   present in this file: the browser authenticates with HTTP Basic
   auth, which the server prompts for on first load.
   ============================================================ */

const RULE_LABELS = {
  brute_force: "Brute Force",
  password_spraying: "Password Spraying",
  repeated_failures: "Repeated Login Failures",
};

const STATUS_LABELS = {
  open: "Open",
  investigating: "Investigating",
  resolved: "Resolved",
};

const SEVERITY_LABELS = {
  high: "High",
  medium: "Medium",
  low: "Low",
};

const state = {
  tab: "incidents",
  site: "",
  status: "",
  severity: "",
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

function formatTimestamp(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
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
    node.textContent = "No authentication events received yet";
    return;
  }
  node.textContent = `Last authentication event: ${relativeTime(state.lastEventAt)}`;
}

/* ---------- Breakdown bars ---------- */
const RULE_COLORS = {
  brute_force: "red",
  password_spraying: "amber",
  repeated_failures: "blue",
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
  // Both panels show the same numbers as the stat cards and filters, just as
  // proportions, so the relative size of each rule/status is visible at a glance.
  renderBars(
    el("bars-by-rule"),
    (state.overview.incidents_by_rule || []).map((row) => ({
      label: RULE_LABELS[row.rule_name] || row.rule_name,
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

function renderRuleOptions() {
  const select = el("filter-rule");
  const rows = state.overview.incidents_by_rule || [];
  const options = [`<option value="">All rules</option>`];
  rows.forEach((row) => {
    const selected = row.rule_name === state.rule ? " selected" : "";
    options.push(
      `<option value="${escapeHtml(row.rule_name)}"${selected}>${escapeHtml(
        RULE_LABELS[row.rule_name] || row.rule_name
      )} (${row.count})</option>`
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
      const ruleLabel = RULE_LABELS[incident.rule_name] || incident.rule_name;

      return `
        <tr>
          <td class="cell-id">#${incident.id}</td>
          <td>${escapeHtml(incident.site_id)}</td>
          <td><span class="pill pill--threat" title="${escapeHtml(incident.rule_name)}">${escapeHtml(
            ruleLabel
          )}</span></td>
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
function renderEvents() {
  if (!state.events.length) {
    eventBody.innerHTML = `<tr><td colspan="7" class="state-msg">No authentication events match these filters.</td></tr>`;
    return;
  }

  eventBody.innerHTML = state.events
    .map((event) => {
      const failed = event.event_type === "login_failed";
      return `
        <tr>
          <td class="cell-id">#${event.id}</td>
          <td>${escapeHtml(event.site_id)}</td>
          <td><span class="pill ${failed ? "pill--threat" : "pill--resolved"}">${failed ? "Failed login" : "Successful login"}</span></td>
          <td>${escapeHtml(event.username)}</td>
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
  const usernames = evidence.usernames || [];
  const sourceIps = evidence.source_ips || [];
  const timeline = evidence.timeline || [];
  const timelineCaption =
    evidence.failed_attempts > timeline.length
      ? ` (showing the latest ${timeline.length} of ${evidence.failed_attempts})`
      : "";

  el("modal-title").textContent = `${
    RULE_LABELS[incident.rule_name] || incident.rule_name
  } — incident #${incident.id}`;

  const facts = [
    ["Site", incident.site_id],
    ["Status", STATUS_LABELS[incident.status] || incident.status],
    ["Severity", SEVERITY_LABELS[incident.severity] || incident.severity],
    ["Source IP(s)", sourceIps.join(", ") || incident.source_ip || "—"],
    ["Account(s)", usernames.join(", ") || incident.username || "—"],
    ["Window", evidence.window_seconds ? `${evidence.window_seconds} seconds` : "—"],
    ["Threshold", evidence.threshold ?? "—"],
    ["Failed attempts", evidence.failed_attempts ?? "—"],
    ["First attempt", formatTimestamp(evidence.first_attempt_at)],
    ["Last attempt", formatTimestamp(evidence.last_attempt_at)],
    ["Detected at", formatTimestamp(incident.created_at)],
    ["Resolved at", incident.resolved_at ? formatTimestamp(incident.resolved_at) : "—"],
  ];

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
          <td>${escapeHtml(row.username)}</td>
          <td class="cell-ip">${escapeHtml(row.source_ip)}</td>
        </tr>`
    )
    .join("");

  el("modal-body").innerHTML = `
    <p class="modal__description">${escapeHtml(incident.description)}</p>
    <div class="evidence-grid">${factsHtml}</div>
    <h3 class="modal__section-title">Supporting events${escapeHtml(timelineCaption)}</h3>
    <div class="table-scroll">
      <table class="timeline">
        <thead>
          <tr><th>Event</th><th>Timestamp</th><th>Account</th><th>Source IP</th></tr>
        </thead>
        <tbody>${timelineRows || `<tr><td colspan="4">No timeline recorded.</td></tr>`}</tbody>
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
