const state = {
  token: sessionStorage.getItem("lab_token"),
  user: JSON.parse(sessionStorage.getItem("lab_user") || "null"),
  report: null,
  auditTimer: null,
};

const loginPanel = document.getElementById("loginPanel");
const appPanel = document.getElementById("appPanel");
const loginError = document.getElementById("loginError");

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.token) {
    headers.Authorization = `Bearer ${state.token}`;
  }
  const response = await fetch(path, { ...options, headers });
  const text = await response.text();
  const body = text ? JSON.parse(text) : {};
  if (!response.ok) {
    const detail = body.detail || response.statusText;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return body;
}

function setStatusPills(status) {
  const pills = document.getElementById("statusPills");
  const modeClass = status.hardened ? "hardened" : "baseline";
  pills.innerHTML = `
    <span class="pill ${modeClass}">LAB_MODE=${status.lab_mode}</span>
    <span class="pill">API ${status.status}</span>
    <span class="pill">${status.consumer_count} synthetic consumers</span>
    <span class="pill">${status.open_disputes} open disputes</span>
  `;
}

async function refreshStatus() {
  try {
    const status = await api("/api/v1/lab/status");
    setStatusPills(status);
  } catch (error) {
    document.getElementById("statusPills").innerHTML =
      `<span class="pill">API unavailable: ${error.message}</span>`;
  }
}

function clearWorkspace() {
  state.report = null;
  document.getElementById("scoreBlock").innerHTML = "Load a consumer file to view the score.";
  document.getElementById("reportBlock").innerHTML = "No report loaded.";
  document.getElementById("searchResults").innerHTML = "";
  document.getElementById("disputeList").innerHTML = "";
  document.getElementById("disputeTradeline").value = "";
  document.getElementById("disputeReason").value = "";
  document.getElementById("auditLog").innerHTML = "No audit events loaded.";
}

function stopAuditPolling() {
  if (state.auditTimer) {
    clearInterval(state.auditTimer);
    state.auditTimer = null;
  }
}

function renderAuditLogs(events) {
  const target = document.getElementById("auditLog");
  if (!events.length) {
    target.innerHTML = `<p class="muted">No matching audit events.</p>`;
    return;
  }
  target.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>Time</th>
          <th>Event</th>
          <th>Actor</th>
          <th>Outcome</th>
          <th>Endpoint</th>
          <th>Detail</th>
        </tr>
      </thead>
      <tbody>
        ${events
          .map(
            (item) => `
            <tr>
              <td>${item.timestamp}</td>
              <td>${item.event_type}</td>
              <td>${item.actor || "—"} · ${item.role || "—"}</td>
              <td>${item.outcome}</td>
              <td>${item.endpoint || "—"}</td>
              <td>${item.detail || "—"}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>
  `;
}

async function loadAuditLogs() {
  if (!state.user || state.user.role !== "admin") {
    return;
  }
  const eventType = document.getElementById("auditEventType").value;
  const query = eventType ? `?event_type=${encodeURIComponent(eventType)}` : "";
  const events = await api(`/api/v1/admin/audit-logs${query}`);
  renderAuditLogs(events);
}

function startAuditPolling() {
  stopAuditPolling();
  if (!state.user || state.user.role !== "admin") {
    return;
  }
  loadAuditLogs().catch((error) => {
    document.getElementById("auditLog").innerHTML = `<p class="error">${error.message}</p>`;
  });
  state.auditTimer = setInterval(() => {
    loadAuditLogs().catch(() => {});
  }, 3000);
}

function showApp() {
  loginPanel.hidden = true;
  appPanel.hidden = false;
  document.getElementById("sessionName").textContent = state.user.display_name;
  document.getElementById("sessionRole").textContent = ` · ${state.user.role}`;
  document.getElementById("lookupCard").hidden = state.user.role === "consumer";
  document.getElementById("disputeForm").hidden = state.user.role === "lender";
  document.getElementById("auditCard").hidden = state.user.role !== "admin";
}

function showLogin() {
  stopAuditPolling();
  loginPanel.hidden = false;
  appPanel.hidden = true;
}

function renderScore(score) {
  document.getElementById("scoreBlock").innerHTML = `
    <div class="score-value">${score.score}</div>
    <p class="muted">${score.band.replace("_", " ")} · ${score.model}</p>
    ${score.factors
      .map(
        (factor) => `
        <div class="factor-row">
          <div>
            <strong>${factor.name.replace("_", " ")}</strong>
            <div class="muted">${factor.detail}</div>
          </div>
          <div>${factor.score} · ${factor.rating}</div>
        </div>`
      )
      .join("")}
  `;
}

function renderReport(report) {
  state.report = report;
  renderScore(report.score);
  const consumer = report.consumer;
  document.getElementById("reportBlock").innerHTML = `
    <p><strong>${consumer.first_name} ${consumer.last_name}</strong> · ${consumer.public_id}</p>
    <p class="muted">${consumer.address_line}, ${consumer.city}, ${consumer.state} ${consumer.postal_code}</p>
    <p class="muted">Synthetic SSN ${consumer.ssn} · DOB ${consumer.date_of_birth} · ${consumer.email}</p>
    <h3>Tradelines</h3>
    <table>
      <thead>
        <tr><th>ID</th><th>Furnisher</th><th>Type</th><th>Balance</th><th>Status</th></tr>
      </thead>
      <tbody>
        ${report.tradelines
          .map(
            (item) => `
            <tr>
              <td>${item.id}</td>
              <td>${item.furnisher_name} ${item.account_mask}</td>
              <td>${item.account_type}</td>
              <td>$${Number(item.current_balance).toLocaleString()}</td>
              <td>${item.payment_status}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>
    <h3>Inquiries</h3>
    <table>
      <thead><tr><th>Inquirer</th><th>Type</th><th>Purpose</th><th>Date</th></tr></thead>
      <tbody>
        ${report.inquiries
          .map(
            (item) => `
            <tr>
              <td>${item.inquirer_name}</td>
              <td>${item.inquiry_type}</td>
              <td>${item.purpose}</td>
              <td>${item.inquired_on}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>
  `;
}

async function loadDisputes() {
  const disputes = await api("/api/v1/disputes");
  const target = document.getElementById("disputeList");
  if (!disputes.length) {
    target.innerHTML = `<p class="muted">No disputes on file.</p>`;
    return;
  }
  target.innerHTML = disputes
    .map((item) => {
      const adminControls =
        state.user.role === "admin"
          ? `<button type="button" data-resolve="${item.id}">Mark resolved</button>`
          : "";
      return `
        <div class="dispute">
          <div>
            <strong>#${item.id} · ${item.status}</strong>
            <div class="muted">${item.reason}</div>
          </div>
          ${adminControls}
        </div>`;
    })
    .join("");
}

async function loadConsumerReport(consumerId) {
  const report = await api(`/api/v1/reports/${consumerId}`);
  renderReport(report);
}

async function bootSession() {
  if (!state.token || !state.user) {
    showLogin();
    return;
  }
  showApp();
  clearWorkspace();
  try {
    if (state.user.role === "consumer") {
      const report = await api("/api/v1/reports/me");
      renderReport(report);
    }
    await loadDisputes();
    startAuditPolling();
  } catch (error) {
    loginError.hidden = false;
    loginError.textContent = error.message;
  }
}

document.getElementById("loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  loginError.hidden = true;
  try {
    const result = await api("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: document.getElementById("username").value,
        password: document.getElementById("password").value,
      }),
    });
    state.token = result.access_token;
    state.user = {
      role: result.role,
      display_name: result.display_name,
      consumer_id: result.consumer_id,
    };
    sessionStorage.setItem("lab_token", state.token);
    sessionStorage.setItem("lab_user", JSON.stringify(state.user));
    await bootSession();
    await refreshStatus();
  } catch (error) {
    loginError.hidden = false;
    loginError.textContent = error.message;
  }
});

document.querySelectorAll(".demo-grid button").forEach((button) => {
  button.addEventListener("click", () => {
    document.getElementById("username").value = button.dataset.user;
    document.getElementById("password").value = button.dataset.pass;
  });
});

document.getElementById("logoutBtn").addEventListener("click", async () => {
  try {
    await api("/api/v1/auth/logout", { method: "POST" });
  } catch (_error) {
    /* session is cleared locally even if the API call fails */
  }
  state.token = null;
  state.user = null;
  sessionStorage.removeItem("lab_token");
  sessionStorage.removeItem("lab_user");
  clearWorkspace();
  document.getElementById("username").value = "";
  document.getElementById("password").value = "";
  showLogin();
});

document.getElementById("auditFilterForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await loadAuditLogs();
  } catch (error) {
    document.getElementById("auditLog").innerHTML = `<p class="error">${error.message}</p>`;
  }
});

document.getElementById("auditEventType").addEventListener("change", async () => {
  try {
    await loadAuditLogs();
  } catch (error) {
    document.getElementById("auditLog").innerHTML = `<p class="error">${error.message}</p>`;
  }
});

document.getElementById("searchForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const query = document.getElementById("searchQuery").value;
  const results = await api(`/api/v1/consumers?q=${encodeURIComponent(query)}`);
  document.getElementById("searchResults").innerHTML = results
    .map(
      (item) => `
      <button type="button" class="search-hit secondary" data-consumer="${item.id}">
        ${item.public_id} · ${item.first_name} ${item.last_name} · ${item.credit_tier}
      </button>`
    )
    .join("");
});

document.getElementById("searchResults").addEventListener("click", async (event) => {
  const button = event.target.closest("[data-consumer]");
  if (!button) {
    return;
  }
  await loadConsumerReport(button.dataset.consumer);
});

document.getElementById("disputeForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const tradeline = document.getElementById("disputeTradeline").value;
  await api("/api/v1/disputes", {
    method: "POST",
    body: JSON.stringify({
      consumer_id: state.report?.consumer.id,
      tradeline_id: tradeline ? Number(tradeline) : null,
      reason: document.getElementById("disputeReason").value,
    }),
  });
  document.getElementById("disputeReason").value = "";
  await loadDisputes();
  await refreshStatus();
});

document.getElementById("disputeList").addEventListener("click", async (event) => {
  const button = event.target.closest("[data-resolve]");
  if (!button) {
    return;
  }
  await api(`/api/v1/disputes/${button.dataset.resolve}`, {
    method: "PATCH",
    body: JSON.stringify({
      status: "resolved",
      resolution_note: "Resolved from the lab admin portal.",
    }),
  });
  await loadDisputes();
  await refreshStatus();
});

refreshStatus();
bootSession();
