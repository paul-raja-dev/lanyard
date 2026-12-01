import {
  UI_CLIENT_ID,
  apiFetch,
  clearTokens,
  getAccessToken,
  getRefreshToken,
  saveTokens,
} from "/static/api.js";

const appEl = document.getElementById("app");
const state = {
  me: null,
  apps: [],
  expandedApp: null,
  appRoles: {},
  stats: null,
  users: { total: 0, limit: 20, offset: 0, email: "", items: [] },
  logs: {
    total: 0,
    limit: 25,
    offset: 0,
    filters: { method: "", path: "", status_code: "", client_ip: "", user_id: "" },
    items: [],
    selectedIds: new Set(),
  },
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function toast(message, isError = false) {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${isError ? "error" : ""}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3000);
}

function eyeSvg(visible) {
  if (visible) {
    return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`;
  }
  return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`;
}

function wirePasswordToggle(inputId, btnId) {
  const input = document.getElementById(inputId);
  const btn = document.getElementById(btnId);
  if (!input || !btn) return;
  btn.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.innerHTML = eyeSvg(show);
  });
}

async function hydrateMe() {
  if (!getAccessToken()) {
    state.me = null;
    return null;
  }
  try {
    state.me = await apiFetch("/me");
    return state.me;
  } catch {
    clearTokens();
    state.me = null;
    return null;
  }
}

function getRoute() {
  const raw = window.location.hash.replace(/^#/, "") || "";
  if (!raw) return getAccessToken() ? "/apps" : "/login";
  return raw;
}

function navigate(route) {
  window.location.hash = `#${route}`;
}

async function logout() {
  const refresh = getRefreshToken();
  try {
    if (refresh) {
      await apiFetch("/logout", {
        method: "POST",
        body: JSON.stringify({ refresh_token: refresh }),
      });
    }
  } catch {
    // Ignore errors during logout
  }
  clearTokens();
  state.me = null;
  navigate("/login");
}

function renderShell(activeRoute, contentHtml) {
  const isAdmin = Boolean(state.me?.is_admin);
  return `
    <div class="shell">
      <header class="topbar">
        <div class="topbar-inner">
          <div class="brand-group">
            <a href="#/apps" class="brand">Lanyard<span class="brand-dot">.</span></a>
            <nav class="nav-links">
              <a href="#/apps" class="nav-link ${activeRoute === "/apps" ? "active" : ""}">Apps</a>
              ${isAdmin ? `<a href="#/admin" class="nav-link ${activeRoute === "/admin" ? "active" : ""}">Admin</a>` : ""}
              ${isAdmin ? `<a href="#/logs" class="nav-link ${activeRoute === "/logs" ? "active" : ""}">Logs</a>` : ""}
            </nav>
          </div>
          <div class="user-menu">
            <span class="user-email">${escapeHtml(state.me?.email)}</span>
            ${isAdmin ? `<span class="badge badge-gold">Admin</span>` : `<span class="badge badge-neutral">${escapeHtml(state.me?.role || "user")}</span>`}
            <button id="logout-btn" class="btn-outline">Sign Out</button>
          </div>
        </div>
      </header>
      <main class="container">
        ${contentHtml}
      </main>
    </div>
  `;
}

function bindShellEvents() {
  const btn = document.getElementById("logout-btn");
  if (btn) btn.addEventListener("click", logout);
}

/* ------------------------------------------------------------------------- */
/* Login View                                                                */
/* ------------------------------------------------------------------------- */

function renderLogin() {
  appEl.innerHTML = `
    <div class="auth-page">
      <div class="auth-box">
        <h1 class="auth-title">Login</h1>
        <div id="login-msg"></div>
        <form id="login-form">
          <div class="underline-field">
            <input id="login-email" type="email" placeholder="Email Address" required autocomplete="email" />
          </div>
          <div class="underline-field">
            <input id="login-password" type="password" placeholder="Password" required maxlength="128" autocomplete="current-password" />
            <button type="button" id="toggle-login-pw" class="eye-btn" aria-label="Toggle password visibility">${eyeSvg(false)}</button>
          </div>
          <div class="auth-row">
            <label class="checkbox-label">
              <input id="login-remember" type="checkbox" />
              <span>Remember Me</span>
            </label>
            <button type="button" id="forgot-pw-btn" class="link-gold">Forgot Password</button>
          </div>
          <button id="login-submit" type="submit" class="btn-primary">Login</button>
        </form>
        <div class="auth-footer">
          Don't Have An Account? <a href="#/register" class="link-gold">Sign Up</a>
        </div>
      </div>
    </div>
  `;

  wirePasswordToggle("login-password", "toggle-login-pw");

  document.getElementById("forgot-pw-btn").addEventListener("click", () => {
    document.getElementById("login-msg").innerHTML =
      `<div class="auth-info">Contact your Lanyard administrator to reset credentials.</div>`;
  });

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("login-submit");
    const msgEl = document.getElementById("login-msg");
    msgEl.innerHTML = "";
    btn.disabled = true;
    btn.textContent = "Signing in...";

    try {
      const email = document.getElementById("login-email").value.trim();
      const password = document.getElementById("login-password").value;
      const remember = document.getElementById("login-remember").checked;

      const data = await apiFetch("/login", {
        method: "POST",
        body: JSON.stringify({ email, password, client_id: UI_CLIENT_ID }),
      });

      saveTokens(data.access_token, data.refresh_token, remember);
      await hydrateMe();
      navigate(state.me?.is_admin ? "/admin" : "/apps");
    } catch (err) {
      msgEl.innerHTML = `<div class="auth-error">${escapeHtml(err.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = "Login";
    }
  });
}

/* ------------------------------------------------------------------------- */
/* Register View                                                             */
/* ------------------------------------------------------------------------- */

function renderRegister() {
  appEl.innerHTML = `
    <div class="auth-page">
      <div class="auth-box">
        <h1 class="auth-title">Sign Up</h1>
        <div id="reg-msg"></div>
        <form id="reg-form">
          <div class="underline-field">
            <input id="reg-email" type="email" placeholder="Email Address" required autocomplete="email" />
          </div>
          <div class="underline-field">
            <input id="reg-password" type="password" placeholder="Password (8+ chars, letter &amp; digit)" required minlength="8" maxlength="128" autocomplete="new-password" />
            <button type="button" id="toggle-reg-pw" class="eye-btn" aria-label="Toggle password visibility">${eyeSvg(false)}</button>
          </div>
          <div class="underline-field">
            <input id="reg-confirm" type="password" placeholder="Confirm Password" required minlength="8" maxlength="128" autocomplete="new-password" />
          </div>
          <button id="reg-submit" type="submit" class="btn-primary" style="margin-top: 10px;">Sign Up</button>
        </form>
        <div class="auth-footer">
          Already Have An Account? <a href="#/login" class="link-gold">Login</a>
        </div>
      </div>
    </div>
  `;

  wirePasswordToggle("reg-password", "toggle-reg-pw");

  document.getElementById("reg-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msgEl = document.getElementById("reg-msg");
    const btn = document.getElementById("reg-submit");
    msgEl.innerHTML = "";

    const email = document.getElementById("reg-email").value.trim();
    const password = document.getElementById("reg-password").value;
    const confirm = document.getElementById("reg-confirm").value;

    if (password !== confirm) {
      msgEl.innerHTML = `<div class="auth-error">Passwords do not match.</div>`;
      return;
    }

    btn.disabled = true;
    btn.textContent = "Creating account...";
    try {
      await apiFetch("/register", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      toast("Account created. Please sign in.");
      navigate("/login");
    } catch (err) {
      msgEl.innerHTML = `<div class="auth-error">${escapeHtml(err.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = "Sign Up";
    }
  });
}

/* ------------------------------------------------------------------------- */
/* Apps & Per-App RBAC View                                                  */
/* ------------------------------------------------------------------------- */

async function loadApps() {
  state.apps = await apiFetch("/apps");
}

async function loadAppRoles(clientId) {
  state.appRoles[clientId] = await apiFetch(`/apps/${encodeURIComponent(clientId)}/users`);
}

async function renderApps() {
  await loadApps();

  const appsHtml = state.apps.length
    ? state.apps
        .map((a) => {
          const isOpen = state.expandedApp === a.client_id;
          const roles = state.appRoles[a.client_id] || [];
          return `
            <div class="app-card">
              <div class="app-card-header">
                <div>
                  <strong>${escapeHtml(a.name)}</strong>
                  <div class="app-meta">
                    <span class="mono" style="color: var(--text-muted);">${escapeHtml(a.client_id)}</span>
                    <button class="btn-outline btn-sm copy-btn" data-copy="${escapeHtml(a.client_id)}">Copy ID</button>
                  </div>
                </div>
                <button class="btn-outline btn-sm toggle-rbac-btn" data-cid="${escapeHtml(a.client_id)}">
                  ${isOpen ? "Hide Roles" : "Manage Roles"}
                </button>
              </div>
              ${
                isOpen
                  ? `
                <div class="rbac-drawer">
                  <form class="inline-form assign-role-form" data-cid="${escapeHtml(a.client_id)}" style="margin-bottom: 16px;">
                    <div class="field-group" style="flex: 1; min-width: 220px;">
                      <label>User ID (UUID)</label>
                      <input class="input-box mono" name="user_id" placeholder="e.g. 37492fc1-..." required />
                    </div>
                    <div class="field-group">
                      <label>Role</label>
                      <select class="select-box" name="role">
                        <option value="user">user</option>
                        <option value="moderator">moderator</option>
                        <option value="admin">admin</option>
                      </select>
                    </div>
                    <div class="field-group" style="flex: 1; min-width: 180px;">
                      <label>Extra Permissions (comma-separated)</label>
                      <input class="input-box" name="permissions" placeholder="content:flag, posts:write" />
                    </div>
                    <button type="submit" class="btn-dark-sm">Save Role</button>
                  </form>
                  ${
                    roles.length
                      ? `
                    <div class="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>User ID</th>
                            <th>Role</th>
                            <th>Extra Permissions</th>
                            <th></th>
                          </tr>
                        </thead>
                        <tbody>
                          ${roles
                            .map(
                              (r) => `
                            <tr>
                              <td class="mono">${escapeHtml(r.user_id)}</td>
                              <td><span class="badge badge-gold">${escapeHtml(r.role)}</span></td>
                              <td class="mono">${escapeHtml((r.permissions || []).join(", ") || "—")}</td>
                              <td style="text-align: right;">
                                <button class="btn-danger-sm remove-role-btn" data-cid="${escapeHtml(a.client_id)}" data-uid="${escapeHtml(r.user_id)}">Remove</button>
                              </td>
                            </tr>
                          `
                            )
                            .join("")}
                        </tbody>
                      </table>
                    </div>
                  `
                      : `<div class="empty-state" style="padding: 16px;">No per-app role overrides yet. Users default to their global role.</div>`
                  }
                </div>
              `
                  : ""
              }
            </div>
          `;
        })
        .join("")
    : `<div class="empty-state">No applications yet. Create your first client app above.</div>`;

  appEl.innerHTML = renderShell(
    "/apps",
    `
      <div class="page-header">
        <h1 class="page-title">Applications</h1>
        <p class="page-subtitle">Register client applications and customize per-app user roles.</p>
      </div>

      <div class="card">
        <h2 class="card-title">Create Application</h2>
        <form id="create-app-form" class="inline-form">
          <div class="field-group" style="flex: 1; max-width: 360px;">
            <label for="new-app-name">Application Name</label>
            <input id="new-app-name" class="input-box" placeholder="e.g. My SaaS App" required />
          </div>
          <button type="submit" class="btn-dark-sm">Create App</button>
        </form>
      </div>

      <div class="card">
        <h2 class="card-title">Your Applications (${state.apps.length})</h2>
        ${appsHtml}
      </div>
    `
  );

  bindShellEvents();

  document.getElementById("create-app-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const nameInput = document.getElementById("new-app-name");
    try {
      const created = await apiFetch("/apps", {
        method: "POST",
        body: JSON.stringify({ name: nameInput.value.trim() }),
      });
      nameInput.value = "";
      toast(`Created ${created.name} (${created.client_id})`);
      await renderApps();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(btn.dataset.copy);
      toast("Copied to clipboard");
    });
  });

  document.querySelectorAll(".toggle-rbac-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const cid = btn.dataset.cid;
      if (state.expandedApp === cid) {
        state.expandedApp = null;
      } else {
        state.expandedApp = cid;
        await loadAppRoles(cid);
      }
      await renderApps();
    });
  });

  document.querySelectorAll(".assign-role-form").forEach((form) => {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const cid = form.dataset.cid;
      const userId = form.user_id.value.trim();
      const role = form.role.value;
      const permsRaw = form.permissions.value.trim();
      const permissions = permsRaw
        ? permsRaw.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
      try {
        await apiFetch(`/apps/${encodeURIComponent(cid)}/users/${encodeURIComponent(userId)}/role`, {
          method: "PATCH",
          body: JSON.stringify({ role, permissions }),
        });
        toast("Per-app role saved");
        await loadAppRoles(cid);
        await renderApps();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });

  document.querySelectorAll(".remove-role-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const { cid, uid } = btn.dataset;
      try {
        await apiFetch(`/apps/${encodeURIComponent(cid)}/users/${encodeURIComponent(uid)}/role`, {
          method: "DELETE",
        });
        toast("Per-app role removed");
        await loadAppRoles(cid);
        await renderApps();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });
}

/* ------------------------------------------------------------------------- */
/* Lanyard Admin Dashboard View                                              */
/* ------------------------------------------------------------------------- */

async function loadAdminData() {
  const q = new URLSearchParams({
    limit: String(state.users.limit),
    offset: String(state.users.offset),
  });
  if (state.users.email) q.set("email", state.users.email);

  const [stats, users] = await Promise.all([
    apiFetch("/admin/stats"),
    apiFetch(`/admin/users?${q.toString()}`),
  ]);
  state.stats = stats;
  state.users = { ...state.users, ...users };
}

async function renderAdmin() {
  if (!state.me?.is_admin) {
    navigate("/apps");
    return;
  }
  await loadAdminData();

  const { total, limit, offset, items } = state.users;
  const pageEnd = Math.min(offset + limit, total);

  appEl.innerHTML = renderShell(
    "/admin",
    `
      <div class="page-header">
        <h1 class="page-title">Lanyard Admin</h1>
        <p class="page-subtitle">Platform overview and global user role defaults.</p>
      </div>

      <div class="stats-grid">
        <div class="stat-card">
          <div class="stat-label">Total Users</div>
          <div class="stat-value">${state.stats.total_users}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Applications</div>
          <div class="stat-value">${state.stats.total_apps}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Audit Logs</div>
          <div class="stat-value">${state.stats.total_logs}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">4xx / 5xx Events</div>
          <div class="stat-value">${state.stats.recent_errors}</div>
        </div>
      </div>

      <div class="card">
        <div style="display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 16px;">
          <h2 class="card-title" style="margin: 0;">Users</h2>
          <form id="user-search-form" class="inline-form">
            <input id="user-search-email" class="input-box" placeholder="Search by email..." value="${escapeHtml(state.users.email)}" />
            <button type="submit" class="btn-dark-sm">Search</button>
          </form>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Email</th>
                <th>User ID</th>
                <th>Global Role</th>
                <th>Extra Permissions</th>
                <th>Update Global Role</th>
              </tr>
            </thead>
            <tbody>
              ${
                items.length
                  ? items
                      .map(
                        (u) => `
                  <tr>
                    <td>
                      <strong>${escapeHtml(u.email)}</strong>
                      ${u.is_admin ? `<span class="badge badge-gold" style="margin-left: 6px;">Admin</span>` : ""}
                    </td>
                    <td>
                      <span class="mono" style="color: var(--text-muted);">${escapeHtml(u.id)}</span>
                      <button class="btn-outline btn-sm copy-uid-btn" data-copy="${escapeHtml(u.id)}" style="margin-left: 6px;">Copy</button>
                    </td>
                    <td><span class="badge badge-neutral">${escapeHtml(u.role)}</span></td>
                    <td class="mono">${escapeHtml((u.permissions || []).join(", ") || "—")}</td>
                    <td>
                      <form class="inline-form global-role-form" data-uid="${escapeHtml(u.id)}" style="gap: 6px;">
                        <select class="select-box" name="role" style="height: 30px;">
                          <option value="user" ${u.role === "user" ? "selected" : ""}>user</option>
                          <option value="moderator" ${u.role === "moderator" ? "selected" : ""}>moderator</option>
                          <option value="admin" ${u.role === "admin" ? "selected" : ""}>admin</option>
                        </select>
                        <button type="submit" class="btn-outline btn-sm">Update</button>
                      </form>
                    </td>
                  </tr>
                `
                      )
                      .join("")
                  : `<tr><td colspan="5" class="empty-state">No users found.</td></tr>`
              }
            </tbody>
          </table>
        </div>

        <div class="pagination">
          <span>Showing ${total === 0 ? 0 : offset + 1}–${pageEnd} of ${total}</span>
          <div class="pagination-controls">
            <button id="users-prev" class="btn-outline btn-sm" ${offset === 0 ? "disabled" : ""}>Previous</button>
            <button id="users-next" class="btn-outline btn-sm" ${offset + limit >= total ? "disabled" : ""}>Next</button>
          </div>
        </div>
      </div>
    `
  );

  bindShellEvents();

  document.getElementById("user-search-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    state.users.email = document.getElementById("user-search-email").value.trim();
    state.users.offset = 0;
    await renderAdmin();
  });

  document.querySelectorAll(".copy-uid-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(btn.dataset.copy);
      toast("User ID copied");
    });
  });

  document.querySelectorAll(".global-role-form").forEach((form) => {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await apiFetch(`/admin/users/${encodeURIComponent(form.dataset.uid)}/role`, {
          method: "PATCH",
          body: JSON.stringify({ role: form.role.value }),
        });
        toast("Global role updated");
        await renderAdmin();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });

  document.getElementById("users-prev").addEventListener("click", async () => {
    state.users.offset = Math.max(0, state.users.offset - state.users.limit);
    await renderAdmin();
  });
  document.getElementById("users-next").addEventListener("click", async () => {
    state.users.offset += state.users.limit;
    await renderAdmin();
  });
}

/* ------------------------------------------------------------------------- */
/* Audit Logs View                                                           */
/* ------------------------------------------------------------------------- */

async function loadLogs() {
  const { limit, offset, filters } = state.logs;
  const q = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (filters.method) q.set("method", filters.method);
  if (filters.path) q.set("path", filters.path);
  if (filters.status_code) q.set("status_code", filters.status_code);
  if (filters.client_ip) q.set("client_ip", filters.client_ip);
  if (filters.user_id) q.set("user_id", filters.user_id);

  const data = await apiFetch(`/admin/logs?${q.toString()}`);
  state.logs = {
    ...state.logs,
    ...data,
    filters,
    selectedIds: new Set(),
  };
}

function statusBadge(code) {
  if (code >= 500) return `<span class="badge badge-5xx">${code}</span>`;
  if (code >= 400) return `<span class="badge badge-4xx">${code}</span>`;
  return `<span class="badge badge-2xx">${code}</span>`;
}

function syncLogSelectionUI() {
  const count = state.logs.selectedIds.size;
  const delBtn = document.getElementById("logs-delete-selected");
  if (delBtn) {
    delBtn.disabled = count === 0;
    delBtn.textContent = count > 0 ? `Delete Selected (${count})` : "Delete Selected";
  }
  const selectAll = document.getElementById("logs-select-all");
  if (selectAll && state.logs.items.length > 0) {
    selectAll.checked = state.logs.items.every((item) =>
      state.logs.selectedIds.has(item.id)
    );
  }
}

async function renderLogs() {
  if (!state.me?.is_admin) {
    navigate("/apps");
    return;
  }
  await loadLogs();

  const { total, limit, offset, filters, items, selectedIds } = state.logs;
  const pageEnd = Math.min(offset + limit, total);

  appEl.innerHTML = renderShell(
    "/logs",
    `
      <div class="page-header" style="display: flex; align-items: flex-end; justify-content: space-between; gap: 16px; flex-wrap: wrap;">
        <div>
          <h1 class="page-title">Audit Logs</h1>
          <p class="page-subtitle">Inspect, filter, and manage HTTP request activity across Lanyard.</p>
        </div>
        <div style="display: flex; gap: 8px; align-items: center;">
          <button id="logs-delete-selected" class="btn-danger-sm" style="height: 34px; padding: 0 14px;" ${selectedIds.size === 0 ? "disabled" : ""}>
            Delete Selected
          </button>
          <button id="logs-clear-all" class="btn-danger-sm" style="height: 34px; padding: 0 14px;" ${total === 0 ? "disabled" : ""}>
            Clear All Logs
          </button>
        </div>
      </div>

      <div class="card">
        <form id="log-filter-form" class="inline-form">
          <div class="field-group" style="min-width: 110px;">
            <label>Method</label>
            <select name="method" class="select-box">
              <option value="">All</option>
              ${["GET", "POST", "PATCH", "DELETE"]
                .map((m) => `<option value="${m}" ${filters.method === m ? "selected" : ""}>${m}</option>`)
                .join("")}
            </select>
          </div>
          <div class="field-group" style="flex: 1; min-width: 160px;">
            <label>Path contains</label>
            <input name="path" class="input-box" placeholder="/login" value="${escapeHtml(filters.path)}" />
          </div>
          <div class="field-group" style="width: 110px;">
            <label>Status</label>
            <input name="status_code" type="number" class="input-box" placeholder="200" value="${escapeHtml(filters.status_code)}" />
          </div>
          <div class="field-group" style="min-width: 130px;">
            <label>Client IP</label>
            <input name="client_ip" class="input-box" placeholder="127.0.0.1" value="${escapeHtml(filters.client_ip)}" />
          </div>
          <div class="field-group" style="flex: 1; min-width: 180px;">
            <label>User ID</label>
            <input name="user_id" class="input-box mono" placeholder="UUID" value="${escapeHtml(filters.user_id)}" />
          </div>
          <button type="submit" class="btn-dark-sm">Filter</button>
          <button type="button" id="log-reset-btn" class="btn-outline">Reset</button>
        </form>
      </div>

      <div class="card">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th style="width: 36px;">
                  <input type="checkbox" id="logs-select-all" aria-label="Select all logs on page" ${items.length === 0 ? "disabled" : ""} />
                </th>
                <th>Time</th>
                <th>Method</th>
                <th>Path</th>
                <th>Status</th>
                <th>Duration</th>
                <th>IP</th>
                <th>User ID</th>
              </tr>
            </thead>
            <tbody>
              ${
                items.length
                  ? items
                      .map(
                        (log) => `
                  <tr>
                    <td>
                      <input type="checkbox" class="log-row-cb" data-id="${escapeHtml(log.id)}" ${selectedIds.has(log.id) ? "checked" : ""} />
                    </td>
                    <td class="mono" style="white-space: nowrap; color: var(--text-muted);">${new Date(log.created_at).toLocaleString()}</td>
                    <td class="mono"><strong>${escapeHtml(log.method)}</strong></td>
                    <td class="mono">${escapeHtml(log.path)}</td>
                    <td>${statusBadge(log.status_code)}</td>
                    <td class="mono">${Number(log.duration_ms).toFixed(1)}ms</td>
                    <td class="mono">${escapeHtml(log.client_ip || "—")}</td>
                    <td class="mono" style="color: var(--text-muted);">${escapeHtml(log.user_id || "—")}</td>
                  </tr>
                `
                      )
                      .join("")
                  : `<tr><td colspan="8" class="empty-state">No audit logs match your filters.</td></tr>`
              }
            </tbody>
          </table>
        </div>

        <div class="pagination">
          <span>Showing ${total === 0 ? 0 : offset + 1}–${pageEnd} of ${total}</span>
          <div class="pagination-controls">
            <button id="logs-prev" class="btn-outline btn-sm" ${offset === 0 ? "disabled" : ""}>Previous</button>
            <button id="logs-next" class="btn-outline btn-sm" ${offset + limit >= total ? "disabled" : ""}>Next</button>
          </div>
        </div>
      </div>
    `
  );

  bindShellEvents();

  const selectAllEl = document.getElementById("logs-select-all");
  if (selectAllEl) {
    selectAllEl.addEventListener("change", () => {
      document.querySelectorAll(".log-row-cb").forEach((cb) => {
        cb.checked = selectAllEl.checked;
        if (selectAllEl.checked) {
          state.logs.selectedIds.add(cb.dataset.id);
        } else {
          state.logs.selectedIds.delete(cb.dataset.id);
        }
      });
      syncLogSelectionUI();
    });
  }

  document.querySelectorAll(".log-row-cb").forEach((cb) => {
    cb.addEventListener("change", () => {
      if (cb.checked) {
        state.logs.selectedIds.add(cb.dataset.id);
      } else {
        state.logs.selectedIds.delete(cb.dataset.id);
      }
      syncLogSelectionUI();
    });
  });

  document.getElementById("logs-delete-selected").addEventListener("click", async () => {
    const ids = Array.from(state.logs.selectedIds);
    if (!ids.length) return;
    if (!confirm(`Delete ${ids.length} selected audit log(s)?`)) return;
    try {
      const res = await apiFetch("/admin/logs/bulk-delete", {
        method: "POST",
        body: JSON.stringify({ ids }),
      });
      toast(`Deleted ${res.deleted} log(s)`);
      if (state.logs.offset > 0 && ids.length >= state.logs.items.length) {
        state.logs.offset = Math.max(0, state.logs.offset - state.logs.limit);
      }
      await renderLogs();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById("logs-clear-all").addEventListener("click", async () => {
    if (!confirm("Clear ALL audit logs? This action cannot be undone.")) return;
    try {
      const res = await apiFetch("/admin/logs", { method: "DELETE" });
      toast(`Cleared ${res.deleted} log(s)`);
      state.logs.offset = 0;
      await renderLogs();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById("log-filter-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    state.logs.filters = {
      method: f.method.value,
      path: f.path.value.trim(),
      status_code: f.status_code.value.trim(),
      client_ip: f.client_ip.value.trim(),
      user_id: f.user_id.value.trim(),
    };
    state.logs.offset = 0;
    await renderLogs();
  });

  document.getElementById("log-reset-btn").addEventListener("click", async () => {
    state.logs.filters = { method: "", path: "", status_code: "", client_ip: "", user_id: "" };
    state.logs.offset = 0;
    await renderLogs();
  });

  document.getElementById("logs-prev").addEventListener("click", async () => {
    state.logs.offset = Math.max(0, state.logs.offset - state.logs.limit);
    await renderLogs();
  });
  document.getElementById("logs-next").addEventListener("click", async () => {
    state.logs.offset += state.logs.limit;
    await renderLogs();
  });
}

/* ------------------------------------------------------------------------- */
/* Router                                                                    */
/* ------------------------------------------------------------------------- */

async function router() {
  const route = getRoute();

  if (route === "/login") {
    renderLogin();
    return;
  }
  if (route === "/register") {
    renderRegister();
    return;
  }

  if (!state.me) {
    await hydrateMe();
  }
  if (!state.me) {
    navigate("/login");
    return;
  }

  if (route === "/admin") {
    await renderAdmin();
  } else if (route === "/logs") {
    await renderLogs();
  } else {
    await renderApps();
  }
}

window.addEventListener("hashchange", router);
router();
