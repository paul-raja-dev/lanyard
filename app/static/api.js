const TOKEN_KEY = "lanyard_access_token";
const REFRESH_KEY = "lanyard_refresh_token";
const STORAGE_MODE_KEY = "lanyard_remember";
export const UI_CLIENT_ID = "lanyard-admin";

function getStore() {
  return localStorage.getItem(STORAGE_MODE_KEY) === "1"
    ? localStorage
    : sessionStorage;
}

export function getAccessToken() {
  return (
    localStorage.getItem(TOKEN_KEY) ||
    sessionStorage.getItem(TOKEN_KEY) ||
    null
  );
}

export function getRefreshToken() {
  return (
    localStorage.getItem(REFRESH_KEY) ||
    sessionStorage.getItem(REFRESH_KEY) ||
    null
  );
}

export function saveTokens(accessToken, refreshToken, remember = null) {
  if (remember !== null) {
    if (remember) {
      localStorage.setItem(STORAGE_MODE_KEY, "1");
    } else {
      localStorage.removeItem(STORAGE_MODE_KEY);
    }
  }
  clearTokens(false);
  const store = getStore();
  store.setItem(TOKEN_KEY, accessToken);
  if (refreshToken) {
    store.setItem(REFRESH_KEY, refreshToken);
  }
}

export function clearTokens(clearRemember = true) {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(REFRESH_KEY);
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(REFRESH_KEY);
  if (clearRemember) {
    localStorage.removeItem(STORAGE_MODE_KEY);
  }
}

async function tryRefresh() {
  const refresh = getRefreshToken();
  if (!refresh) return false;

  const res = await fetch("/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refresh }),
  });
  if (!res.ok) {
    clearTokens();
    return false;
  }
  const data = await res.json();
  saveTokens(data.access_token, data.refresh_token);
  return true;
}

export async function apiFetch(path, options = {}, retry = true) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  const token = getAccessToken();
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const res = await fetch(path, { ...options, headers });

  if (res.status === 401 && retry && getRefreshToken()) {
    const refreshed = await tryRefresh();
    if (refreshed) {
      return apiFetch(path, options, false);
    }
  }

  if (res.status === 204) {
    return null;
  }

  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    if (data) {
      if (Array.isArray(data.detail) && data.detail.length > 0) {
        message = data.detail.map((e) => e.msg || String(e)).join("; ");
      } else if (typeof data.detail === "string") {
        message = data.detail;
      } else if (typeof data.msg === "string") {
        message = data.msg;
      }
    }
    const err = new Error(message);
    err.status = res.status;
    err.data = data;
    throw err;
  }

  return data;
}
