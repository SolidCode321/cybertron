// Minimal fetch wrapper for the CyberTron console API (see docs/CONTRACT.md).
// Error messages are plain words from copy.js; the raw server `detail` is kept on
// ApiError.detail for debugging but never shown to the user.
import { copy } from './copy.js';

const BASE = '/api/v1';
const TOKEN_KEY = 'cybertron.jwt';

export function getToken() {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token) {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable: session lasts until reload */
  }
}

// Fired when the server rejects our JWT; App listens and returns to login.
export const LOGOUT_EVENT = 'cybertron:logout';

export function logout() {
  setToken(null);
  window.dispatchEvent(new Event(LOGOUT_EVENT));
}

function plainMessage(status) {
  const E = copy.errors;
  if (status === 0) return E.offline;
  if (status === 401) return E.sessionExpired;
  if (status === 404) return E.notFound;
  if (status === 422 || status === 400) return E.invalid;
  if (status === 429) return E.tooMany;
  return E.generic;
}

export class ApiError extends Error {
  constructor(message, status, detail) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

export async function request(method, path, body) {
  const headers = { Accept: 'application/json' };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  let res;
  try {
    res = await fetch(BASE + path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(plainMessage(0), 0);
  }

  if (res.status === 401 && token) {
    logout();
    throw new ApiError(plainMessage(401), 401);
  }
  if (res.status === 204) return null;

  let data = null;
  const text = await res.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    throw new ApiError(plainMessage(res.status), res.status, data?.detail);
  }
  return data;
}

export const api = {
  register: (email, password) => request('POST', '/auth/register', { email, password }),
  login: (email, password) => request('POST', '/auth/login', { email, password }),
  me: () => request('GET', '/auth/me'),
  stats: () => request('GET', '/stats'),
  agents: () => request('GET', '/agents'),
  revokeAgent: (id) => request('DELETE', `/agents/${encodeURIComponent(id)}`),
  createEnrollmentToken: () => request('POST', '/agents/enrollment-tokens', {}),
  flows: (limit = 100) => request('GET', `/flows?limit=${limit}`),
  alerts: (limit = 100) => request('GET', `/alerts?limit=${limit}`),
  setAlertStatus: (id, status) => request('PATCH', `/alerts/${encodeURIComponent(id)}`, { status }),
  // Feedback loop (Phase 1b + 1c-a): {action: deny|allow, field?, scope?: device|all}
  promoteAlert: (id, body) => request('POST', `/alerts/${encodeURIComponent(id)}/promote`, body),
  rules: () => request('GET', '/rules'),
  createRule: (rule) => request('POST', '/rules', rule),
  setRuleEnabled: (id, enabled) => request('PATCH', `/rules/${encodeURIComponent(id)}`, { enabled }),
  deleteRule: (id) => request('DELETE', `/rules/${encodeURIComponent(id)}`),
  model: () => request('GET', '/model'),
  // Phase 1c-a. Older consoles 404 -> treat as "unknown" (null) instead of an error.
  consoleInfo: () =>
    request('GET', '/console-info').catch((e) => {
      if (e.status === 404) return null;
      throw e;
    }),
};
