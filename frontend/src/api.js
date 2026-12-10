// Minimal fetch wrapper for the CyberTron console API (see docs/CONTRACT.md).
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

function formatDetail(detail, fallback) {
  if (!detail) return fallback;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    // FastAPI validation errors: [{loc, msg, type}, ...]
    return detail
      .map((d) => {
        const field = Array.isArray(d.loc) ? d.loc.filter((p) => p !== 'body').join('.') : '';
        return field ? `${field}: ${d.msg}` : d.msg;
      })
      .join('; ');
  }
  return fallback;
}

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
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
    throw new ApiError('Cannot reach the console. Check your connection.', 0);
  }

  if (res.status === 401 && token) {
    logout();
    throw new ApiError('Your session has expired. Please sign in again.', 401);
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
    throw new ApiError(formatDetail(data?.detail, `Request failed (${res.status})`), res.status);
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
  // Phase 1b — feedback loop & model (docs/CONTRACT.md "Phase 1b additions")
  promoteAlert: (id, action, field) =>
    request('POST', `/alerts/${encodeURIComponent(id)}/promote`, field ? { action, field } : { action }),
  rules: () => request('GET', '/rules'),
  createRule: (rule) => request('POST', '/rules', rule),
  setRuleEnabled: (id, enabled) => request('PATCH', `/rules/${encodeURIComponent(id)}`, { enabled }),
  deleteRule: (id) => request('DELETE', `/rules/${encodeURIComponent(id)}`),
  model: () => request('GET', '/model'),
};
