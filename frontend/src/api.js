// Minimal fetch wrapper for the CyberTron console API (see docs/CONTRACT.md).
// Error messages are plain words from copy.js; the raw server `detail` is kept on
// ApiError.detail for debugging but never shown to the user.
import { copy } from './copy.js';
import { cleanAgent, cleanFlow } from './people.js';

const BASE = '/api/v1';

// Session: an HttpOnly `ct_session` cookie set by POST /auth/login. The JWT is never stored
// by the dashboard (no localStorage), so injected scripts cannot steal it. Every request
// sends the CSRF header the API requires for cookie-authenticated state changes.
const CSRF_HEADER = 'X-CyberTron-CSRF';

// Fired when the server rejects our session; App listens and returns to login.
export const LOGOUT_EVENT = 'cybertron:logout';

export function signedOut() {
  window.dispatchEvent(new Event(LOGOUT_EVENT));
}

export async function logout() {
  try {
    await request('POST', '/auth/logout');
  } catch {
    /* cookie expires by itself; still leave the dashboard */
  }
  signedOut();
}

/** Sign out on every device / browser: all sessions of this account stop working. */
export async function logoutAll() {
  try {
    await request('POST', '/auth/logout-all');
  } catch {
    /* fall through: at least leave the dashboard */
  }
  signedOut();
}

// A 401 from these means "wrong password" / "no account", not "session expired".
const NO_AUTO_LOGOUT = new Set(['/auth/login', '/auth/register', '/auth/me']);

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
  const headers = { Accept: 'application/json', [CSRF_HEADER]: '1' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  let res;
  try {
    res = await fetch(BASE + path, {
      method,
      headers,
      credentials: 'same-origin',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(plainMessage(0), 0);
  }

  if (res.status === 401 && !NO_AUTO_LOGOUT.has(path)) {
    signedOut();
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
  register: (email, password, inviteCode) =>
    request('POST', '/auth/register', inviteCode ? { email, password, invite_code: inviteCode } : { email, password }),
  // The response also carries access_token (for scripts); the dashboard relies on the cookie.
  login: (email, password) => request('POST', '/auth/login', { email, password }).then(() => null),
  me: () => request('GET', '/auth/me'),
  registration: () => request('GET', '/auth/registration'),
  createInvite: () => request('POST', '/auth/invites'),
  deleteAccount: (password) => request('DELETE', '/auth/me', { password }),
  stats: () => request('GET', '/stats'),
  // Device-supplied strings are cleaned before any view sees them (CT2-02).
  agents: () => request('GET', '/agents').then((list) => (list || []).map(cleanAgent)),
  revokeAgent: (id) => request('DELETE', `/agents/${encodeURIComponent(id)}`),
  createEnrollmentToken: () => request('POST', '/agents/enrollment-tokens', {}),
  flows: (limit = 100) => request('GET', `/flows?limit=${limit}`).then((list) => (list || []).map(cleanFlow)),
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
