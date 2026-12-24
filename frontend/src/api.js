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
const NO_AUTO_LOGOUT = new Set(['/auth/login', '/auth/register', '/auth/me', '/auth/google/totp', '/auth/google/app']);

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
    const detail = typeof data?.detail === 'string' ? data.detail : undefined;
    throw new ApiError(copy.codes[detail] || plainMessage(res.status), res.status, data?.detail);
  }
  return data;
}

export const api = {
  register: (email, password, inviteCode) =>
    request('POST', '/auth/register', inviteCode ? { email, password, invite_code: inviteCode } : { email, password }),
  // The response also carries access_token (for scripts); the dashboard relies on the cookie.
  login: (email, password, totp) =>
    request('POST', '/auth/login', totp ? { email, password, totp } : { email, password }).then(() => null),
  me: () => request('GET', '/auth/me'),
  registration: () => request('GET', '/auth/registration'),
  providers: () => request('GET', '/auth/providers'),
  // Desktop app: trade the one-time code from the browser for a session; returns {next, pending}.
  googleApp: (code, verifier) => request('POST', '/auth/google/app', { code, verifier }),
  // Second step of a Google sign-in when two-step sign-in is on; returns {next} (a hash route).
  googleTotp: (pending, totp) => request('POST', '/auth/google/totp', { pending, totp }),
  deleteAccount: (password) => request('DELETE', '/auth/me', { password }),
  stats: () => request('GET', '/stats'),
  // Device-supplied strings are cleaned before any view sees them (CT2-02).
  agents: () => request('GET', '/agents').then((list) => (list || []).map(cleanAgent)),
  revokeAgent: (id) => request('DELETE', `/agents/${encodeURIComponent(id)}`),
  eraseAgent: (id) => request('DELETE', `/agents/${encodeURIComponent(id)}?erase=true`),
  privacyInfo: () => request('GET', '/privacy-info'),
  createEnrollmentToken: () => request('POST', '/agents/enrollment-tokens', {}),
  flows: (limit = 100) => request('GET', `/flows?limit=${limit}`).then((list) => (list || []).map(cleanFlow)),
  alerts: (limit = 100) => request('GET', `/alerts?limit=${limit}`),
  setAlertStatus: (id, status) => request('PATCH', `/alerts/${encodeURIComponent(id)}`, { status }),
  markAlertNormal: (id) => request('POST', `/alerts/${encodeURIComponent(id)}/mark-normal`),
  processes: (agentId, limit = 50) => request('GET', `/agents/${encodeURIComponent(agentId)}/processes?limit=${limit}`),
  websites: (agentId, limit = 50) => request('GET', `/agents/${encodeURIComponent(agentId)}/websites?limit=${limit}`),
  // Feedback loop (Phase 1b + 1c-a): {action: deny|allow, field?, scope?: device|all}
  promoteAlert: (id, body) => request('POST', `/alerts/${encodeURIComponent(id)}/promote`, body),
  // Phase 4: automated analyst. Older consoles 404 -> no incidents.
  incidents: () => request('GET', '/incidents?limit=200').catch((e) => (e.status === 404 ? [] : Promise.reject(e))),
  incident: (id) => request('GET', `/incidents/${encodeURIComponent(id)}`),
  setIncidentStatus: (id, status) => request('POST', `/incidents/${encodeURIComponent(id)}/status`, { status }),
  runAction: (id, action_id) => request('POST', `/incidents/${encodeURIComponent(id)}/actions`, { action_id }),
  undoAction: (id) => request('POST', `/actions/${encodeURIComponent(id)}/undo`),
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
  // Phase 2 (docs/CONTRACT.md "Phase 2 — SaaS")
  verifyEmail: (token) => request('POST', '/auth/verify-email', { token }),
  resendVerification: () => request('POST', '/auth/verify-email/resend'),
  passwordReset: (email) => request('POST', '/auth/password-reset', { email }),
  passwordResetConfirm: (token, password) => request('POST', '/auth/password-reset/confirm', { token, password }),
  changePassword: (current_password, new_password) => request('POST', '/auth/password', { current_password, new_password }),
  changeEmail: (new_email, current_password) => request('POST', '/auth/email', { new_email, current_password }),
  setDisplayName: (display_name) => request('PATCH', '/auth/me', { display_name }),
  twoFaSetup: () => request('POST', '/auth/2fa/setup'),
  twoFaEnable: (code) => request('POST', '/auth/2fa/enable', { code }),
  twoFaDisable: (password, code) => request('POST', '/auth/2fa/disable', { password, code }),
  household: () => request('GET', '/household'),
  invites: () => request('GET', '/household/invites'),
  inviteMember: (email, role) => request('POST', '/household/invites', { email, role }),
  cancelInvite: (id) => request('DELETE', `/household/invites/${encodeURIComponent(id)}`),
  joinHousehold: (code) => request('POST', '/household/join', { code }),
  setMemberRole: (id, role) => request('PATCH', `/household/members/${encodeURIComponent(id)}`, { role }),
  removeMember: (id) => request('DELETE', `/household/members/${encodeURIComponent(id)}`),
  usage: () => request('GET', '/usage'),
  plans: () => request('GET', '/plans'),
  // Older consoles have no notification settings yet (404): the page says so instead of erroring.
  notifications: () => request('GET', '/notifications').catch((e) => (e.status === 404 ? { unavailable: true } : Promise.reject(e))),
  setNotifications: (body) => request('PUT', '/notifications', body),
  webhook: () => request('GET', '/notifications/webhook'),
  setWebhook: (url) => request('PUT', '/notifications/webhook', { url }),
  deleteWebhook: () => request('DELETE', '/notifications/webhook'),
  testWebhook: () => request('POST', '/notifications/webhook/test'),
  audit: (before) => request('GET', `/audit?limit=50${before ? `&before=${encodeURIComponent(before)}` : ''}`),
  renameAgent: (id, name) => request('PATCH', `/agents/${encodeURIComponent(id)}`, { name }),
  exportData: () => request('GET', '/account/export'),
  adminHouseholds: (q) => request('GET', `/admin/households?q=${encodeURIComponent(q || '')}`),
  adminPatch: (id, body) => request('PATCH', `/admin/households/${encodeURIComponent(id)}`, body),
};
