import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { ErrorMessage } from '../components/Status.jsx';
import Logo from '../components/Logo.jsx';
import Icon from '../icons.jsx';
import AuthShell from '../components/AuthShell.jsx';
import { copy } from '../copy.js';

const A = copy.auth;
const A2 = copy.auth2;

function authError(err, isRegister, hadInvite) {
  if (err.detail === 'account_disabled' || err.detail === 'totp_invalid') return err.message;
  if (err.status === 401) return A.badCredentials;
  if (err.status === 409) return A.emailTaken;
  if (err.status === 403) return hadInvite ? A.inviteInvalid : A.inviteOnly;
  if (err.status === 422 && isRegister) return passwordError(err.detail);
  if (err.status === 429) return copy.errors.tooMany;
  return err.message;
}

// Password policy (docs/CONTRACT.md "Password policy"): the API answers 422 with a code.
const MIN_PASSWORD = 10;
const MAX_PASSWORD = 256;

function passwordError(detail) {
  if (detail === 'password_too_long') return A.passwordTooLong;
  if (detail === 'password_is_email') return A.passwordIsEmail;
  if (detail === 'password_too_common') return A.passwordTooCommon;
  return A.weakPassword;
}

function localPasswordProblem(password, email) {
  if (password.length < MIN_PASSWORD) return 'password_too_short';
  if (password.length > MAX_PASSWORD) return 'password_too_long';
  const p = password.trim().toLowerCase();
  const e = email.trim().toLowerCase();
  if (e && (p === e || p === e.split('@')[0])) return 'password_is_email';
  return null;
}

// #/login?error=<code> or #/login?sso=totp&pending=<id>: where the Google sign-in sends us back.
function loginParams() {
  const m = window.location.hash.match(/^#\/?login\?(.*)$/);
  return new URLSearchParams(m ? m[1] : '');
}

const GOOGLE_ERRORS = {
  google_failed: A.googleFailed,
  registration_closed: A.registrationClosed,
  account_disabled: copy.codes.account_disabled,
};

// The official multi-colour Google "G" (Google sign-in branding guidelines).
function GoogleMark() {
  return (
    <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true" focusable="false">
      <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
      <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
      <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
      <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
    </svg>
  );
}

// #/register?invite=cti_... (the link from "Invite someone") opens the sign-up form prefilled.
function inviteFromHash() {
  const m = window.location.hash.match(/^#\/?register(?:\?(.*))?$/);
  if (!m) return null;
  return new URLSearchParams(m[1] || '').get('invite') || '';
}

// Google refuses to sign people in inside an app window, so the desktop app does it in the normal
// browser and gets a one-time code back. Only this page's secret (PKCE) can use that code.
const base64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function appSecret() {
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return { verifier, challenge: base64url(new Uint8Array(hash)) };
}

export default function Login({ onLoggedIn, joinCode }) {
  const [initialInvite] = useState(inviteFromHash);
  const [sso] = useState(loginParams);
  const [pending, setPending] = useState(sso.get('sso') === 'totp' ? sso.get('pending') : null);
  const [google, setGoogle] = useState(false);
  const [secret, setSecret] = useState(null); // desktop app only
  const [inBrowser, setInBrowser] = useState(false);
  // Invite links (registration or household) usually reach someone new: start on sign-up.
  const [mode, setMode] = useState(initialInvite !== null || joinCode ? 'register' : 'login');
  const [needTotp, setNeedTotp] = useState(Boolean(pending));
  const [totp, setTotp] = useState('');
  const [recovery, setRecovery] = useState(false);
  const [registered, setRegistered] = useState(false); // show "check your inbox" before entering
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [invite, setInvite] = useState(initialInvite || '');
  // null = unknown yet; false = invite-only (show the invite code field)
  const [regOpen, setRegOpen] = useState(null);
  const [show, setShow] = useState(false);
  const [error, setError] = useState(GOOGLE_ERRORS[sso.get('error')] || '');
  const [busy, setBusy] = useState(false);
  const isRegister = mode === 'register';
  const needsInvite = isRegister && regOpen === false && !joinCode; // a household code opens sign-up

  useEffect(() => {
    // Keep the one-time pending id out of the address bar and history.
    if (sso.toString()) window.history.replaceState(null, '', '#/login');
    api
      .providers()
      .then((r) => setGoogle(Boolean(r?.google)))
      .catch(() => {});
  }, [sso]);

  useEffect(() => {
    if (window.cybertronApp) appSecret().then(setSecret, () => {}); // no https: no Google button
  }, []);

  // The app passes on what the browser handed back: 'code=…' or 'error=…'.
  useEffect(() => {
    if (!secret) return undefined;
    async function onSso(e) {
      const result = new URLSearchParams(e.detail);
      setInBrowser(false);
      if (!result.get('code')) {
        setError(GOOGLE_ERRORS[result.get('error')] || A.googleFailed);
        return;
      }
      setError('');
      setBusy(true);
      try {
        const r = await api.googleApp(result.get('code'), secret.verifier); // sets the HttpOnly session cookie
        if (r.pending) {
          setPending(r.pending);
          setNeedTotp(true);
          setBusy(false);
          return;
        }
        window.location.hash = r.next;
        onLoggedIn();
      } catch (err) {
        setError(err.detail === 'invalid_token' ? A.googleExpired : authError(err, false, false));
        setBusy(false);
      }
    }
    window.addEventListener('cybertron-sso', onSso);
    return () => window.removeEventListener('cybertron-sso', onSso);
  }, [secret, onLoggedIn]);

  const startParams = new URLSearchParams();
  if (joinCode) startParams.set('next', '#/join?code=' + joinCode);
  if (secret) startParams.set('app', secret.challenge);

  useEffect(() => {
    if (!isRegister || regOpen !== null) return;
    api
      .registration()
      .then((r) => setRegOpen(Boolean(r?.open)))
      .catch(() => setRegOpen(!initialInvite)); // unknown: show the field if a code came with the link
  }, [isRegister, regOpen, initialInvite]);

  async function submit(e) {
    e.preventDefault();
    setError('');
    const problem = isRegister ? localPasswordProblem(password, email) : null;
    if (problem) {
      setError(passwordError(problem));
      return;
    }
    setBusy(true);
    if (pending) {
      try {
        const r = await api.googleTotp(pending, totp.trim()); // sets the HttpOnly session cookie
        window.location.hash = r?.next || '#/home';
        onLoggedIn();
      } catch (err) {
        if (err.detail === 'invalid_token') {
          setPending(null);
          setNeedTotp(false);
          setError(A.googleExpired);
        } else setError(authError(err, false, false));
        setTotp('');
        setBusy(false);
      }
      return;
    }
    try {
      if (isRegister) await api.register(email.trim(), password, joinCode || (needsInvite ? invite.trim() : undefined));
      await api.login(email.trim(), password, needTotp ? totp.trim() : undefined); // sets the HttpOnly session cookie
      // Stay put until "Continue": changing the hash now would re-route #/join and lose this screen.
      if (isRegister) setRegistered(true);
      else enter();
    } catch (err) {
      if (err.detail === 'totp_required') {
        setNeedTotp(true);
        setBusy(false);
        return;
      }
      if (err.detail === 'totp_invalid') setTotp('');
      if (err.status === 403 && isRegister) setRegOpen(false);
      setError(authError(err, isRegister, needsInvite && Boolean(invite.trim())));
      setBusy(false);
    }
  }

  // Signing in from an invite link stays on #/join so the join button can show; everything else goes Home.
  function enter() {
    if ((registered || !joinCode) && !/^#\/?(home)?$/.test(window.location.hash)) window.location.hash = '#/home';
    onLoggedIn();
  }

  if (registered) {
    return (
      <AuthShell title={A2.inboxTitle} lead={A2.inboxLead(email.trim())}>
        <button type="button" className="btn btn-primary btn-block btn-lg" onClick={enter} data-autofocus>
          {copy.more.continue}
        </button>
      </AuthShell>
    );
  }

  return (
    <main className="auth">
      <div className="auth-glow" aria-hidden="true" />
      <form className="auth-card" onSubmit={submit} noValidate>
        <a href="#/" className="auth-mark" aria-label={copy.nav.homeLabel}>
          <Logo size={52} />
        </a>
        <h1 className="auth-title">{needTotp ? A2.totpTitle : joinCode ? A2.joinTitle : isRegister ? A.registerTitle : A.signInTitle}</h1>
        <p className="auth-lead">{needTotp ? A2.totpLead : joinCode ? A2.joinNote : copy.tagline}</p>
        {needsInvite && (
          <div className="callout">
            <Icon name="info" />
            <div>
              <p>{A.inviteOnly}</p>
            </div>
          </div>
        )}

        {needTotp ? (
          <>
            <label className="field">
              <span className="field-label">{recovery ? A2.recoveryLabel : A2.totpLabel}</span>
              <input
                type="text"
                inputMode={recovery ? 'text' : 'numeric'}
                autoComplete="one-time-code"
                autoCapitalize="off"
                spellCheck={false}
                autoFocus
                required
                value={totp}
                onChange={(e) => setTotp(e.target.value)}
                aria-describedby={recovery ? 'totp-hint' : undefined}
              />
              {recovery && (
                <span id="totp-hint" className="field-hint">
                  {A2.recoveryHint}
                </span>
              )}
            </label>
            <button
              type="button"
              className="btn btn-link"
              onClick={() => {
                setRecovery((r) => !r);
                setTotp('');
              }}
            >
              {recovery ? A2.useApp : A2.useRecovery}
            </button>
          </>
        ) : (
          <>
        <label className="field">
          <span className="field-label">{A.email}</span>
          <input
            type="email"
            autoComplete="email"
            inputMode="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </label>
        <label className="field">
          <span className="field-label">{A.password}</span>
          <span className="input-with-btn">
            <input
              type={show ? 'text' : 'password'}
              autoComplete={isRegister ? 'new-password' : 'current-password'}
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              aria-describedby={isRegister ? 'pw-hint' : undefined}
            />
            <button
              type="button"
              className="icon-btn"
              onClick={() => setShow((s) => !s)}
              aria-label={show ? A.hidePassword : A.showPassword}
              aria-pressed={show}
            >
              <Icon name={show ? 'eye-off' : 'eye'} />
            </button>
          </span>
          {isRegister && (
            <span id="pw-hint" className="field-hint">
              {A.passwordHint}
            </span>
          )}
        </label>

          </>
        )}

        {needsInvite && !needTotp && (
          <label className="field">
            <span className="field-label">{A.inviteCode}</span>
            <input
              type="text"
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              required
              value={invite}
              onChange={(e) => setInvite(e.target.value)}
              aria-describedby="invite-hint"
            />
            <span id="invite-hint" className="field-hint">
              {A.inviteCodeHint}
            </span>
          </label>
        )}

        <ErrorMessage message={error} />

        <button
          type="submit"
          className="btn btn-primary btn-block btn-lg"
          disabled={busy || (!pending && (!email || !password)) || (needTotp && !totp.trim()) || (needsInvite && !invite.trim())}
        >
          {busy ? copy.common.pleaseWait : isRegister ? A.register : A.signIn}
        </button>
        {google && !needTotp && (!window.cybertronApp || secret) && (
          <>
            <p className="auth-or">{A.or}</p>
            <a
              className="btn btn-secondary btn-block btn-lg"
              href={'/api/v1/auth/google/start?' + startParams}
              {...(secret && { target: '_blank', rel: 'noreferrer', onClick: () => setInBrowser(true) })}
            >
              <GoogleMark />
              {A.google}
            </a>
            {inBrowser && <p className="muted small" role="status">{A.googleInApp}</p>}
          </>
        )}
        {!needTotp && (
          <button
            type="button"
            className="btn btn-link"
            onClick={() => {
              setMode(isRegister ? 'login' : 'register');
              setError('');
            }}
          >
            {isRegister ? A.toSignIn : A.toRegister}
          </button>
        )}
        {mode === 'login' && !needTotp && (
          <a href="#/forgot-password" className="btn btn-link">
            {A2.forgot}
          </a>
        )}
        <p className="auth-privacy">
          <span>
            {A.legalA}<a href="#/terms">{A.legalTerms}</a>{A.legalB}<a href="#/privacy">{A.legalPrivacy}</a>{A.legalC}
          </span>
        </p>
        <p className="auth-privacy">
          <Icon name="shield" size={16} />
          {A.privacy}
        </p>
      </form>
    </main>
  );
}
