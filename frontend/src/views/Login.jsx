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

// #/register?invite=cti_... (the link from "Invite someone") opens the sign-up form prefilled.
function inviteFromHash() {
  const m = window.location.hash.match(/^#\/?register(?:\?(.*))?$/);
  if (!m) return null;
  return new URLSearchParams(m[1] || '').get('invite') || '';
}

export default function Login({ onLoggedIn, joinCode }) {
  const [initialInvite] = useState(inviteFromHash);
  // Invite links (registration or household) usually reach someone new: start on sign-up.
  const [mode, setMode] = useState(initialInvite !== null || joinCode ? 'register' : 'login');
  const [needTotp, setNeedTotp] = useState(false);
  const [totp, setTotp] = useState('');
  const [recovery, setRecovery] = useState(false);
  const [registered, setRegistered] = useState(false); // show "check your inbox" before entering
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [invite, setInvite] = useState(initialInvite || '');
  // null = unknown yet; false = invite-only (show the invite code field)
  const [regOpen, setRegOpen] = useState(null);
  const [show, setShow] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const isRegister = mode === 'register';
  const needsInvite = isRegister && regOpen === false && !joinCode; // a household code opens sign-up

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
          disabled={busy || !email || !password || (needTotp && !totp.trim()) || (needsInvite && !invite.trim())}
        >
          {busy ? copy.common.pleaseWait : isRegister ? A.register : A.signIn}
        </button>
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
          <Icon name="shield" size={16} />
          {A.privacy}
        </p>
      </form>
    </main>
  );
}
