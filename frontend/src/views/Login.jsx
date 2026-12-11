import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { ErrorMessage } from '../components/Status.jsx';
import Logo from '../components/Logo.jsx';
import Icon from '../icons.jsx';
import { copy } from '../copy.js';

const A = copy.auth;

function authError(err, isRegister, hadInvite) {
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

export default function Login({ onLoggedIn }) {
  const [initialInvite] = useState(inviteFromHash);
  const [mode, setMode] = useState(initialInvite !== null ? 'register' : 'login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [invite, setInvite] = useState(initialInvite || '');
  // null = unknown yet; false = invite-only (show the invite code field)
  const [regOpen, setRegOpen] = useState(null);
  const [show, setShow] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const isRegister = mode === 'register';
  const needsInvite = isRegister && regOpen === false;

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
      if (isRegister) await api.register(email.trim(), password, needsInvite ? invite.trim() : undefined);
      await api.login(email.trim(), password); // sets the HttpOnly session cookie
      if (!/^#\/?(home)?$/.test(window.location.hash)) window.location.hash = '#/home';
      onLoggedIn();
    } catch (err) {
      if (err.status === 403 && isRegister) setRegOpen(false);
      setError(authError(err, isRegister, needsInvite && Boolean(invite.trim())));
      setBusy(false);
    }
  }

  return (
    <main className="auth">
      <div className="auth-glow" aria-hidden="true" />
      <form className="auth-card" onSubmit={submit} noValidate>
        <div className="auth-mark">
          <Logo size={52} />
        </div>
        <h1 className="auth-title">{isRegister ? A.registerTitle : A.signInTitle}</h1>
        <p className="auth-lead">{copy.tagline}</p>
        {needsInvite && (
          <div className="callout">
            <Icon name="info" />
            <div>
              <p>{A.inviteOnly}</p>
            </div>
          </div>
        )}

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

        {needsInvite && (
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
          disabled={busy || !email || !password || (needsInvite && !invite.trim())}
        >
          {busy ? copy.common.pleaseWait : isRegister ? A.register : A.signIn}
        </button>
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
        <p className="auth-privacy">
          <Icon name="shield" size={16} />
          {A.privacy}
        </p>
      </form>
    </main>
  );
}
