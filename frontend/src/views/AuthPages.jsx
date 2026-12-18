import { useEffect, useState } from 'react';
import { api, logout } from '../api.js';
import AuthShell from '../components/AuthShell.jsx';
import { ErrorMessage } from '../components/Status.jsx';
import Login from './Login.jsx';
import { copy } from '../copy.js';

const A = copy.auth;
const A2 = copy.auth2;

/** Query string of the current hash route, e.g. "#/join?code=x" -> URLSearchParams. */
function hashParams() {
  return new URLSearchParams(window.location.hash.split('?')[1] || '');
}

export function ForgotPassword() {
  const [email, setEmail] = useState('');
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState('');

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api.passwordReset(email.trim());
      setDone(true);
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  if (done) {
    return (
      <AuthShell title={A2.forgotDoneTitle} lead={A2.forgotDone}>
        <a href="#/login" className="btn btn-primary btn-block btn-lg">
          {A2.backToSignIn}
        </a>
      </AuthShell>
    );
  }
  return (
    <AuthShell title={A2.forgotTitle} lead={A2.forgotLead}>
      <form className="stack" onSubmit={submit} noValidate>
        <label className="field">
          <span className="field-label">{A.email}</span>
          <input type="email" autoComplete="email" inputMode="email" required autoFocus value={email} onChange={(e) => setEmail(e.target.value)} />
        </label>
        <ErrorMessage message={error} />
        <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={busy || !email}>
          {busy ? copy.common.pleaseWait : A2.forgotSend}
        </button>
        <a href="#/login" className="btn btn-link">
          {A2.backToSignIn}
        </a>
      </form>
    </AuthShell>
  );
}

const PASSWORD_ERRORS = {
  password_too_long: A.passwordTooLong,
  password_is_email: A.passwordIsEmail,
  password_too_common: A.passwordTooCommon,
};

export function ResetPassword() {
  const token = hashParams().get('token') || '';
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState('');

  async function submit(e) {
    e.preventDefault();
    if (password.length < 10) return setError(A.weakPassword);
    setBusy(true);
    setError('');
    try {
      await api.passwordResetConfirm(token, password);
      setDone(true);
    } catch (err) {
      setError(err.status === 422 ? PASSWORD_ERRORS[err.detail] || A.weakPassword : err.message);
      setBusy(false);
    }
  }

  if (done || !token) {
    return (
      <AuthShell title={done ? A2.resetTitle : A2.forgotTitle} lead={done ? A2.resetDone : copy.codes.invalid_token}>
        <a href={done ? '#/login' : '#/forgot-password'} className="btn btn-primary btn-block btn-lg">
          {done ? A.signIn : A2.forgotSend}
        </a>
      </AuthShell>
    );
  }
  return (
    <AuthShell title={A2.resetTitle} lead={A2.resetLead}>
      <form className="stack" onSubmit={submit} noValidate>
        <label className="field">
          <span className="field-label">{copy.more.newPassword}</span>
          <input type="password" autoComplete="new-password" required autoFocus value={password} onChange={(e) => setPassword(e.target.value)} aria-describedby="pw-hint" />
          <span id="pw-hint" className="field-hint">
            {A.passwordHint}
          </span>
        </label>
        <ErrorMessage message={error} />
        <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={busy || !password}>
          {busy ? copy.common.pleaseWait : A2.resetSave}
        </button>
      </form>
    </AuthShell>
  );
}

export function VerifyEmail({ authed }) {
  const token = hashParams().get('token') || '';
  const [state, setState] = useState(token ? 'working' : 'fail'); // working | ok | fail
  useEffect(() => {
    if (!token) return undefined;
    let alive = true;
    api
      .verifyEmail(token)
      .then(() => alive && setState('ok'))
      .catch(() => alive && setState('fail'));
    return () => {
      alive = false;
    };
  }, [token]);

  return (
    <AuthShell
      title={state === 'ok' ? A2.verifyDone : A2.verifyTitle}
      lead={state === 'fail' ? A2.verifyFail : state === 'working' ? copy.common.loading : undefined}
    >
      {state !== 'working' && (
        <a href={authed ? '#/home' : '#/login'} className="btn btn-primary btn-block btn-lg" onClick={() => authed && window.location.reload()}>
          {authed ? A2.goHome : A.signIn}
        </a>
      )}
    </AuthShell>
  );
}

export function JoinHousehold({ authed, onLoggedIn }) {
  const code = hashParams().get('code') || '';
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState('');
  const [email, setEmail] = useState('');
  useEffect(() => {
    if (authed) api.me().then((m) => setEmail(m?.email || ''), () => {});
  }, [authed]);

  if (!code) {
    return (
      <AuthShell title={A2.joinTitle} lead={A2.joinMissing}>
        <a href={authed ? '#/home' : '#/login'} className="btn btn-primary btn-block btn-lg">
          {authed ? A2.goHome : A.signIn}
        </a>
      </AuthShell>
    );
  }
  // Signed out: the normal sign-in / sign-up card, which carries the code (sign-up joins in one step).
  if (!authed) return <Login onLoggedIn={onLoggedIn} joinCode={code} />;

  async function join() {
    setBusy(true);
    setError('');
    try {
      await api.joinHousehold(code);
      setDone(true);
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  if (done) {
    return (
      <AuthShell title={A2.joinDoneTitle} lead={A2.joinDone}>
        <a href="#/home" className="btn btn-primary btn-block btn-lg" onClick={() => window.location.reload()}>
          {A2.goHome}
        </a>
      </AuthShell>
    );
  }
  return (
    <AuthShell title={A2.joinTitle} lead={A2.joinLead}>
      <ErrorMessage message={error} />
      <button type="button" className="btn btn-primary btn-block btn-lg" onClick={join} disabled={busy}>
        {busy ? copy.common.pleaseWait : A2.joinButton}
      </button>
      {email && (
        <p className="auth-lead small">
          <span className="untrusted">{A2.joinNotYou(email)}</span>{' '}
          <button type="button" className="btn btn-link" onClick={logout}>
            {A2.signOut}
          </button>
        </p>
      )}
    </AuthShell>
  );
}
