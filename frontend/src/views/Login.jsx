import { useState } from 'react';
import { api, setToken } from '../api.js';
import { ErrorMessage } from '../components/Status.jsx';
import Logo from '../components/Logo.jsx';
import Icon from '../icons.jsx';
import { copy } from '../copy.js';

const A = copy.auth;

function authError(err, isRegister) {
  if (err.status === 401) return A.badCredentials;
  if (err.status === 409) return A.emailTaken;
  if (err.status === 403) return A.registrationClosed;
  if (err.status === 422 && isRegister) return A.weakPassword;
  return err.message;
}

export default function Login({ onLoggedIn }) {
  const [mode, setMode] = useState('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [show, setShow] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const isRegister = mode === 'register';

  async function submit(e) {
    e.preventDefault();
    setError('');
    if (isRegister && password.length < 8) {
      setError(A.weakPassword);
      return;
    }
    setBusy(true);
    try {
      if (isRegister) await api.register(email.trim(), password);
      const { access_token } = await api.login(email.trim(), password);
      setToken(access_token);
      if (!/^#\/?(home)?$/.test(window.location.hash)) window.location.hash = '#/home';
      onLoggedIn();
    } catch (err) {
      setError(authError(err, isRegister));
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

        <ErrorMessage message={error} />

        <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={busy || !email || !password}>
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
