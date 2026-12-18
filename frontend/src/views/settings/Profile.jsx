import { useEffect, useState } from 'react';
import { api } from '../../api.js';
import { useData } from '../../data.jsx';
import { ErrorMessage, SuccessMessage } from '../../components/Status.jsx';
import { useAction } from './useAction.js';
import { copy } from '../../copy.js';

const P = copy.settings.profile;

export default function Profile() {
  const { me } = useData();
  const user = me.data;
  const [name, setName] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [password, setPassword] = useState('');
  const [nameState, runName] = useAction();
  const [mailState, runMail] = useAction();
  useEffect(() => setName(user?.display_name || ''), [user?.display_name]);

  return (
    <>
      <form
        className="card settings-card stack"
        onSubmit={async (e) => {
          e.preventDefault();
          if (await runName(() => api.setDisplayName(name.trim()))) me.reload();
        }}
      >
        <h2>{P.title}</h2>
        <label className="field">
          <span className="field-label">{P.nameLabel}</span>
          <input type="text" maxLength={80} autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} aria-describedby="name-hint" />
          <span id="name-hint" className="field-hint">
            {P.nameHint}
          </span>
        </label>
        <ErrorMessage message={nameState.error} />
        <SuccessMessage message={nameState.ok} />
        <div className="row">
          <button type="submit" className="btn btn-primary" disabled={nameState.busy}>
            {nameState.busy ? copy.more.saving : P.saveName}
          </button>
        </div>
      </form>

      <form
        className="card settings-card stack"
        onSubmit={async (e) => {
          e.preventDefault();
          if (await runMail(() => api.changeEmail(newEmail.trim(), password), P.emailSent)) {
            setNewEmail('');
            setPassword('');
          }
        }}
      >
        <h2>{P.emailTitle}</h2>
        <p>
          {P.emailNow} <strong className="untrusted">{user?.email || '…'}</strong>
          {user && (
            <span className={`small tone-${user.email_verified ? 'ok' : 'warn'}`}> · {user.email_verified ? P.verified : P.notVerified}</span>
          )}
        </p>
        <label className="field">
          <span className="field-label">{P.newEmail}</span>
          <input type="email" autoComplete="email" inputMode="email" required value={newEmail} onChange={(e) => setNewEmail(e.target.value)} />
        </label>
        <label className="field">
          <span className="field-label">{copy.more.currentPassword}</span>
          <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <ErrorMessage message={mailState.error} />
        <SuccessMessage message={mailState.ok} />
        <div className="row">
          <button type="submit" className="btn btn-secondary" disabled={mailState.busy || !newEmail || !password}>
            {mailState.busy ? copy.common.pleaseWait : P.changeEmail}
          </button>
        </div>
      </form>
    </>
  );
}
