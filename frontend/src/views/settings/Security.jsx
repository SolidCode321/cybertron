import { useState } from 'react';
import qrcode from 'qrcode-generator';
import { api, logoutAll } from '../../api.js';
import { useData } from '../../data.jsx';
import CopyButton from '../../components/CopyButton.jsx';
import { ErrorMessage, SuccessMessage } from '../../components/Status.jsx';
import Icon from '../../icons.jsx';
import { download, useAction } from './useAction.js';
import { copy } from '../../copy.js';

const S = copy.settings.security;

// QR code of the otpauth:// link, drawn as one SVG path (black on white in both themes so phones can scan it).
function Qr({ text }) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) d += `M${c} ${r}h1v1h-1z`;
  return (
    <svg className="qr" viewBox={`-3 -3 ${n + 6} ${n + 6}`} role="img" aria-label={S.twoQrLabel} shapeRendering="crispEdges">
      <rect x="-3" y="-3" width={n + 6} height={n + 6} fill="#fff" />
      <path d={d} fill="#000" />
    </svg>
  );
}

function ChangePassword() {
  const [cur, setCur] = useState('');
  const [next, setNext] = useState('');
  const [st, run] = useAction();
  return (
    <form
      className="card settings-card stack"
      onSubmit={async (e) => {
        e.preventDefault();
        if (await run(() => api.changePassword(cur, next), S.passwordDone)) {
          setCur('');
          setNext('');
        }
      }}
    >
      <h2>{S.passwordTitle}</h2>
      <label className="field">
        <span className="field-label">{copy.more.currentPassword}</span>
        <input type="password" autoComplete="current-password" required value={cur} onChange={(e) => setCur(e.target.value)} />
      </label>
      <label className="field">
        <span className="field-label">{copy.more.newPassword}</span>
        <input type="password" autoComplete="new-password" required value={next} onChange={(e) => setNext(e.target.value)} aria-describedby="np-hint" />
        <span id="np-hint" className="field-hint">
          {copy.auth.passwordHint}
        </span>
      </label>
      <ErrorMessage message={st.error} />
      <SuccessMessage message={st.ok} />
      <div className="row">
        <button type="submit" className="btn btn-primary" disabled={st.busy || !cur || next.length < 10}>
          {st.busy ? copy.common.pleaseWait : S.passwordSave}
        </button>
      </div>
    </form>
  );
}

function RecoveryCodes({ codes, onDone }) {
  const text = codes.join('\n');
  return (
    <div className="stack">
      <h3>{S.recoveryTitle}</h3>
      <p className="muted">{S.recoveryLead}</p>
      <pre id="recovery-codes" className="codebox mono" tabIndex={0}>
        {text}
      </pre>
      <div className="row">
        <CopyButton text={text} targetId="recovery-codes" label={S.recoveryCopy} className="btn btn-secondary" />
        <button type="button" className="btn btn-secondary" onClick={() => download(S.recoveryFile, text)}>
          <Icon name="download" />
          {S.recoveryDownload}
        </button>
        <button type="button" className="btn btn-primary" onClick={onDone}>
          {S.recoveryDone}
        </button>
      </div>
    </div>
  );
}

function TwoFactor() {
  const { me } = useData();
  const on = Boolean(me.data?.totp_enabled);
  const [setup, setSetup] = useState(null); // {secret, otpauth_url}
  const [codes, setCodes] = useState(null);
  const [code, setCode] = useState('');
  const [password, setPassword] = useState('');
  const [disabling, setDisabling] = useState(false);
  const [st, run] = useAction();

  if (codes) return <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />;

  return (
    <div className="stack">
      <p className={on ? 'tone-ok' : 'muted'}>{on ? S.twoOn : S.twoOff}</p>
      {!on && !setup && (
        <>
          <p className="muted">{S.twoLead}</p>
          <div className="row">
            <button type="button" className="btn btn-primary" disabled={st.busy} onClick={async () => { const r = await run(api.twoFaSetup, ''); if (r && r !== true) setSetup(r); }}>
              {S.twoStart}
            </button>
          </div>
        </>
      )}
      {!on && setup && (
        <form
          className="stack"
          onSubmit={async (e) => {
            e.preventDefault();
            const r = await run(() => api.twoFaEnable(code.trim()), '');
            if (r?.recovery_codes) {
              setCodes(r.recovery_codes);
              setSetup(null);
              setCode('');
              me.reload();
            }
          }}
        >
          <p>{S.twoStep1}</p>
          {/^otpauth:\/\//.test(setup.otpauth_url) && <Qr text={setup.otpauth_url} />}
          <div className="field">
            <span className="field-label">{S.twoSecret}</span>
            <pre id="totp-secret" className="codebox mono" tabIndex={0}>
              {(setup.secret.match(/.{1,4}/g) || []).join(' ')}
            </pre>
          </div>
          <div className="row">
            <CopyButton text={setup.secret} targetId="totp-secret" className="btn btn-secondary" />
            {/^otpauth:\/\//.test(setup.otpauth_url) && (
              <a className="btn btn-secondary" href={setup.otpauth_url}>
                {S.twoOpen}
              </a>
            )}
          </div>
          <label className="field">
            <span className="field-label">{S.twoStep2}</span>
            <input type="text" inputMode="numeric" autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} />
          </label>
          <ErrorMessage message={st.error} />
          <div className="row">
            <button type="submit" className="btn btn-primary" disabled={st.busy || !code.trim()}>
              {S.twoConfirm}
            </button>
            <button type="button" className="btn btn-quiet" onClick={() => setSetup(null)}>
              {copy.common.cancel}
            </button>
          </div>
        </form>
      )}
      {on && !disabling && (
        <div className="row">
          <button type="button" className="btn btn-secondary" onClick={() => setDisabling(true)}>
            {S.twoDisableTitle}
          </button>
        </div>
      )}
      {on && disabling && (
        <form
          className="stack"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await run(() => api.twoFaDisable(password, code.trim()), '')) {
              setDisabling(false);
              setPassword('');
              setCode('');
              me.reload();
            }
          }}
        >
          <p className="muted">{S.twoDisableLead}</p>
          <label className="field">
            <span className="field-label">{copy.more.currentPassword}</span>
            <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          </label>
          <label className="field">
            <span className="field-label">{copy.more.code}</span>
            <input type="text" autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} />
          </label>
          <ErrorMessage message={st.error} />
          <div className="row">
            <button type="submit" className="btn btn-danger" disabled={st.busy || !password || !code.trim()}>
              {S.twoDisableConfirm}
            </button>
            <button type="button" className="btn btn-quiet" onClick={() => setDisabling(false)}>
              {copy.common.cancel}
            </button>
          </div>
        </form>
      )}
    </div>
  );
}

export default function Security() {
  const { me } = useData();
  return (
    <>
      <ChangePassword />
      {me.data?.google_linked && (
        <section className="card settings-card stack">
          <h2>{S.googleTitle}</h2>
          <p className="tone-ok">{S.googleOn}</p>
        </section>
      )}
      <section className="card settings-card stack" aria-labelledby="twofa-h">
        <h2 id="twofa-h">{S.twoTitle}</h2>
        <TwoFactor />
      </section>
      <section className="card settings-card stack">
        <h2>{S.sessionsTitle}</h2>
        <p className="muted">{S.sessionsLead}</p>
        <div className="row">
          <button type="button" className="btn btn-secondary" onClick={logoutAll}>
            <Icon name="log-out" />
            {S.signOutAll}
          </button>
        </div>
      </section>
    </>
  );
}
