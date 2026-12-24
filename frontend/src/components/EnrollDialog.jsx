import { useCallback, useEffect, useState } from 'react';
import Modal from './Modal.jsx';
import CopyButton from './CopyButton.jsx';
import { ErrorMessage } from './Status.jsx';
import Icon from '../icons.jsx';
import { api } from '../api.js';
import { copy } from '../copy.js';
import { formatTime, relativeFuture } from '../format.js';

const E = copy.devices.enroll;
const OSES = ['linux', 'macos', 'windows'];
// Set by the Mac and Windows apps (desktop/): { platform, protected, install(token) }.
const desktop = window.cybertronApp;

function guessOs() {
  const ua = typeof navigator === 'undefined' ? '' : navigator.userAgent;
  if (/Windows/i.test(ua)) return 'windows';
  if (/Macintosh|Mac OS X/i.test(ua)) return 'macos';
  return 'linux';
}

// Inside the app: one button that installs protection on the computer it runs on.
function ProtectThis({ token, onRetry }) {
  const [state, setState] = useState(desktop.protected ? 'already' : 'idle');

  useEffect(() => {
    const done = (e) => {
      desktop.protected = e.detail === 'ok';
      setState(e.detail);
      if (e.detail === 'failed') onRetry(); // the one-time token may be spent
    };
    window.addEventListener('cybertron-install', done);
    return () => window.removeEventListener('cybertron-install', done);
  }, [onRetry]);

  const finished = state === 'ok' || state === 'already';
  return (
    <div className="stack">
      {!finished && <p>{E.app.lead}</p>}
      <p role="status">
        {state === 'working' ? E.app.workingHint : E.app[state]}
      </p>
      {finished ? (
        <p className="muted small">{E.app.elsewhere}</p>
      ) : (
        <div className="row">
          <button
            type="button"
            className="btn btn-primary btn-lg"
            disabled={!token || state === 'working'}
            onClick={() => {
              setState('working');
              desktop.install(token);
            }}
          >
            <Icon name="shield" />
            {state === 'working' ? E.app.working : E.app.protect}
          </button>
        </div>
      )}
    </div>
  );
}

function Step({ n, title, children }) {
  return (
    <li className="step">
      <span className="step-num" aria-hidden="true">{n}</span>
      <div className="step-main">
        <h3>{title}</h3>
        {children}
      </div>
    </li>
  );
}

// Friendly 3-step "Add a device" guide. Creates a single-use enrollment token on open.
export default function EnrollDialog({ onClose }) {
  const [enroll, setEnroll] = useState(null);
  const [error, setError] = useState('');
  const [os, setOs] = useState(desktop ? 'this' : guessOs);
  const [showCommand, setShowCommand] = useState(false);
  // Older consoles only return the Linux/macOS command.
  const appUrl = !desktop && enroll?.app_downloads?.[os];
  const command = enroll && (enroll.install_commands?.[os] || enroll.install_command);

  const create = useCallback(async () => {
    setError('');
    try {
      setEnroll(await api.createEnrollmentToken());
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => {
    create();
  }, [create]);

  return (
    <Modal
      title={E.title}
      icon="plus"
      onClose={onClose}
      size="lg"
      footer={
        <button type="button" className="btn btn-quiet" onClick={onClose}>
          {E.done}
        </button>
      }
    >
      <p className="modal-lead">{E.lead}</p>
      <div className="segmented" role="group" aria-label={E.osLabel}>
        {desktop && (
          <button type="button" aria-pressed={os === 'this'} onClick={() => setOs('this')}>
            {E.thisComputer}
          </button>
        )}
        {OSES.map((k) => (
          <button key={k} type="button" aria-pressed={os === k} onClick={() => setOs(k)}>
            {E.os[k]}
          </button>
        ))}
      </div>
      {os === 'this' && (
        <>
          <ErrorMessage message={error} onRetry={create} />
          <ProtectThis token={enroll?.token} onRetry={create} />
        </>
      )}
      {os !== 'this' && appUrl && (
        <>
          <ol className="steps">
            <Step n={1} title={E.download.step1}>
              <div className="row">
                <a className="btn btn-primary" href={appUrl}>
                  <Icon name="download" />
                  {E.download.button[os]}
                </a>
              </div>
            </Step>
            <Step n={2} title={E.download.step2}>
              <p className="muted">{E.download.step2Text[os]}</p>
            </Step>
            <Step n={3} title={E.download.step3}>
              <p className="muted">{E.download.step3Text}</p>
            </Step>
          </ol>
          <button type="button" className="disclosure" aria-expanded={showCommand} onClick={() => setShowCommand((v) => !v)}>
            <Icon name="chevron-right" size={16} className="disclosure-chevron" />
            {E.download.useCommand}
          </button>
        </>
      )}
      {os !== 'this' && (!appUrl || showCommand) && (
        <ol className="steps">
          <Step n={1} title={E.step1Title[os]}>
            <p className="muted">{E.step1Text[os]}</p>
          </Step>
          <Step n={2} title={E.step2Title}>
            <ErrorMessage message={error} onRetry={create} />
            {!error && !enroll && (
              <div className="codebox codebox-loading" aria-busy="true">
                {E.preparing}
              </div>
            )}
            {enroll && (
              <>
                <pre id="install-cmd" className="codebox" tabIndex={0}>
                  {command}
                </pre>
                <div className="row">
                  <CopyButton text={command} targetId="install-cmd" label={E.copyCommand} />
                </div>
                <p className="muted small">{E.step2Text[os]}</p>
                {enroll.expires_at && (
                  <p className="muted small" title={formatTime(enroll.expires_at)}>
                    {E.expires(relativeFuture(enroll.expires_at))}
                  </p>
                )}
              </>
            )}
          </Step>
          <Step n={3} title={E.step3Title}>
            <p className="muted">{E.step3Text}</p>
          </Step>
        </ol>
      )}
      <div className="callout">
        <Icon name="info" />
        <div>
          <p>{E.worksOn}</p>
          <p className="muted small">
            {E.collects} <a href="#/privacy" onClick={onClose}>{E.collectsLink}</a>
          </p>
        </div>
      </div>
    </Modal>
  );
}
