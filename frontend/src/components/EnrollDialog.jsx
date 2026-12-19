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

function guessOs() {
  const ua = typeof navigator === 'undefined' ? '' : navigator.userAgent;
  if (/Windows/i.test(ua)) return 'windows';
  if (/Macintosh|Mac OS X/i.test(ua)) return 'macos';
  return 'linux';
}

// Friendly 3-step "Add a device" guide. Creates a single-use enrollment token on open.
export default function EnrollDialog({ onClose }) {
  const [enroll, setEnroll] = useState(null);
  const [error, setError] = useState('');
  const [os, setOs] = useState(guessOs);
  // Older consoles only return the Linux/macOS command.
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
        {OSES.map((k) => (
          <button key={k} type="button" aria-pressed={os === k} onClick={() => setOs(k)}>
            {E.os[k]}
          </button>
        ))}
      </div>
      <ol className="steps">
        <li className="step">
          <span className="step-num" aria-hidden="true">1</span>
          <div>
            <h3>{E.step1Title[os]}</h3>
            <p className="muted">{E.step1Text[os]}</p>
          </div>
        </li>
        <li className="step">
          <span className="step-num" aria-hidden="true">2</span>
          <div className="step-main">
            <h3>{E.step2Title}</h3>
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
              </>
            )}
          </div>
        </li>
        <li className="step">
          <span className="step-num" aria-hidden="true">3</span>
          <div>
            <h3>{E.step3Title}</h3>
            <p className="muted">{E.step3Text}</p>
          </div>
        </li>
      </ol>
      <div className="callout">
        <Icon name="info" />
        <div>
          <p>{E.worksOn}</p>
          {enroll?.expires_at && (
            <p className="muted small" title={formatTime(enroll.expires_at)}>
              {E.expires(relativeFuture(enroll.expires_at))}
            </p>
          )}
        </div>
      </div>
    </Modal>
  );
}
