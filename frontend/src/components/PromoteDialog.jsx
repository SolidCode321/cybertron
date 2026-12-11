import { useId, useState } from 'react';
import Modal from './Modal.jsx';
import { ErrorMessage } from './Status.jsx';
import Icon from '../icons.jsx';
import { api } from '../api.js';
import { copy } from '../copy.js';

const P = copy.promote;

function whoLabel(side) {
  if (side.kind === 'own') return P.whoOwn(side.name);
  if (side.kind === 'server') return P.whoServer(side.ip);
  if (side.kind === 'lan') return P.whoLan(side.ip);
  return P.whoOutside(side.ip);
}

// Short form used inside the result sentence.
function whoShort(side) {
  if (side.kind === 'own') return side.name;
  if (side.kind === 'server') return `${copy.people.server} (${side.ip})`;
  return side.ip;
}

/**
 * "Always warn me" (deny) / "This is fine" (allow) on a warning.
 * Asks *who* (src_ip vs dst_ip — the non-user side by default) and *where* (all devices vs
 * this device; default all for warn, device for trust), explains the result in one sentence,
 * and asks for an extra confirmation before warning about the user's own device or server.
 * "This is fine" says plainly that only this one address stops being warned about and that
 * CyberTron keeps checking it quietly (round 3, CT3-01: allow rules suppress warnings only).
 */
export default function PromoteDialog({ alert, info, action, onClose, onDone }) {
  const warn = action === 'deny';
  const groupId = useId();
  const options = [
    { field: 'dst_ip', side: info.dst },
    { field: 'src_ip', side: info.src },
  ].filter((o) => o.side.ip);

  // Default: the side that is NOT the user's own device; else an outside side; else dst.
  const pick =
    options.find((o) => o.side.kind === 'outside') ||
    options.find((o) => o.side.kind === 'lan' || o.side.kind === 'unknown') ||
    options.find((o) => o.side.kind !== 'own') ||
    options[0];
  const [field, setField] = useState(pick?.field || 'dst_ip');
  const [scope, setScope] = useState(warn ? 'all' : 'device');
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null); // 'done' | 'exists'

  const chosen = options.find((o) => o.field === field);
  const risky = warn && chosen && (chosen.side.kind === 'own' || chosen.side.kind === 'server');
  const deviceName = info.device;

  let sentence = '';
  if (chosen) {
    const who = whoShort(chosen.side);
    if (warn) sentence = scope === 'all' ? P.resultWarnAll(who) : P.resultWarnOne(who, deviceName);
    else sentence = scope === 'all' ? P.resultTrustAll(who) : P.resultTrustOne(who, deviceName);
  }

  async function confirm() {
    setBusy(true);
    setError('');
    try {
      await api.promoteAlert(alert.id, { action, field, scope });
      setResult('done');
      onDone();
    } catch (e) {
      if (e.status === 409) setResult('exists');
      else if (e.status === 422) setError(e.detail === 'rule_too_broad' ? P.tooBroad : P.invalid);
      else setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  if (result) {
    return (
      <Modal
        title={result === 'exists' ? P.exists : P.doneTitle}
        icon={result === 'exists' ? 'info' : 'check-circle'}
        tone={result === 'exists' ? 'brand' : 'ok'}
        size="sm"
        onClose={onClose}
        footer={
          <>
            <a className="btn btn-quiet" href="#/rules" onClick={onClose}>
              {P.viewRules}
            </a>
            <button type="button" className="btn btn-primary" onClick={onClose} data-autofocus>
              {copy.common.close}
            </button>
          </>
        }
      >
        <p>{result === 'exists' ? sentence : warn ? P.doneWarn : P.doneTrust}</p>
      </Modal>
    );
  }

  return (
    <Modal
      title={warn ? P.warnTitle : P.trustTitle}
      icon={warn ? 'bell' : 'check-circle'}
      tone={warn ? 'warn' : 'ok'}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-quiet" onClick={onClose}>
            {copy.common.cancel}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={confirm}
            disabled={busy || !chosen || (risky && !ack)}
          >
            {busy ? P.saving : warn ? P.confirmWarn : P.confirmTrust}
          </button>
        </>
      }
    >
      <p className="modal-lead">{info.headline}</p>
      {options.length === 0 ? (
        <ErrorMessage message={P.noAddress} />
      ) : (
        <>
          <fieldset className="choice-group">
            <legend>{warn ? P.whoQuestionWarn : P.whoQuestionTrust}</legend>
            {options.map((o, i) => (
              <label key={o.field} className="choice">
                <input
                  type="radio"
                  name={`${groupId}-who`}
                  value={o.field}
                  checked={field === o.field}
                  onChange={() => {
                    setField(o.field);
                    setAck(false);
                  }}
                  data-autofocus={field === o.field || (i === 0 && !chosen) ? true : undefined}
                />
                <span className="choice-body">
                  <span className="choice-title">{whoLabel(o.side)}</span>
                </span>
              </label>
            ))}
          </fieldset>

          <fieldset className="choice-group">
            <legend>{P.whereQuestion}</legend>
            <label className="choice">
              <input type="radio" name={`${groupId}-where`} checked={scope === 'all'} onChange={() => setScope('all')} />
              <span className="choice-body">
                <span className="choice-title">{P.whereAll}</span>
              </span>
            </label>
            <label className="choice">
              <input type="radio" name={`${groupId}-where`} checked={scope === 'device'} onChange={() => setScope('device')} />
              <span className="choice-body">
                <span className="choice-title">{P.whereOne(deviceName)}</span>
              </span>
            </label>
          </fieldset>

          {risky && (
            <div className="callout callout-warn" role="note">
              <Icon name="alert-triangle" />
              <div>
                <p>{chosen.side.kind === 'server' ? P.cautionServer : P.cautionOwn(chosen.side.name)}</p>
                <label className="check">
                  <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
                  <span>{P.cautionConfirm}</span>
                </label>
              </div>
            </div>
          )}

          <div className="callout" aria-live="polite">
            <Icon name="info" />
            <div>
              <p className="strong">{sentence}</p>
              {!warn && <p className="muted small">{P.trustCaution}</p>}
            </div>
          </div>
        </>
      )}
      <ErrorMessage message={error} />
    </Modal>
  );
}
