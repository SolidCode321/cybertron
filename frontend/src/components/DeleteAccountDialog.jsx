import { useState } from 'react';
import Modal from './Modal.jsx';
import { ErrorMessage } from './Status.jsx';
import { api, signedOut } from '../api.js';
import { copy } from '../copy.js';

const C = copy.account;

// Danger zone: permanently delete the account (DELETE /auth/me), confirmed by password.
export default function DeleteAccountDialog({ onClose }) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api.deleteAccount(password);
      onClose();
      window.location.hash = '#/home';
      signedOut();
    } catch (err) {
      setError(err.status === 403 ? C.wrongPassword : err.status === 429 ? copy.errors.tooMany : err.message);
      setBusy(false);
    }
  }

  return (
    <Modal
      title={C.deleteTitle}
      icon="alert-triangle"
      tone="danger"
      size="sm"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-quiet" onClick={onClose}>
            {copy.common.cancel}
          </button>
          <button type="submit" form="delete-account-form" className="btn btn-danger" disabled={busy || !password}>
            {busy ? C.deleting : C.deleteConfirm}
          </button>
        </>
      }
    >
      <form id="delete-account-form" className="stack" onSubmit={submit}>
        <p>{C.deleteLead}</p>
        <ul className="delete-list">
          {C.deleteItems.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
        <p>
          <strong>{C.deleteFinal}</strong>
        </p>
        <p className="muted small">{C.deleteAgents}</p>
        <label className="field">
          <span className="field-label">{C.passwordLabel}</span>
          <input
            type="password"
            autoComplete="current-password"
            data-autofocus
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>
        <ErrorMessage message={error} />
      </form>
    </Modal>
  );
}
