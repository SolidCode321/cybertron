import { useState } from 'react';
import Modal from './Modal.jsx';
import { ErrorMessage } from './Status.jsx';
import { api } from '../api.js';
import { copy } from '../copy.js';

const R = copy.devicesMore;

export default function RenameDialog({ agent, onSaved, onClose }) {
  const [name, setName] = useState(agent.name);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api.renameAgent(agent.id, name.trim());
      onSaved();
      onClose();
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <Modal
      title={R.renameTitle}
      icon="pencil"
      size="sm"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-quiet" onClick={onClose}>
            {copy.common.cancel}
          </button>
          <button type="submit" form="rename-form" className="btn btn-primary" disabled={busy || !name.trim()}>
            {busy ? copy.more.saving : R.renameSave}
          </button>
        </>
      }
    >
      <form id="rename-form" className="stack" onSubmit={submit}>
        <label className="field">
          <span className="field-label">{R.renameLabel}</span>
          <input type="text" maxLength={80} required data-autofocus value={name} onFocus={(e) => e.target.select()} onChange={(e) => setName(e.target.value)} />
        </label>
        <ErrorMessage message={error} />
      </form>
    </Modal>
  );
}
