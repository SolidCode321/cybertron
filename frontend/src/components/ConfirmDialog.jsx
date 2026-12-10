import { useState } from 'react';
import Modal from './Modal.jsx';
import { ErrorMessage } from './Status.jsx';
import { copy } from '../copy.js';

// Yes/no confirmation. `onConfirm` may be async; errors are shown inline in plain words.
export default function ConfirmDialog({ title, body, confirmLabel, danger, icon = 'alert-triangle', onConfirm, onClose }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function confirm() {
    setBusy(true);
    setError('');
    try {
      await onConfirm();
      onClose();
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  return (
    <Modal
      title={title}
      icon={icon}
      tone={danger ? 'danger' : 'brand'}
      size="sm"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-quiet" onClick={onClose} data-autofocus>
            {copy.common.cancel}
          </button>
          <button type="button" className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`} onClick={confirm} disabled={busy}>
            {busy ? copy.common.pleaseWait : confirmLabel}
          </button>
        </>
      }
    >
      <p>{body}</p>
      <ErrorMessage message={error} />
    </Modal>
  );
}
