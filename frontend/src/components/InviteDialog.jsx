import { useCallback, useEffect, useState } from 'react';
import Modal from './Modal.jsx';
import CopyButton from './CopyButton.jsx';
import { ErrorMessage } from './Status.jsx';
import Icon from '../icons.jsx';
import { api } from '../api.js';
import { copy } from '../copy.js';
import { formatTime, relativeFuture } from '../format.js';

const C = copy.account;

// "Invite someone": creates a single-use invite on open and shows its link to copy.
export default function InviteDialog({ onClose }) {
  const [invite, setInvite] = useState(null);
  const [error, setError] = useState('');

  const create = useCallback(async () => {
    setError('');
    try {
      setInvite(await api.createInvite());
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => {
    create();
  }, [create]);

  return (
    <Modal
      title={C.inviteTitle}
      icon="user"
      onClose={onClose}
      footer={
        <button type="button" className="btn btn-quiet" onClick={onClose}>
          {C.done}
        </button>
      }
    >
      <p className="modal-lead">{C.inviteLead}</p>
      <ErrorMessage message={error} onRetry={create} />
      {!error && !invite && (
        <div className="codebox codebox-loading" aria-busy="true">
          {C.invitePreparing}
        </div>
      )}
      {invite && (
        <>
          <pre id="invite-link" className="codebox" tabIndex={0}>
            {invite.invite_url}
          </pre>
          <div className="row">
            <CopyButton text={invite.invite_url} targetId="invite-link" label={C.copyLink} />
          </div>
        </>
      )}
      <div className="callout">
        <Icon name="info" />
        <div>
          <p>
            {C.inviteOnce}
            {invite?.expires_at && (
              <>
                {' '}
                <span title={formatTime(invite.expires_at)}>{C.inviteExpires(relativeFuture(invite.expires_at))}</span>
              </>
            )}
          </p>
          <p className="muted small">{C.inviteSeparate}</p>
        </div>
      </div>
    </Modal>
  );
}
