import { useState } from 'react';
import { api } from '../../api.js';
import { useData } from '../../data.jsx';
import { usePoll } from '../../usePoll.js';
import ConfirmDialog from '../../components/ConfirmDialog.jsx';
import { ErrorMessage, ReadOnlyNote, Skeleton, SuccessMessage } from '../../components/Status.jsx';
import { useAction } from './useAction.js';
import { relativeFuture } from '../../format.js';
import { copy } from '../../copy.js';

const H = copy.settings.household;

function RoleSelect({ value, label, disabled, onChange }) {
  return (
    <select aria-label={label} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
      <option value="admin">{H.roles.admin}</option>
      <option value="viewer">{H.roles.viewer}</option>
    </select>
  );
}

export default function Household() {
  const { me, canWrite } = useData();
  const user = me.data;
  const hh = usePoll(api.household);
  const invites = usePoll(() => (canWrite ? api.invites() : Promise.resolve([])));
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('viewer');
  const [removing, setRemoving] = useState(null); // member | 'self'
  const [st, run] = useAction();
  const [inv, runInv] = useAction();

  const h = hh.data;
  const myRole = h?.your_role || user?.role;
  const isOwner = myRole === 'owner';
  const reload = () => {
    hh.reload();
    invites.reload();
  };
  const canRemove = (m) => canWrite && m.user_id !== user?.id && (isOwner || m.role !== 'admin');

  return (
    <>
      <section className="card settings-card stack" aria-labelledby="hh-h">
        <div>
          <h2 id="hh-h">{H.title}</h2>
          <p className="muted">{H.lead}</p>
        </div>
        <ErrorMessage message={hh.error && !h ? hh.error : ''} onRetry={hh.reload} />
        {!h ? (
          !hh.error && <Skeleton rows={2} height={52} />
        ) : (
          <ul className="people">
            <li>
              <span className="untrusted">{h.owner.email}</span>
              <span className="chip">{H.roles.owner}</span>
            </li>
            {h.members.map((m) => (
              <li key={m.user_id}>
                <span className="untrusted">
                  {m.email}
                  {m.user_id === user?.id && <span className="muted"> ({copy.more.you})</span>}
                </span>
                <span className="people-actions">
                  {isOwner ? (
                    <RoleSelect
                      value={m.role}
                      label={H.changeRole(m.email)}
                      disabled={st.busy}
                      onChange={async (r) => (await run(() => api.setMemberRole(m.user_id, r))) && reload()}
                    />
                  ) : (
                    <span className="chip">{H.roles[m.role]}</span>
                  )}
                  {canRemove(m) && (
                    <button type="button" className="btn btn-danger-quiet btn-sm" onClick={() => setRemoving(m)}>
                      {H.removeMember}
                    </button>
                  )}
                </span>
              </li>
            ))}
          </ul>
        )}
        <ErrorMessage message={st.error} />
        {h && h.members.length === 0 && <p className="muted small">{H.noMembers}</p>}
        <p className="small muted">{H.rolesHint}</p>
        {h && !isOwner && (
          <div className="row">
            <button type="button" className="btn btn-secondary" onClick={() => setRemoving('self')}>
              {H.leave}
            </button>
          </div>
        )}
      </section>

      <section className="card settings-card stack" aria-labelledby="inv-h">
        <h2 id="inv-h">{H.inviteTitle}</h2>
        {!canWrite ? (
          <ReadOnlyNote />
        ) : (
          <>
            <form
              className="stack"
              onSubmit={async (e) => {
                e.preventDefault();
                if (await runInv(() => api.inviteMember(email.trim(), role), H.inviteSent)) {
                  setEmail('');
                  reload();
                }
              }}
            >
              <label className="field">
                <span className="field-label">{H.inviteEmail}</span>
                <input type="email" autoComplete="off" inputMode="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
              </label>
              <label className="field">
                <span className="field-label">{H.inviteRole}</span>
                <RoleSelect value={role} label={H.inviteRole} onChange={setRole} />
              </label>
              <ErrorMessage message={inv.error} />
              <SuccessMessage message={inv.ok} />
              <div className="row">
                <button type="submit" className="btn btn-primary" disabled={inv.busy || !email}>
                  {inv.busy ? copy.common.pleaseWait : H.inviteSend}
                </button>
              </div>
            </form>
            {(invites.data || []).length > 0 && (
              <>
                <h3>{H.invites}</h3>
                <ul className="people">
                  {invites.data.map((i) => (
                    <li key={i.id}>
                      <span className="untrusted">
                        {i.email} <span className="muted small">· {H.roles[i.role]} · {H.inviteExpires(relativeFuture(i.expires_at))}</span>
                      </span>
                      <button
                        type="button"
                        className="btn btn-danger-quiet btn-sm"
                        onClick={async () => (await run(() => api.cancelInvite(i.id), '')) && invites.reload()}
                      >
                        {H.cancelInvite}
                      </button>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </>
        )}
      </section>

      {removing && (
        <ConfirmDialog
          title={removing === 'self' ? H.leaveTitle : H.removeTitle(removing.email)}
          body={removing === 'self' ? H.leaveBody : H.removeBody}
          confirmLabel={removing === 'self' ? H.leaveConfirm : H.removeMember}
          danger
          onConfirm={async () => {
            await api.removeMember(removing === 'self' ? user.id : removing.user_id);
            if (removing === 'self') window.location.reload(); // back to your own household
            else reload();
          }}
          onClose={() => setRemoving(null)}
        />
      )}
    </>
  );
}
