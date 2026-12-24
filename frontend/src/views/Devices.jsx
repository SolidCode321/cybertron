import { useState } from 'react';
import { api } from '../api.js';
import { useData } from '../data.jsx';
import { DeviceCard, AddDeviceTile } from '../components/DeviceCard.jsx';
import EnrollDialog from '../components/EnrollDialog.jsx';
import ConfirmDialog from '../components/ConfirmDialog.jsx';
import RenameDialog from '../components/RenameDialog.jsx';
import { Empty, ErrorMessage, PageHeader, ReadOnlyNote, Skeleton } from '../components/Status.jsx';
import Icon from '../icons.jsx';
import { copy } from '../copy.js';

const D = copy.devices;

export default function Devices() {
  const { agents, canWrite } = useData();
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState(null);
  const [erasing, setErasing] = useState(null);
  const [renaming, setRenaming] = useState(null);
  const [showRevoked, setShowRevoked] = useState(false);

  const all = agents.data || [];
  const active = all.filter((a) => !a.revoked_at);
  const revoked = all.filter((a) => a.revoked_at);

  return (
    <section className="page">
      <PageHeader title={D.title} lead={D.lead}>
        {canWrite && (
          <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
            <Icon name="plus" />
            {D.add}
          </button>
        )}
      </PageHeader>
      {!canWrite && <ReadOnlyNote />}
      <ErrorMessage message={agents.error && !agents.data ? agents.error : ''} onRetry={agents.reload} />
      {agents.loading && !agents.data ? (
        <Skeleton rows={3} height={120} />
      ) : active.length === 0 ? (
        <Empty
          icon="laptop"
          title={copy.home.noDevicesTitle}
          action={
            canWrite && (
              <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
                <Icon name="plus" />
                {D.add}
              </button>
            )
          }
        >
          {D.empty}
        </Empty>
      ) : (
        <div className="device-grid">
          {active.map((a) => (
            <DeviceCard key={a.id} agent={a} onRemove={canWrite ? setRemoving : undefined} onRename={canWrite ? setRenaming : undefined} />
          ))}
          {canWrite && <AddDeviceTile onClick={() => setAdding(true)} />}
        </div>
      )}

      {revoked.length > 0 && (
        <div className="section">
          <button
            type="button"
            className="disclosure"
            aria-expanded={showRevoked}
            aria-controls="revoked-devices"
            onClick={() => setShowRevoked((s) => !s)}
          >
            <Icon name="chevron-right" size={16} className="disclosure-chevron" />
            {D.removedDevices(revoked.length)}
          </button>
          {showRevoked && (
            <div id="revoked-devices" className="device-grid">
              {revoked.map((a) => (
                <DeviceCard key={a.id} agent={a} onErase={canWrite ? setErasing : undefined} />
              ))}
            </div>
          )}
        </div>
      )}

      {adding && (
        <EnrollDialog
          onClose={() => {
            setAdding(false);
            agents.reload();
          }}
        />
      )}
      {renaming && (
        <RenameDialog
          agent={renaming}
          onSaved={() => agents.reload()}
          onClose={() => setRenaming(null)}
        />
      )}
      {erasing && (
        <ConfirmDialog
          title={D.eraseTitle(erasing.name)}
          body={D.eraseBody}
          confirmLabel={D.eraseConfirm}
          danger
          onConfirm={async () => {
            await api.eraseAgent(erasing.id);
            await agents.reload();
          }}
          onClose={() => setErasing(null)}
        />
      )}
      {removing && (
        <ConfirmDialog
          title={D.removeTitle(removing.name)}
          body={D.removeBody}
          confirmLabel={D.removeConfirm}
          danger
          onConfirm={async () => {
            await api.revokeAgent(removing.id);
            await agents.reload();
          }}
          onClose={() => setRemoving(null)}
        />
      )}
    </section>
  );
}
