import { useMemo, useState } from 'react';
import { api } from '../api.js';
import { useData } from '../data.jsx';
import AlertItem from '../components/AlertItem.jsx';
import PromoteDialog from '../components/PromoteDialog.jsx';
import { Empty, ErrorMessage, PageHeader, Skeleton, ReadOnlyNote } from '../components/Status.jsx';
import { describeAlert, lastSeen } from '../alerts.js';
import { copy } from '../copy.js';

const W = copy.warnings;

function dayGroup(iso, now = new Date()) {
  const d = new Date(iso);
  const start = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  if (d.getTime() >= start) return W.groups.today;
  if (d.getTime() >= start - 86400000) return W.groups.yesterday;
  return W.groups.earlier;
}

export default function Warnings() {
  const { alerts, directory, canWrite } = useData();
  const [tab, setTab] = useState(() => (window.location.hash.includes('all') ? 'all' : 'new'));
  const [pending, setPending] = useState(null);
  const [actionError, setActionError] = useState('');
  const [promote, setPromote] = useState(null); // {alert, action}

  const list = alerts.data || [];
  const shown = tab === 'new' ? list.filter((a) => a.status === 'open') : list;
  const newCount = list.filter((a) => a.status === 'open').length;

  const groups = useMemo(() => {
    const out = [];
    for (const a of shown) {
      const g = dayGroup(lastSeen(a));
      let last = out[out.length - 1];
      if (!last || last.label !== g) {
        last = { label: g, items: [] };
        out.push(last);
      }
      last.items.push(a);
    }
    return out;
  }, [shown]);

  async function setStatus(alert, status) {
    setActionError('');
    setPending(alert.id);
    try {
      await api.setAlertStatus(alert.id, status);
      await alerts.reload();
    } catch (e) {
      setActionError(e.message);
    } finally {
      setPending(null);
    }
  }

  async function markNormal(alert) {
    setActionError('');
    setPending(alert.id);
    try {
      await api.markAlertNormal(alert.id);
      await alerts.reload();
    } catch (e) {
      setActionError(e.message);
    } finally {
      setPending(null);
    }
  }

  return (
    <section className="page">
      <PageHeader title={W.title} lead={W.lead}>
        <div className="segmented" role="group" aria-label={W.filterLabel}>
          <button type="button" aria-pressed={tab === 'new'} onClick={() => setTab('new')}>
            {W.tabNew}
            {newCount > 0 && <span className="count">{newCount}</span>}
          </button>
          <button type="button" aria-pressed={tab === 'all'} onClick={() => setTab('all')}>
            {W.tabAll}
          </button>
        </div>
      </PageHeader>
      {!canWrite && <ReadOnlyNote />}

      <ErrorMessage message={actionError || (alerts.error && !alerts.data ? alerts.error : '')} onRetry={alerts.error ? alerts.reload : undefined} />

      {alerts.loading && !alerts.data ? (
        <Skeleton rows={3} height={112} />
      ) : shown.length === 0 ? (
        <Empty icon="shield-check" title={tab === 'new' ? W.emptyNewTitle : W.emptyAllTitle}>
          {tab === 'new' ? W.emptyNew : W.emptyAll}
        </Empty>
      ) : (
        groups.map((g) => (
          <div key={g.label} className="group">
            <h2 className="group-label">{g.label}</h2>
            <div className="stack">
              {g.items.map((a) => (
                <AlertItem
                  key={a.id}
                  alert={a}
                  info={describeAlert(a, directory)}
                  busy={pending === a.id || !canWrite}
                  onStatus={setStatus}
                  onMarkNormal={markNormal}
                  onPromote={(alert, action) => setPromote({ alert, action })}
                />
              ))}
            </div>
          </div>
        ))
      )}

      {promote && (
        <PromoteDialog
          alert={promote.alert}
          info={describeAlert(promote.alert, directory)}
          action={promote.action}
          onDone={alerts.reload}
          onClose={() => setPromote(null)}
        />
      )}
    </section>
  );
}
