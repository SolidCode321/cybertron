import { useState } from 'react';
import { api } from '../api.js';
import { usePoll } from '../usePoll.js';
import Badge, { TierBadge } from '../components/Badge.jsx';
import Modal from '../components/Modal.jsx';
import { Empty, ErrorMessage, Loading, PageHeader } from '../components/Status.jsx';
import { endpoint, formatTime, pct, tierOf } from '../format.js';

async function load() {
  const [alerts, agents] = await Promise.all([api.alerts(100), api.agents()]);
  return { alerts, names: Object.fromEntries(agents.map((a) => [a.id, a.name])) };
}

const ACTIONS = [
  { status: 'acknowledged', label: 'Acknowledge' },
  { status: 'resolved', label: 'Resolve' },
  { status: 'false_positive', label: 'False positive' },
];

// Promotion = the feedback loop: turn an alert into a Tier-1 rule (docs/CONTRACT.md).
// The console defaults the rule field to dst_ip for both actions.
const PROMOTE = {
  deny: {
    label: 'Block (deny rule)',
    title: 'Block this destination',
    effect: 'Future traffic matching it will be flagged malicious immediately (Tier 1). The alert will be marked resolved.',
  },
  allow: {
    label: 'Mark safe (allow rule)',
    title: 'Mark this destination as safe',
    effect: 'Future traffic matching it will be treated as benign and will no longer raise alerts. The alert will be marked false positive.',
  },
};
const PROMOTE_FIELD = 'dst_ip';

export default function Alerts() {
  const { data, error, loading, reload } = usePoll(load, 10000);
  const [actionError, setActionError] = useState('');
  const [pending, setPending] = useState(null);
  const [promote, setPromote] = useState(null); // {alert, action}
  const alerts = data?.alerts || [];

  async function setStatus(alert, status) {
    setActionError('');
    setPending(alert.id);
    try {
      await api.setAlertStatus(alert.id, status);
      await reload();
    } catch (e) {
      setActionError(e.message);
    } finally {
      setPending(null);
    }
  }

  return (
    <section>
      <PageHeader title="Alerts">
        <span className="muted small">Refreshes every 10 s</span>
      </PageHeader>
      <ErrorMessage message={error || actionError} />
      {loading && !data ? (
        <Loading />
      ) : alerts.length === 0 ? (
        <Empty>No alerts. Suspicious or malicious flows detected on your devices will show up here.</Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Reason</th>
                <th>Tier</th>
                <th>Device</th>
                <th>Source → Destination</th>
                <th>Status</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {alerts.map((a) => (
                <tr key={a.id}>
                  <td className="nowrap">{formatTime(a.created_at)}</td>
                  <td>
                    <Badge value={a.severity} />
                  </td>
                  <td>
                    {a.reason || '—'}
                    <div className="muted small">
                      {a.verdict}
                      {a.confidence != null && ` · ${pct(a.confidence)} confidence`}
                    </div>
                  </td>
                  <td>
                    <TierBadge tier={tierOf(a)} />
                  </td>
                  <td>{data.names[a.agent_id] || <span className="muted">unknown</span>}</td>
                  <td className="mono nowrap">
                    {a.src_ip || '—'} → {endpoint(a.dst_ip, a.dst_port)}
                  </td>
                  <td>
                    <Badge value={a.status} />
                  </td>
                  <td className="actions">
                    <div>
                      {['deny', 'allow'].map((action) => (
                        <button
                          key={action}
                          type="button"
                          className={`btn btn-sm${action === 'deny' ? ' btn-danger' : ''}`}
                          disabled={pending === a.id || !a[PROMOTE_FIELD]}
                          title={!a[PROMOTE_FIELD] ? 'Alert has no destination IP' : undefined}
                          onClick={() => setPromote({ alert: a, action })}
                        >
                          {PROMOTE[action].label}
                        </button>
                      ))}
                    </div>
                    <div className="actions-secondary">
                      {ACTIONS.filter((x) => x.status !== a.status).map((x) => (
                        <button
                          key={x.status}
                          type="button"
                          className="btn btn-sm btn-ghost"
                          disabled={pending === a.id}
                          onClick={() => setStatus(a, x.status)}
                        >
                          {x.label}
                        </button>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {promote && (
        <PromoteModal
          alert={promote.alert}
          action={promote.action}
          onDone={reload}
          onClose={() => setPromote(null)}
        />
      )}
    </section>
  );
}

function PromoteModal({ alert, action, onDone, onClose }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [created, setCreated] = useState(null);
  const info = PROMOTE[action];
  const value = alert[PROMOTE_FIELD];

  async function confirm() {
    setBusy(true);
    setError('');
    try {
      const res = await api.promoteAlert(alert.id, action, PROMOTE_FIELD);
      setCreated(res?.rule || { action, field: PROMOTE_FIELD, value });
      onDone();
    } catch (e) {
      if (e.status === 409) {
        setError(`A rule "${action} ${PROMOTE_FIELD} ${value}" already exists — see Rules.`);
      } else if (e.status === 422) {
        setError(`The console rejected this rule: ${e.message}`);
      } else {
        setError(e.message);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={created ? 'Rule created' : info.title}
      onClose={onClose}
      footer={
        created ? (
          <a className="btn" href="#/rules" onClick={onClose}>
            View rules
          </a>
        ) : (
          <button
            type="button"
            className="btn btn-primary"
            onClick={confirm}
            disabled={busy}
          >
            {busy ? 'Creating…' : `Create ${action} rule`}
          </button>
        )
      }
    >
      {created ? (
        <>
          <p>CyberTron will now apply this Tier-1 rule to all your devices:</p>
          <pre className="codebox">
            {created.action} {created.field} {created.value}
          </pre>
          {created.reason && <p className="muted small">{created.reason}</p>}
        </>
      ) : (
        <>
          <p>This will create the rule:</p>
          <pre className="codebox">
            {action} {PROMOTE_FIELD} {value}
          </pre>
          <p className="muted small">{info.effect}</p>
          <ErrorMessage message={error} />
        </>
      )}
    </Modal>
  );
}
