import { useState } from 'react';
import { api } from '../api.js';
import { usePoll } from '../usePoll.js';
import Badge from '../components/Badge.jsx';
import { Empty, ErrorMessage, Loading, PageHeader } from '../components/Status.jsx';
import { endpoint, formatTime } from '../format.js';

async function load() {
  const [alerts, agents] = await Promise.all([api.alerts(100), api.agents()]);
  return { alerts, names: Object.fromEntries(agents.map((a) => [a.id, a.name])) };
}

const ACTIONS = [
  { status: 'acknowledged', label: 'Acknowledge' },
  { status: 'resolved', label: 'Resolve' },
  { status: 'false_positive', label: 'False positive' },
];

export default function Alerts() {
  const { data, error, loading, reload } = usePoll(load, 10000);
  const [actionError, setActionError] = useState('');
  const [pending, setPending] = useState(null);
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
                      {a.confidence != null && ` · ${Math.round(a.confidence * 100)}%`}
                      {a.tier && ` · ${a.tier}`}
                    </div>
                  </td>
                  <td>{data.names[a.agent_id] || <span className="muted">unknown</span>}</td>
                  <td className="mono nowrap">
                    {a.src_ip || '—'} → {endpoint(a.dst_ip, a.dst_port)}
                  </td>
                  <td>
                    <Badge value={a.status} />
                  </td>
                  <td className="actions">
                    {ACTIONS.filter((x) => x.status !== a.status).map((x) => (
                      <button
                        key={x.status}
                        type="button"
                        className="btn btn-sm"
                        disabled={pending === a.id}
                        onClick={() => setStatus(a, x.status)}
                      >
                        {x.label}
                      </button>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
