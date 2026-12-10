import { api } from '../api.js';
import { usePoll } from '../usePoll.js';
import { ErrorMessage, Loading, PageHeader } from '../components/Status.jsx';

const CARDS = [
  { key: 'agents', label: 'Devices', href: '#/devices' },
  { key: 'agents_online', label: 'Online now', href: '#/devices' },
  { key: 'flows_24h', label: 'Flows (24 h)', href: '#/flows' },
  { key: 'alerts_open', label: 'Open alerts', href: '#/alerts' },
];

export default function Overview() {
  const { data, error, loading } = usePoll(api.stats, 10000);

  return (
    <section>
      <PageHeader title="Overview" />
      <ErrorMessage message={error} />
      {loading && !data ? (
        <Loading />
      ) : (
        data && (
          <div className="stats">
            {CARDS.map((c) => (
              <a key={c.key} href={c.href} className={`card stat${c.key === 'alerts_open' && data[c.key] > 0 ? ' stat-alert' : ''}`}>
                <span className="stat-value">{(data[c.key] ?? 0).toLocaleString()}</span>
                <span className="stat-label">{c.label}</span>
              </a>
            ))}
          </div>
        )
      )}
      {data && data.agents === 0 && (
        <p className="muted hint">
          No devices enrolled yet. Go to <a href="#/devices">Devices</a> and click <strong>Add device</strong> to install
          your first agent.
        </p>
      )}
    </section>
  );
}
