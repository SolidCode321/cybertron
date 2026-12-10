import { api } from '../api.js';
import { usePoll } from '../usePoll.js';
import { ErrorMessage, Loading, PageHeader } from '../components/Status.jsx';
import Badge from '../components/Badge.jsx';
import { formatTime, pct, relativeTime } from '../format.js';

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
      <ModelCard />
    </section>
  );
}

const METRICS = [
  { key: 'macro_f1', label: 'Macro-F1' },
  { key: 'attack_recall', label: 'Attack recall' },
  { key: 'benign_fpr', label: 'Benign false-positive rate' },
  { key: 'novel_detection_rate', label: 'Novel-attack detection' },
];

const CLASSIFIERS = { xgboost: 'XGBoost', random_forest: 'Random forest' };

// Detection model status (GET /model). Model only changes on restart, so poll slowly.
function ModelCard() {
  const { data, error, loading } = usePoll(api.model, 60000);
  const metrics = data?.metrics || {};
  const shown = METRICS.filter((m) => metrics[m.key] != null);

  return (
    <div className="card model-card">
      <div className="row">
        <h2>Detection model</h2>
        {data && <Badge value={data.loaded ? 'Loaded' : 'Rules only'} tone={data.loaded ? 'ok' : 'muted'} />}
      </div>
      <ErrorMessage message={error} />
      {loading && !data ? (
        <Loading />
      ) : data && !data.loaded ? (
        <p className="muted">
          Rules only (no model loaded). Tier 1 rules and scan heuristics are active; ML and anomaly tiers are off until a
          trained model is deployed to the console.
        </p>
      ) : (
        data && (
          <>
            <p className="kv muted small">
              <span>
                Version <span className="mono">{data.model_version || '—'}</span>
              </span>
              <span>Classifier {CLASSIFIERS[data.classifier] || data.classifier || '—'}</span>
              <span title={formatTime(data.trained_at)}>Trained {data.trained_at ? relativeTime(data.trained_at) : '—'}</span>
              {Array.isArray(data.classes) && <span>{data.classes.length} classes</span>}
            </p>
            {shown.length > 0 ? (
              <dl className="metrics">
                {shown.map((m) => (
                  <div key={m.key} className="metric">
                    <dt>{m.label}</dt>
                    <dd>{pct(metrics[m.key])}</dd>
                  </div>
                ))}
              </dl>
            ) : (
              <p className="muted small">No evaluation metrics in the model card.</p>
            )}
          </>
        )
      )}
    </div>
  );
}
