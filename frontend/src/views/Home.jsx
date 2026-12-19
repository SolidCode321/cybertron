import { useState } from 'react';
import { api } from '../api.js';
import { useData } from '../data.jsx';
import { usePoll } from '../usePoll.js';
import { DeviceTile, AddDeviceTile } from '../components/DeviceCard.jsx';
import EnrollDialog from '../components/EnrollDialog.jsx';
import Onboarding from '../components/Onboarding.jsx';
import { ErrorMessage, Skeleton } from '../components/Status.jsx';
import IncidentCard from '../components/IncidentCard.jsx';
import Icon from '../icons.jsx';
import { isUrgent } from '../alerts.js';
import { copy } from '../copy.js';
import { formatTime, pct, relativeTime } from '../format.js';

const H = copy.home;

function homeStatus(agents, alerts, incidents = [], names = {}) {
  const active = agents.filter((a) => !a.revoked_at);
  if (active.length === 0) return { tone: 'neutral', icon: 'shield', title: H.noDevicesTitle, lead: H.noDevicesLead, active };
  const open = alerts.filter((a) => a.status === 'open');
  const lastSeen = active.reduce((m, a) => (a.last_seen_at && (!m || a.last_seen_at > m) ? a.last_seen_at : m), null);
  const offline = active.filter((a) => a.last_seen_at && !a.online).length;
  const lead = !lastSeen
    ? H.subtitleNever(active.length)
    : offline
      ? H.subtitleOffline(offline, active.length, relativeTime(lastSeen))
      : H.subtitle(active.length, relativeTime(lastSeen));
  const hot = incidents.filter((i) => i.status === 'open' || i.status === 'escalated');
  if (hot.length > 0) {
    const top = hot.find((i) => i.severity === 'critical' || i.severity === 'high' || i.status === 'escalated');
    const dev = names[(top || hot[0]).agent_ids?.[0]] || copy.incidents.unknownDevice;
    return top
      ? { tone: 'danger', icon: 'shield-alert', title: copy.incidents.homeAttack(dev), lead: copy.incidents.homeLead, active, open, incident: true }
      : { tone: 'warn', icon: 'shield-alert', title: H.attentionTitle(hot.length), lead: copy.incidents.homeLead, active, open, incident: true };
  }
  if (open.some((a) => isUrgent(a))) return { tone: 'danger', icon: 'shield-alert', title: H.dangerTitle, lead, active, open };
  if (open.length > 0) return { tone: 'warn', icon: 'shield-alert', title: H.attentionTitle(open.length), lead, active, open };
  // Never "looks safe" when nothing is reporting: silence is not evidence of safety.
  if (!lastSeen || offline === active.length) return { tone: 'neutral', icon: 'shield', title: H.quietTitle, lead, active, open };
  return { tone: 'ok', icon: 'shield-check', title: H.safeTitle, lead, active, open };
}

export default function Home() {
  const { agents, alerts, incidents, me, canWrite } = useData();
  const [adding, setAdding] = useState(false);
  const [numbers, setNumbers] = useState(false);
  const ready = agents.data && alerts.data;
  const status = ready ? homeStatus(agents.data, alerts.data, incidents.data || [], Object.fromEntries((agents.data || []).map((a) => [a.id, a.name]))) : null;
  const active = (agents.data || []).filter((a) => !a.revoked_at);

  return (
    <section className="page page-home">
      <h1 className="sr-only">{H.title}</h1>
      <ErrorMessage
        message={!ready && (agents.error || alerts.error) ? agents.error || alerts.error : ''}
        onRetry={() => {
          agents.reload();
          alerts.reload();
        }}
      />
      {!status ? (
        <div className="skeleton hero-skeleton" aria-busy="true" aria-label={copy.common.loading} />
      ) : (
        <div className={`hero tone-${status.tone}`} role="status" aria-live="polite">
          <div className="hero-badge" aria-hidden="true">
            <span className="hero-ring" />
            <Icon name={status.icon} size={44} strokeWidth={1.6} />
          </div>
          <div className="hero-text">
            <h2 className="hero-title">{status.title}</h2>
            <p className="hero-lead">{status.lead}</p>
            <div className="hero-actions">
              {status.tone === 'neutral' ? (
                !canWrite ? null : (
                <button type="button" className="btn btn-primary btn-lg" onClick={() => setAdding(true)}>
                  <Icon name="plus" />
                  {H.addDevice}
                </button>
                )
              ) : status.tone !== 'ok' ? (
                <a href={status.incident ? '#/incidents' : '#/warnings'} className={`btn btn-lg ${status.tone === 'danger' ? 'btn-danger' : 'btn-primary'}`}>
                  {status.incident ? copy.incidents.homeAll : H.reviewWarnings}
                  <Icon name="arrow-right" />
                </a>
              ) : null}
              <button
                type="button"
                className="btn btn-quiet"
                aria-expanded={numbers}
                aria-controls="home-numbers"
                onClick={() => setNumbers((n) => !n)}
              >
                {numbers ? H.hideNumbers : H.seeNumbers}
                <Icon name="chevron-down" size={16} className="toggle-chevron" />
              </button>
            </div>
          </div>
        </div>
      )}

      <OpenIncidents />

      <Onboarding me={me.data} active={active} onAddDevice={() => setAdding(true)} />

      {numbers && <Numbers />}

      <div className="section">
        <div className="section-head">
          <h2>{H.yourDevices}</h2>
          {active.length > 0 && (
            <a href="#/devices" className="link-quiet">
              {H.allDevices}
              <Icon name="chevron-right" size={16} />
            </a>
          )}
        </div>
        {!agents.data ? (
          <Skeleton rows={2} height={76} />
        ) : (
          <div className="tile-grid">
            {active.map((a) => (
              <DeviceTile key={a.id} agent={a} />
            ))}
            {canWrite && <AddDeviceTile onClick={() => setAdding(true)} />}
          </div>
        )}
      </div>

      <HowItWorks />

      {adding && (
        <EnrollDialog
          onClose={() => {
            setAdding(false);
            agents.reload();
          }}
        />
      )}
    </section>
  );
}

function OpenIncidents() {
  const { incidents, agents } = useData();
  const names = Object.fromEntries((agents.data || []).map((a) => [a.id, a.name]));
  const hot = (incidents.data || []).filter((i) => i.status === 'open' || i.status === 'escalated').slice(0, 3);
  if (hot.length === 0) return null;
  return (
    <div className="section">
      <div className="section-head">
        <h2>{copy.incidents.homeSection}</h2>
        <a href="#/incidents" className="link-quiet">
          {copy.incidents.homeAll}
          <Icon name="chevron-right" size={16} />
        </a>
      </div>
      <div className="stack">
        {hot.map((i) => (
          <IncidentCard key={i.id} incident={i} names={names} />
        ))}
      </div>
    </div>
  );
}

function Numbers() {
  const { data, error } = usePoll(api.stats, 15000);
  const S = H.stats;
  const items = [
    ['agents', S.devices, '#/devices'],
    ['agents_online', S.online, '#/devices'],
    ['flows_24h', S.flows, '#/activity'],
    ['alerts_open', S.open, '#/warnings'],
  ];
  return (
    <div id="home-numbers" className="stats">
      <ErrorMessage message={error} />
      {items.map(([k, label, href]) => (
        <a key={k} href={href} className="stat card card-hover">
          <span className="stat-value">{data ? (data[k] ?? 0).toLocaleString() : '–'}</span>
          <span className="stat-label">{label}</span>
        </a>
      ))}
    </div>
  );
}

function HowItWorks() {
  const { data } = usePoll(api.model, 300000);
  const m = data?.metrics || {};
  const metrics = [
    m.attack_recall != null && { value: pct(m.attack_recall), label: H.detectionRate, hint: H.detectionRateHint(Math.round(Number(m.attack_recall) * 1000).toLocaleString('en')) },
    m.benign_fpr != null && { value: pct(m.benign_fpr), label: H.falseAlarmRate, hint: H.falseAlarmHint(pct(m.benign_fpr)) },
    m.novel_detection_rate != null && { value: pct(m.novel_detection_rate), label: H.newAttackRate },
  ].filter(Boolean);

  return (
    <section className="section how" aria-labelledby="how-title">
      <div className="section-head">
        <h2 id="how-title">{H.howTitle}</h2>
      </div>
      <p className="muted">{H.howLead}</p>
      <ol className="layers">
        {H.layers.map((l, i) => (
          <li key={l.title} className="layer">
            <span className="layer-icon">
              <Icon name={l.icon} size={22} />
            </span>
            <span className="layer-step" aria-hidden="true">
              {i + 1}
            </span>
            <h3>{l.title}</h3>
            <p>{l.text}</p>
          </li>
        ))}
      </ol>
      {data && (
        <div className="model-strip">
          <p className={`model-status tone-${data.loaded ? 'ok' : 'muted'}`}>
            <Icon name={data.loaded ? 'check-circle' : 'info'} size={18} />
            <span>{data.loaded ? H.modelOn : H.modelOff}</span>
            {data.loaded && data.trained_at && (
              <span className="muted small" title={formatTime(data.trained_at)}>
                · {H.modelUpdated(relativeTime(data.trained_at))}
              </span>
            )}
          </p>
          {data.loaded && metrics.length > 0 && (
            <>
              <dl className="metrics">
                {metrics.map((x) => (
                  <div key={x.label} className="metric">
                    <dt>{x.label}</dt>
                    <dd className="metric-value">{x.value}</dd>
                    {x.hint && <dd className="metric-hint">{x.hint}</dd>}
                  </div>
                ))}
              </dl>
              <p className="muted small">{H.metricsNote}</p>
            </>
          )}
        </div>
      )}
    </section>
  );
}
