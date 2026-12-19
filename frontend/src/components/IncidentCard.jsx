import Icon from '../icons.jsx';
import { Chip } from './Chips.jsx';
import { copy } from '../copy.js';
import { formatTime, relativeTime } from '../format.js';

const TONE = { low: 'info', medium: 'warn', high: 'danger', critical: 'danger' };

export function SeverityChip({ incident }) {
  return <Chip tone={TONE[incident.severity] || 'warn'}>{incident.severity_label || copy.incidents.severity[incident.severity]}</Chip>;
}

export function deviceNames(incident, names) {
  const list = (incident.agent_ids || []).map((id) => names[id]).filter(Boolean);
  return list.length ? list.join(', ') : copy.incidents.unknownDevice;
}

/** One incident as a short card: title, device, when, severity word. Details on click. */
export default function IncidentCard({ incident, names }) {
  return (
    <a href={`#/incidents/${incident.id}`} className="card card-hover incident-card" aria-label={`${incident.title}. ${copy.incidents.open}`}>
      <span className={`alert-icon tone-${TONE[incident.severity] || 'warn'}`} aria-hidden="true">
        <Icon name="shield-alert" size={22} />
      </span>
      <span className="incident-card-text">
        <span className="alert-headline untrusted">{incident.title}</span>
        <span className="alert-meta">
          <SeverityChip incident={incident} />
          <span className="dot-sep" aria-hidden="true" />
          <span className="untrusted">{copy.incidents.onDevice(deviceNames(incident, names))}</span>
          <span className="dot-sep" aria-hidden="true" />
          <time dateTime={incident.last_seen} title={formatTime(incident.last_seen)}>
            {relativeTime(incident.last_seen)}
          </time>
        </span>
        {incident.summary && <span className="small muted untrusted">{incident.summary}</span>}
      </span>
      <Icon name="chevron-right" size={18} />
    </a>
  );
}
