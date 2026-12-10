import Icon from '../icons.jsx';
import { copy } from '../copy.js';

const SEVERITY = {
  high: { tone: 'danger', icon: 'alert-octagon' },
  medium: { tone: 'warn', icon: 'alert-triangle' },
  low: { tone: 'info', icon: 'info' },
};

export function severityInfo(sev) {
  const s = SEVERITY[sev] ? sev : 'medium';
  return { ...SEVERITY[s], label: copy.severity[s], key: s };
}

/** Coloured severity icon + word (never colour alone). */
export function SeverityTag({ severity }) {
  const s = severityInfo(severity);
  return (
    <span className={`tag tone-${s.tone}`}>
      <Icon name={s.icon} size={16} />
      {s.label}
    </span>
  );
}

export function StatusChip({ status }) {
  if (!status) return null;
  return <span className={`chip chip-status-${status}`}>{copy.status[status] || status}</span>;
}

const VERDICT = {
  benign: { tone: 'ok', icon: 'check-circle' },
  suspicious: { tone: 'warn', icon: 'alert-triangle' },
  malicious: { tone: 'danger', icon: 'alert-octagon' },
  unknown: { tone: 'muted', icon: 'clock' },
};

export function verdictLabel(v) {
  return copy.activity.verdict[VERDICT[v] ? v : 'unknown'];
}

export function VerdictChip({ verdict }) {
  const k = VERDICT[verdict] ? verdict : 'unknown';
  return (
    <span className={`chip tone-${VERDICT[k].tone}`}>
      <Icon name={VERDICT[k].icon} size={14} />
      {copy.activity.verdict[k]}
    </span>
  );
}

export function Chip({ children, tone = 'muted', icon }) {
  return (
    <span className={`chip tone-${tone}`}>
      {icon && <Icon name={icon} size={14} />}
      {children}
    </span>
  );
}
