// Small status pill. `tone` maps to a colour token in styles.css.
const TONES = {
  malicious: 'danger',
  critical: 'danger',
  high: 'danger',
  suspicious: 'warn',
  medium: 'warn',
  low: 'info',
  benign: 'ok',
  resolved: 'ok',
  open: 'danger',
  acknowledged: 'warn',
  false_positive: 'muted',
  unknown: 'muted',
};

export default function Badge({ value, tone }) {
  if (!value) return <span className="badge badge-muted">—</span>;
  const t = tone || TONES[String(value).toLowerCase()] || 'muted';
  return <span className={`badge badge-${t}`}>{String(value).replace(/_/g, ' ')}</span>;
}
