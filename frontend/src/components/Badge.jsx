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
  deny: 'danger',
  allow: 'ok',
  promoted: 'info',
  manual: 'muted',
};

const TIER_LABELS = { rules: 'Rules', ml: 'ML', anomaly: 'Anomaly' };

// Which engine tier produced a verdict (rules / ml / anomaly).
export function TierBadge({ tier }) {
  if (!tier) return <span className="muted">—</span>;
  return (
    <span className={`badge badge-tier tier-${tier}`} title={`Detected by the ${TIER_LABELS[tier] || tier} tier`}>
      {TIER_LABELS[tier] || tier}
    </span>
  );
}

export default function Badge({ value, tone }) {
  if (!value) return <span className="badge badge-muted">—</span>;
  const t = tone || TONES[String(value).toLowerCase()] || 'muted';
  return <span className={`badge badge-${t}`}>{String(value).replace(/_/g, ' ')}</span>;
}
