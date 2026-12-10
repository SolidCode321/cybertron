const PROTOCOLS = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' };

export function protoName(n) {
  return PROTOCOLS[n] || (n == null ? '—' : String(n));
}

export function humanBytes(n) {
  if (n == null || Number.isNaN(n)) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = Number(n);
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${i === 0 ? v : v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function formatTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}

export function relativeTime(iso) {
  if (!iso) return 'never';
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return '—';
  const s = Math.round((Date.now() - t) / 1000);
  if (s < 0) return 'just now';
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export function endpoint(ip, port) {
  if (!ip) return '—';
  if (port == null) return ip;
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

// 0..1 -> "97%" (one decimal under 10%, e.g. "0.4%"); tolerates null/strings.
export function pct(x) {
  if (x == null || x === '') return '—';
  const n = Number(x);
  if (Number.isNaN(n)) return '—';
  const v = n * 100;
  return `${v !== 0 && Math.abs(v) < 10 ? v.toFixed(1) : Math.round(v)}%`;
}

// Detection tier of a flow/alert. Falls back to the reason prefix if the API omits `tier`.
export function tierOf(item) {
  if (item?.tier) return item.tier;
  const r = item?.reason || '';
  if (r.startsWith('ML:')) return 'ml';
  if (r.startsWith('Anomaly:')) return 'anomaly';
  return null;
}
