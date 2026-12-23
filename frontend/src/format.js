import { copy } from './copy.js';

const PROTOCOLS = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' };

export function protoName(n) {
  return PROTOCOLS[n] || (n == null ? '—' : String(n));
}

export function humanBytes(n) {
  if (n == null || Number.isNaN(Number(n))) return '—';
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

export function relativeTime(iso, now = Date.now()) {
  if (!iso) return copy.common.never;
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return copy.common.never;
  const s = Math.round((now - t) / 1000);
  const T = copy.time;
  if (s < 10) return T.justNow;
  if (s < 60) return T.secondsAgo(s);
  if (s < 3600) return T.minutesAgo(Math.floor(s / 60));
  if (s < 86400) return T.hoursAgo(Math.floor(s / 3600));
  return T.daysAgo(Math.floor(s / 86400));
}

export function relativeFuture(iso, now = Date.now()) {
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return '';
  const minutes = Math.max(1, Math.round((t - now) / 60000));
  if (minutes < 120) return copy.time.inMinutes(minutes);
  if (minutes < 48 * 60) return copy.time.inHours(Math.round(minutes / 60));
  return copy.time.inDays(Math.round(minutes / 1440));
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
  // Keep one decimal near 0% and near 100% so e.g. 99.78% never displays as an overclaimed
  // "100%" (and 0.04% never as "0%"); whole numbers elsewhere.
  if (v > 0 && v < 0.1) return '<0.1%';
  if (v < 100 && v > 99.9) return '>99.9%';
  const needsDecimal = v !== 0 && v !== 100 && (Math.abs(v) < 10 || v > 90);
  return `${needsDecimal ? v.toFixed(1) : Math.round(v)}%`;
}

// Detection tier of a flow/alert. Falls back to the reason prefix if the API omits `tier`.
export function tierOf(item) {
  if (item?.tier) return item.tier;
  const r = item?.reason || '';
  if (r.startsWith('ML:')) return 'ml';
  if (r.startsWith('Anomaly:')) return 'anomaly';
  return null;
}

// ---------------------------------------------------------------- alert kind
const FAMILY_KIND = {
  portscan: 'port_scan',
  dos: 'dos',
  ddos: 'ddos',
  bruteforce: 'brute_force',
  webattack: 'web_attack',
  bot: 'botnet',
};

/** Alert category; uses `kind` when present, else infers it from tier/reason (old alerts). */
export function kindOf(alert) {
  if (alert?.kind && copy.kinds[alert.kind]) return alert.kind;
  const r = alert?.reason || '';
  if (/port scan \(horizontal\)|sweep/i.test(r)) return 'network_sweep';
  if (/port scan/i.test(r)) return 'port_scan';
  if (/deny rule/i.test(r)) return 'flagged_by_rule';
  if (/^(Possible )?password guessing/i.test(r)) return 'brute_force';
  if (/^Regular check-ins/i.test(r)) return 'botnet';
  if (/^Possible DNS tunnel/i.test(r)) return 'dns_tunnel';
  if (/^Large upload/i.test(r)) return 'exfiltration';
  const ml = /^ML:\s*(?:possible\s+)?([A-Za-z]+)/.exec(r);
  if (ml) return FAMILY_KIND[ml[1].toLowerCase()] || 'unknown';
  if (tierOf(alert) === 'anomaly') return 'unusual_activity';
  return 'unknown';
}

// ---------------------------------------------------------------- friendly service names
const S = copy.services;
const APP_PREFIX = [
  [/^(tls|https)/i, S.secureWeb],
  [/^quic/i, S.quic],
  [/^http/i, S.web],
  [/^dns|^llmnr/i, S.dns],
  [/^mdns|^ssdp|^netbios/i, S.mdns],
  [/^ntp/i, S.ntp],
  [/^ssh/i, S.ssh],
  [/^telnet/i, S.telnet],
  [/^rdp/i, S.rdp],
  [/^vnc/i, S.vnc],
  [/^(smtp|imap|pop)/i, S.email],
  [/^(smb|nfs|afp)/i, S.files],
  [/^ftp/i, S.ftp],
  [/^dhcp/i, S.dhcp],
  [/^icmp/i, S.ping],
  [/^(openvpn|wireguard|ipsec|ike)/i, S.vpn],
  [/^(rtp|stun|sip|whatsappcall)/i, S.voice],
  [/^(ipp|lpd)/i, S.printer],
  [/^mqtt/i, S.smartHome],
];
const PORTS = {
  443: S.secureWeb,
  8443: S.secureWeb,
  80: S.web,
  8080: S.web,
  53: S.dns,
  853: S.dns,
  5353: S.mdns,
  1900: S.mdns,
  123: S.ntp,
  22: S.ssh,
  23: S.telnet,
  3389: S.rdp,
  5900: S.vnc,
  25: S.email,
  465: S.email,
  587: S.email,
  993: S.email,
  995: S.email,
  143: S.email,
  110: S.email,
  445: S.files,
  139: S.files,
  2049: S.files,
  20: S.ftp,
  21: S.ftp,
  67: S.dhcp,
  68: S.dhcp,
  1194: S.vpn,
  51820: S.vpn,
  631: S.printer,
  9100: S.printer,
  1883: S.smartHome,
  8883: S.smartHome,
};

/** "Secure web", "Name lookup", … from nDPI application name, then destination port. */
export function serviceName(flow) {
  const app = flow?.application || flow?.application_name || '';
  for (const [re, name] of APP_PREFIX) if (re.test(app)) return name;
  if (flow?.protocol === 1 || flow?.protocol === 58) return S.ping;
  const p = flow?.dst_port;
  if (p != null && PORTS[p]) return PORTS[p];
  return p ? copy.activity.portService(p) : copy.activity.otherService;
}

/** Friendly name for a bare port (rules). */
export function portName(port) {
  return PORTS[Number(port)] || '';
}
