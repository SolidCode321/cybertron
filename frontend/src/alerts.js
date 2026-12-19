// Plain-language view-model for an alert: headline, explanation, who's involved.
import { copy, cap } from './copy.js';
import { kindOf, relativeTime } from './format.js';

/** Which side of the alert belongs to the user (own device), if any. */
function sides(alert, directory) {
  const src = directory.resolve(alert.src_ip, alert.agent_id);
  const dst = directory.resolve(alert.dst_ip, alert.agent_id);
  return { src, dst };
}

export const isHost = (alert) => String(alert?.tier || '').startsWith('host_');

function describeHost(alert, directory) {
  const H = copy.host;
  const device = directory.agentName(alert.agent_id);
  const fresh = alert.tier === 'host_baseline';
  return {
    kind: alert.kind || 'host',
    headline: cap(alert.reason || H.headline(device)),
    explain: fresh ? H.newProgramExplain : H.explain,
    todo: fresh ? H.newProgramTodo : H.todo,
    src: { kind: 'own', name: device },
    dst: { kind: 'unknown', name: '' },
    device,
  };
}

export function describeAlert(alert, directory) {
  if (isHost(alert)) return describeHost(alert, directory);
  const kind = kindOf(alert);
  const K = copy.kinds[kind] || copy.kinds.unknown;
  const { src, dst } = sides(alert, directory);
  const device = directory.agentName(alert.agent_id);
  // "Subject" for kinds that talk about one machine (botnet, unusual activity): the user's side.
  const subject = src.kind === 'own' ? src.name : dst.kind === 'own' ? dst.name : src.kind === 'lan' ? src.name : device;
  const twoSided = !['botnet', 'unusual_activity', 'network_sweep', 'dns_tunnel'].includes(kind);
  const headline = cap(
    twoSided ? K.headline(src.name, dst.name) : K.headline(kind === 'network_sweep' ? src.name : subject, dst.name),
  );
  return { kind, headline, explain: explainFor(kind, K, alert.reason), todo: K.todo, src, dst, device };
}

/** The device baseline's new-service reason gets its own plain-words explanation. */
function explainFor(kind, K, reason) {
  if (kind !== 'unusual_activity' || !reason || !K.explainNewService) return K.explain;
  const first = /^First time this device used (.+)$/.exec(reason);
  if (first) return K.explainNewService(first[1]);
  if (/; new service$/.test(reason)) return K.explainNewService('');
  return K.explain;
}

/** Is this alert "recent & important" (drives the red home status)? */
export function isUrgent(alert, now = Date.now()) {
  return (
    alert.status === 'open' &&
    alert.severity === 'high' &&
    now - new Date(lastSeen(alert)).getTime() < 24 * 3600 * 1000
  );
}

/** When the activity behind this alert was last seen (repeats update it), else when raised. */
export function lastSeen(alert) {
  return alert.last_seen_at || alert.created_at;
}

/** "Seen 14 times · last 2 minutes ago", or '' for a one-off alert. */
export function repeatLine(alert, now = Date.now()) {
  const n = alert.occurrences || 1;
  if (n <= 1) return '';
  return copy.warnings.seenTimes(n, relativeTime(lastSeen(alert), now));
}
