// Plain-language view-model for an alert: headline, explanation, who's involved.
import { copy, cap } from './copy.js';
import { kindOf } from './format.js';

/** Which side of the alert belongs to the user (own device), if any. */
function sides(alert, directory) {
  const src = directory.resolve(alert.src_ip, alert.agent_id);
  const dst = directory.resolve(alert.dst_ip, alert.agent_id);
  return { src, dst };
}

export function describeAlert(alert, directory) {
  const kind = kindOf(alert);
  const K = copy.kinds[kind] || copy.kinds.unknown;
  const { src, dst } = sides(alert, directory);
  const device = directory.agentName(alert.agent_id);
  // "Subject" for kinds that talk about one machine (botnet, unusual activity): the user's side.
  const subject = src.kind === 'own' ? src.name : dst.kind === 'own' ? dst.name : src.kind === 'lan' ? src.name : device;
  const twoSided = !['botnet', 'unusual_activity', 'network_sweep'].includes(kind);
  const headline = cap(
    twoSided ? K.headline(src.name, dst.name) : K.headline(kind === 'network_sweep' ? src.name : subject, dst.name),
  );
  return { kind, headline, explain: K.explain, todo: K.todo, src, dst, device };
}

/** Is this alert "recent & important" (drives the red home status)? */
export function isUrgent(alert, now = Date.now()) {
  return (
    alert.status === 'open' &&
    alert.severity === 'high' &&
    now - new Date(alert.created_at).getTime() < 24 * 3600 * 1000
  );
}
