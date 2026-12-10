import { useState } from 'react';
import Icon from '../icons.jsx';
import { copy } from '../copy.js';
import { deviceIcon } from '../people.js';
import { formatTime, relativeTime } from '../format.js';

const D = copy.devices;

export function deviceState(agent) {
  if (agent.revoked_at) return { tone: 'muted', text: D.removed(relativeTime(agent.revoked_at)) };
  if (agent.online) return { tone: 'ok', text: D.protected };
  if (!agent.last_seen_at) return { tone: 'muted', text: D.neverCheckedIn };
  return { tone: 'warn', text: D.notCheckingIn(relativeTime(agent.last_seen_at)) };
}

function Presence({ agent }) {
  const s = deviceState(agent);
  return (
    <span className={`presence tone-${s.tone}`}>
      <span className="presence-dot" aria-hidden="true" />
      {s.text}
    </span>
  );
}

/** Compact card for Home (links to Devices). */
export function DeviceTile({ agent }) {
  return (
    <a href="#/devices" className="device-tile card card-hover">
      <span className={`device-icon${agent.online ? ' is-on' : ''}`}>
        <Icon name={deviceIcon(agent)} size={24} />
      </span>
      <span className="device-text">
        <span className="device-name">{agent.name}</span>
        <Presence agent={agent} />
      </span>
    </a>
  );
}

export function AddDeviceTile({ onClick, label = D.add }) {
  return (
    <button type="button" className="device-tile device-add card" onClick={onClick}>
      <span className="device-icon device-icon-add">
        <Icon name="plus" size={24} />
      </span>
      <span className="device-text">
        <span className="device-name">{label}</span>
        <span className="small muted">{D.addHint}</span>
      </span>
    </button>
  );
}

/** Full card for the Devices page, with details and "Stop protecting". */
export function DeviceCard({ agent, onRemove }) {
  const [open, setOpen] = useState(false);
  const revoked = Boolean(agent.revoked_at);
  const ips = agent.ips || [];
  const detailsId = `dev-${agent.id}`;
  return (
    <article className={`device-card card${revoked ? ' is-revoked' : ''}`}>
      <div className="device-card-head">
        <span className={`device-icon${agent.online ? ' is-on' : ''}`}>
          <Icon name={deviceIcon(agent)} size={24} />
        </span>
        <div className="device-text">
          <h2 className="device-name">{agent.name}</h2>
          <Presence agent={agent} />
          {!revoked && agent.online && agent.last_seen_at && (
            <span className="small muted" title={formatTime(agent.last_seen_at)}>
              {D.lastSeen(relativeTime(agent.last_seen_at))}
            </span>
          )}
        </div>
      </div>
      <button
        type="button"
        className="disclosure"
        aria-expanded={open}
        aria-controls={detailsId}
        onClick={() => setOpen((o) => !o)}
      >
        <Icon name="chevron-right" size={16} className="disclosure-chevron" />
        {open ? copy.common.hideDetails : copy.common.details}
      </button>
      {open && (
        <div id={detailsId} className="device-details">
          <dl className="kv">
            <div>
              <dt>{D.details.addresses}</dt>
              <dd className="mono">{ips.length ? ips.join(', ') : <span className="muted">{D.details.noAddresses}</span>}</dd>
            </div>
            <div>
              <dt>{D.details.hostname}</dt>
              <dd>{agent.hostname || '—'}</dd>
            </div>
            <div>
              <dt>{D.details.system}</dt>
              <dd>{agent.os || '—'}</dd>
            </div>
            <div>
              <dt>{D.details.version}</dt>
              <dd className="mono">{agent.agent_version || '—'}</dd>
            </div>
            <div>
              <dt>{D.details.added}</dt>
              <dd title={formatTime(agent.created_at)}>{relativeTime(agent.created_at)}</dd>
            </div>
            {agent.key_prefix && (
              <div>
                <dt>{D.details.key}</dt>
                <dd className="mono">{agent.key_prefix}…</dd>
              </div>
            )}
          </dl>
          {!revoked && onRemove && (
            <button type="button" className="btn btn-danger-quiet btn-sm" onClick={() => onRemove(agent)}>
              <Icon name="x" size={16} />
              {D.remove}
            </button>
          )}
        </div>
      )}
    </article>
  );
}
