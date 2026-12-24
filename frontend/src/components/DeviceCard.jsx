import { useState } from 'react';
import { api } from '../api.js';
import { usePoll } from '../usePoll.js';
import Icon from '../icons.jsx';
import CopyButton from './CopyButton.jsx';
import { copy } from '../copy.js';
import { deviceIcon } from '../people.js';
import { formatTime, relativeTime, humanBytes } from '../format.js';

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

/** Per-device normal-behaviour baseline (docs/CONTRACT.md, Phase 1c-c). */
function baselineInfo(agent) {
  const b = agent.baseline;
  if (!b) return null;
  const active = b.status === 'active';
  const pct = Math.max(0, Math.min(100, Math.floor((b.progress || 0) * 100)));
  return { active, pct, b };
}

function BaselineStatus({ agent }) {
  const info = baselineInfo(agent);
  if (!info) return null;
  if (info.active) {
    return (
      <span className="baseline baseline-active small">
        <Icon name="check" size={14} />
        {D.baseline.active}
      </span>
    );
  }
  return (
    <span className="baseline small">
      <span className="muted">{D.baseline.learning(info.pct)}</span>
      <span
        className="baseline-bar"
        role="progressbar"
        aria-label={D.baseline.progressLabel}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={info.pct}
      >
        <span className="baseline-bar-fill" style={{ width: `${info.pct}%` }} />
      </span>
    </span>
  );
}

function BaselineDetail({ agent }) {
  const info = baselineInfo(agent);
  if (!info) return null;
  const { b } = info;
  const n = (v) => Number(v || 0).toLocaleString();
  return (
    <div>
      <dt>{D.baseline.label}</dt>
      <dd>
        {info.active ? (
          <span title={b.trained_at ? formatTime(b.trained_at) : undefined}>
            {D.baseline.activeDetail(b.trained_at ? relativeTime(b.trained_at) : copy.common.unknown)}
          </span>
        ) : (
          D.baseline.learningDetail(n(Math.min(b.eligible_flows, b.min_flows)), n(b.min_flows))
        )}
      </dd>
    </div>
  );
}

/** Websites a device has contacted (flow SNI + reverse DNS, docs/CONTRACT.md). */
function Websites({ agent }) {
  const W = copy.host.websites;
  const { data, error, loading } = usePoll(() => api.websites(agent.id, 25), 60000);
  const rows = data || [];
  return (
    <div className="programs">
      <h3 className="small">{W.title}</h3>
      <p className="small muted">{W.lead}</p>
      {error && <p className="small muted">{W.loadError}</p>}
      {!error && !loading && rows.length === 0 && <p className="small muted">{W.empty}</p>}
      {rows.length > 0 && (
        <table className="table small">
          <thead>
            <tr>
              <th scope="col">{W.cols.site}</th>
              <th scope="col">{W.cols.visits}</th>
              <th scope="col">{W.cols.data}</th>
              <th scope="col">{W.cols.last}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((w) => (
              <tr key={w.host}>
                <td>
                  <span className="mono untrusted">{w.host}</span>
                  {w.resolved && <span className="muted small" title={W.resolvedHint}> {W.resolvedTag}</span>}
                </td>
                <td>{w.hits}</td>
                <td>{humanBytes(w.bytes)}</td>
                <td>{relativeTime(new Date(w.last_ms).toISOString())}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

/** Programs recently running on a device (host detection, docs/CONTRACT.md Phase 3). */
function Programs({ agent }) {
  const H = copy.host;
  const { data, error, loading } = usePoll(() => api.processes(agent.id, 25), 60000);
  return (
    <div className="programs">
      <h3 className="small">{H.programs}</h3>
      {error && <p className="small muted">{H.programsLoadError}</p>}
      {!error && !loading && (data || []).length === 0 && <p className="small muted">{H.programsEmpty}</p>}
      {(data || []).length > 0 && (
        <table className="table small">
          <thead>
            <tr>
              <th scope="col">{H.cols.name}</th>
              <th scope="col">{H.cols.user}</th>
              <th scope="col">{H.cols.started}</th>
              <th scope="col">{H.cols.connections}</th>
            </tr>
          </thead>
          <tbody>
            {data.map((p) => (
              <tr key={p.id}>
                <td className="mono untrusted">{p.name}</td>
                <td className="untrusted">{p.user || '—'}</td>
                <td>{relativeTime(new Date(p.start_ms || p.ts).toISOString())}</td>
                <td>{p.connections}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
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
        <span className="device-name untrusted">{agent.name}</span>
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
/** What the agent cannot see yet, and the one step that fixes it (heartbeat "capture"). */
export function visibilityTips(agent) {
  const c = agent.capture || {};
  const os = (agent.os || '').toLowerCase();
  const tips = [];
  if (c.flows === 'conntable' || c.flows === 'conntable+firewall_log') {
    if (os.startsWith('windows')) tips.push('npcap');
  }
  if (c.exec === 'polling') tips.push(os.startsWith('macos') || os.startsWith('darwin') ? 'fullDisk' : 'polling');
  return tips;
}

function Visibility({ agent }) {
  const tips = visibilityTips(agent);
  if (!tips.length) return null;
  const V = D.visibility;
  return (
    <div className="callout callout-warn" role="note">
      <Icon name="info" />
      <div>
        <p className="strong">{V.title}</p>
        {tips.map((t) => (
          <p key={t} className="small">{V[t]}</p>
        ))}
        {tips.includes('fullDisk') && agent.capture.fix_path && (
          <p className="small">
            <code id={`fdapath-${agent.id}`} className="mono untrusted">{agent.capture.fix_path}</code>{' '}
            <CopyButton
              text={agent.capture.fix_path}
              targetId={`fdapath-${agent.id}`}
              label={V.copyPath}
              className="btn btn-sm"
            />
          </p>
        )}
      </div>
    </div>
  );
}

export function DeviceCard({ agent, onRemove, onRename, onErase }) {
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
          <h2 className="device-name untrusted">{agent.name}</h2>
          <Presence agent={agent} />
          {!revoked && agent.online && agent.last_seen_at && (
            <span className="small muted" title={formatTime(agent.last_seen_at)}>
              {D.lastSeen(relativeTime(agent.last_seen_at))}
            </span>
          )}
          {!revoked && <BaselineStatus agent={agent} />}
        </div>
        {!revoked && onRename && (
          <button type="button" className="icon-btn device-rename" aria-label={`${copy.devicesMore.rename}: ${agent.name}`} onClick={() => onRename(agent)}>
            <Icon name="pencil" />
          </button>
        )}
      </div>
      {!revoked && agent.online && <Visibility agent={agent} />}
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
            {!revoked && <BaselineDetail agent={agent} />}
            <div>
              <dt>{D.details.addresses}</dt>
              <dd className="mono">{ips.length ? ips.join(', ') : <span className="muted">{D.details.noAddresses}</span>}</dd>
            </div>
            <div>
              <dt>{D.details.hostname}</dt>
              <dd className="untrusted">{agent.hostname || '—'}</dd>
            </div>
            <div>
              <dt>{D.details.system}</dt>
              <dd className="untrusted">{agent.os || '—'}</dd>
            </div>
            <div>
              <dt>{D.details.version}</dt>
              <dd className="mono untrusted">{agent.agent_version || '—'}</dd>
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
          {!revoked && agent.online && <Programs agent={agent} />}
          {!revoked && agent.online && <Websites agent={agent} />}
          {!revoked && onRemove && (
            <button type="button" className="btn btn-danger-quiet btn-sm" onClick={() => onRemove(agent)}>
              <Icon name="x" size={16} />
              {D.remove}
            </button>
          )}
          {revoked && onErase && (
            <button type="button" className="btn btn-danger-quiet btn-sm" onClick={() => onErase(agent)}>
              <Icon name="trash" size={16} />
              {D.erase}
            </button>
          )}
        </div>
      )}
    </article>
  );
}
