import { useState } from 'react';
import Icon from '../icons.jsx';
import { SeverityTag, StatusChip, severityInfo } from './Chips.jsx';
import { copy } from '../copy.js';
import { isHost, lastSeen, repeatLine } from '../alerts.js';
import { endpoint, formatTime, pct, relativeTime, tierOf } from '../format.js';

const W = copy.warnings;

function StatusActions({ alert, onStatus, busy }) {
  const s = alert.status;
  const actions =
    s === 'open'
      ? [
          ['acknowledged', W.markSeen],
          ['resolved', W.markHandled],
        ]
      : s === 'acknowledged'
        ? [['resolved', W.markHandled]]
        : [['open', W.reopen]];
  return actions.map(([status, label]) => (
    <button key={status} type="button" className="btn btn-quiet btn-sm" disabled={busy} onClick={() => onStatus(alert, status)}>
      {label}
    </button>
  ));
}

/** One warning: one-line headline + actions; explanation and technical details on expand. */
export default function AlertItem({ alert, info, onPromote, onStatus, onMarkNormal, busy }) {
  const [open, setOpen] = useState(false);
  const [tech, setTech] = useState(false);
  const sev = severityInfo(alert.severity);
  const detailsId = `alert-${alert.id}`;
  const tier = tierOf(alert);
  const isNew = alert.status === 'open';
  const repeats = repeatLine(alert);
  const host = isHost(alert);

  return (
    <article className={`alert-item card sev-${sev.tone}${isNew ? ' is-new' : ''}`}>
      <div className="alert-main">
        <span className={`alert-icon tone-${sev.tone}`} aria-hidden="true">
          <Icon name={sev.icon} size={22} />
        </span>
        <div className="alert-text">
          <h3 className="alert-headline">{info.headline}</h3>
          <p className="alert-meta">
            <SeverityTag severity={alert.severity} />
            <span className="dot-sep" aria-hidden="true" />
            <span className="small">{host ? copy.host.program : copy.host.network}</span>
            <span className="dot-sep" aria-hidden="true" />
            <span>{W.onDevice(info.device)}</span>
            <span className="dot-sep" aria-hidden="true" />
            <time dateTime={alert.created_at} title={formatTime(alert.created_at)}>
              {relativeTime(alert.created_at)}
            </time>
            {!isNew && <StatusChip status={alert.status} />}
          </p>
          {repeats && (
            <p className="alert-meta alert-repeats">
              <time dateTime={lastSeen(alert)} title={formatTime(lastSeen(alert))}>
                {repeats}
              </time>
            </p>
          )}
        </div>
      </div>
      <div className="alert-actions">
        {host ? (
          alert.tier === 'host_baseline' &&
          alert.status === 'open' && (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={busy}
              onClick={() => onMarkNormal(alert)}
              title={copy.host.markNormalLong}
            >
              <Icon name="check" size={16} />
              {copy.host.markNormal}
            </button>
          )
        ) : (
          <>
        <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={() => onPromote(alert, 'deny')}>
          <Icon name="bell" size={16} />
          {W.alwaysWarn}
        </button>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          disabled={busy}
          onClick={() => onPromote(alert, 'allow')}
          title={W.thisIsFineLong}
        >
          <Icon name="check" size={16} />
          {W.thisIsFine}
        </button>
          </>
        )}
        {alert.incident_id && (
          <a href={`#/incidents/${alert.incident_id}`} className="btn btn-secondary btn-sm">
            <Icon name="shield-alert" size={16} />
            {copy.incidents.seeIncident}
          </a>
        )}
        <button
          type="button"
          className="btn btn-quiet btn-sm alert-toggle"
          aria-expanded={open}
          aria-controls={detailsId}
          onClick={() => setOpen((o) => !o)}
        >
          {open ? copy.common.hideDetails : copy.common.details}
          <Icon name="chevron-down" size={16} className="toggle-chevron" />
        </button>
      </div>

      {open && (
        <div id={detailsId} className="alert-details">
          <div className="explain">
            <h4>{W.whatIsThis}</h4>
            <p>{info.explain}</p>
          </div>
          <div className="explain">
            <h4>{W.whatToDo}</h4>
            <p>{info.todo}</p>
          </div>
          <div className="alert-details-row">
            <StatusActions alert={alert} onStatus={onStatus} busy={busy} />
          </div>
          <button
            type="button"
            className="disclosure"
            aria-expanded={tech}
            aria-controls={`${detailsId}-tech`}
            onClick={() => setTech((t) => !t)}
          >
            <Icon name="chevron-right" size={16} className="disclosure-chevron" />
            {copy.common.technicalDetails}
          </button>
          {tech && (
            <dl id={`${detailsId}-tech`} className="kv kv-tech">
              <div>
                <dt>{W.tech.detectedBy}</dt>
                <dd>{copy.tier[tier] || copy.tier.none}</dd>
              </div>
              <div>
                <dt>{W.tech.confidence}</dt>
                <dd>{pct(alert.confidence)}</dd>
              </div>
              <div>
                <dt>{W.tech.from}</dt>
                <dd className="mono">{alert.src_ip || '—'}</dd>
              </div>
              <div>
                <dt>{W.tech.to}</dt>
                <dd className="mono">{endpoint(alert.dst_ip, alert.dst_port)}</dd>
              </div>
              <div>
                <dt>{W.tech.verdict}</dt>
                <dd>{alert.verdict || '—'}</dd>
              </div>
              <div>
                <dt>{W.tech.time}</dt>
                <dd>{formatTime(alert.created_at)}</dd>
              </div>
              {(alert.occurrences || 1) > 1 && (
                <div>
                  <dt>{W.tech.lastSeen}</dt>
                  <dd>{formatTime(lastSeen(alert))}</dd>
                </div>
              )}
              <div className="kv-wide">
                <dt>{W.tech.reason}</dt>
                <dd className="mono">{alert.reason || '—'}</dd>
              </div>
              <div className="kv-wide">
                <dt>{W.tech.id}</dt>
                <dd className="mono">{alert.id}</dd>
              </div>
            </dl>
          )}
        </div>
      )}
    </article>
  );
}
