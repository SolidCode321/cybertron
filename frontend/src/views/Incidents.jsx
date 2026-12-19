import { useState } from 'react';
import { api } from '../api.js';
import { useData } from '../data.jsx';
import { usePoll } from '../usePoll.js';
import IncidentCard, { SeverityChip, deviceNames } from '../components/IncidentCard.jsx';
import ConfirmDialog from '../components/ConfirmDialog.jsx';
import { Empty, ErrorMessage, PageHeader, Skeleton, ReadOnlyNote } from '../components/Status.jsx';
import Icon from '../icons.jsx';
import { copy } from '../copy.js';
import { formatTime, humanBytes } from '../format.js';

const I = copy.incidents;
const TABS = {
  attention: (i) => i.status === 'open' || i.status === 'escalated',
  auto: (i) => i.status === 'auto_closed',
  resolved: (i) => i.status === 'resolved' || i.status === 'false_positive',
};

function idFromHash() {
  return window.location.hash.replace(/^#\/?/, '').split(/[?]/)[0].split('/')[1] || '';
}

export default function Incidents() {
  const id = idFromHash();
  return id ? <Detail id={id} /> : <List />;
}

function List() {
  const { incidents, agents, canWrite } = useData();
  const [tab, setTab] = useState('attention');
  const names = Object.fromEntries((agents.data || []).map((a) => [a.id, a.name]));
  const all = incidents.data || [];
  const shown = all.filter(TABS[tab]);
  const need = all.filter(TABS.attention).length;
  const [title, text] = I.empty[tab];
  return (
    <section className="page">
      <PageHeader title={I.title} lead={I.lead}>
        <div className="segmented" role="group" aria-label={I.title}>
          {Object.keys(TABS).map((k) => (
            <button key={k} type="button" aria-pressed={tab === k} onClick={() => setTab(k)}>
              {I.tabs[k]}
              {k === 'attention' && need > 0 && <span className="count">{need}</span>}
            </button>
          ))}
        </div>
      </PageHeader>
      {!canWrite && <ReadOnlyNote />}
      <ErrorMessage message={incidents.error && !incidents.data ? incidents.error : ''} onRetry={incidents.reload} />
      {!incidents.data ? (
        <Skeleton rows={3} />
      ) : shown.length === 0 ? (
        <Empty icon="shield-check" title={title}>
          {text}
        </Empty>
      ) : (
        <div className="stack">
          {shown.map((i) => (
            <IncidentCard key={i.id} incident={i} names={names} />
          ))}
        </div>
      )}
    </section>
  );
}

const UNDO = { quarantine_file: true, block_ip: true };
const LIVE = (a) => a.status === 'pending' || a.status === 'sent';

function Detail({ id }) {
  const { agents, incidents, canWrite } = useData();
  const [live, setLive] = useState(false);
  const { data: inc, error, reload } = usePoll(() => api.incident(id), live ? 5000 : 0);
  const [confirm, setConfirm] = useState(null); // {title, body, label, run}
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [all, setAll] = useState(false);
  const names = Object.fromEntries((agents.data || []).map((a) => [a.id, a.name]));

  const pending = Boolean(inc?.actions?.some(LIVE));
  if (pending !== live) setLive(pending); // poll every 5 s only while a device still has work to do

  async function act(fn) {
    setBusy(true);
    setErr('');
    try {
      await fn();
      await Promise.all([reload(), incidents.reload()]);
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  }

  if (!inc) {
    return (
      <section className="page">
        <a href="#/incidents" className="link-quiet">
          <Icon name="chevron-right" size={16} className="flip" />
          {I.backToList}
        </a>
        {error ? <ErrorMessage message={error || I.loadFailed} onRetry={reload} /> : <Skeleton rows={3} />}
      </section>
    );
  }

  const r = inc.report || {};
  const timeline = r.timeline || [];
  const shown = all ? timeline : timeline.slice(0, 15);
  const recs = (r.recommended_actions || []).filter((a) => a);
  const closed = inc.status === 'resolved' || inc.status === 'false_positive';
  const latest = (rec) => [...(inc.actions || [])].reverse().find((a) => a.kind === rec.kind && a.agent_id === rec.agent_id);

  return (
    <section className="page">
      <a href="#/incidents" className="link-quiet">
        <Icon name="chevron-right" size={16} className="flip" />
        {I.backToList}
      </a>
      <header className="page-header">
        <div>
          <h1 className="untrusted">{inc.title}</h1>
          <p className="alert-meta">
            <SeverityChip incident={inc} />
            <span className="dot-sep" aria-hidden="true" />
            <span className="chip">{inc.status_label}</span>
            <span className="dot-sep" aria-hidden="true" />
            <span className="untrusted">{I.onDevice(deviceNames(inc, names))}</span>
            <span className="dot-sep" aria-hidden="true" />
            <span>{I.warningSigns(inc.alert_count)}</span>
          </p>
        </div>
      </header>
      {!canWrite && <ReadOnlyNote />}
      <ErrorMessage message={err} />
      {r.narrative && <p className="lead untrusted">{r.narrative}</p>}

      <div className="section">
        <div className="section-head">
          <h2>{I.whatHappened}</h2>
        </div>
        {timeline.length === 0 ? (
          <p className="muted">{I.noTimeline}</p>
        ) : (
          <>
            <ol className="incident-timeline">
              {shown.map((t, n) => (
                <li key={n}>
                  <time dateTime={t.ts} className="muted small">
                    {formatTime(t.ts)}
                  </time>
                  <span className="untrusted">{t.text}</span>
                </li>
              ))}
            </ol>
            {timeline.length > 15 && (
              <button type="button" className="btn btn-quiet btn-sm" onClick={() => setAll((x) => !x)} aria-expanded={all}>
                {all ? I.showLess : I.showAll(timeline.length)}
              </button>
            )}
          </>
        )}
      </div>

      <div className="section">
        <div className="section-head">
          <h2>{I.recommend}</h2>
        </div>
        {recs.length === 0 && <p className="muted">{I.noRecommend}</p>}
        <div className="stack">
          {recs.map((rec) => {
            const a = latest(rec);
            const manual = rec.kind === 'review';
            return (
              <div key={rec.id} className="card incident-action">
                <h3 className="untrusted">{rec.label}</h3>
                {rec.target && (
                  <p className="small muted">
                    {rec.why && <span className="untrusted">{rec.why}: </span>}
                    <code className="untrusted">{rec.target}</code>
                  </p>
                )}
                <p className="small">
                  <b>{I.whatItDoes}.</b> <span className="untrusted">{rec.what_it_does}</span>
                </p>
                <p className="small">
                  <b>{I.isItSafe}</b> <span className="untrusted">{rec.is_it_safe}</span>
                </p>
                {manual ? (
                  <p className="small muted">{I.manualStep}</p>
                ) : a ? (
                  <ActionLine a={a} canWrite={canWrite} busy={busy} onUndo={() => setConfirm({ title: I.undoTitle, body: I.undoBody, label: I.undo, run: () => act(() => api.undoAction(a.id)) })} />
                ) : (
                  canWrite && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={busy}
                      onClick={() => setConfirm({ title: I.confirmTitle, body: I.confirmBody(rec.label), label: I.confirmYes, run: () => act(() => api.runAction(inc.id, rec.id)) })}
                    >
                      {I.run}
                    </button>
                  )
                )}
              </div>
            );
          })}
        </div>
      </div>

      {canWrite && (
        <div className="incident-buttons">
          {!closed && (
            <>
              <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => act(() => api.setIncidentStatus(inc.id, 'false_positive'))} title={I.fineHint}>
                <Icon name="check" size={16} />
                {I.fine}
              </button>
              <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => act(() => api.setIncidentStatus(inc.id, 'resolved'))}>
                {I.resolve}
              </button>
            </>
          )}
          {(closed || inc.status === 'auto_closed') && (
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => act(() => api.setIncidentStatus(inc.id, 'open'))}>
              <Icon name="refresh" size={16} />
              {I.reopen}
            </button>
          )}
        </div>
      )}

      <Technical inc={inc} r={r} />
      {confirm && (
        <ConfirmDialog title={confirm.title} body={confirm.body} confirmLabel={confirm.label} icon="shield-check" onConfirm={confirm.run} onClose={() => setConfirm(null)} />
      )}
    </section>
  );
}

function ActionLine({ a, canWrite, busy, onUndo }) {
  const st = I.actionStatus[a.status] || a.status;
  const bad = a.status === 'failed' || a.status === 'refused';
  return (
    <p className="incident-status" role="status">
      <span className={`chip tone-${bad ? 'danger' : a.status === 'done' ? 'ok' : 'muted'}`}>
        <Icon name={bad ? 'alert-triangle' : a.status === 'done' ? 'check-circle' : 'clock'} size={14} />
        {st}
      </span>
      {a.status === 'done' && UNDO[a.kind] && canWrite && (
        <button type="button" className="btn btn-quiet btn-sm" disabled={busy} onClick={onUndo}>
          {I.undo}
        </button>
      )}
    </p>
  );
}

function Technical({ inc, r }) {
  const [open, setOpen] = useState(false);
  const T = I.tech;
  const e = inc.entities || {};
  const t = r.technical || {};
  const hashes = (e.processes || []).map((p) => p.sha256).filter(Boolean);
  const rows = [
    [T.techniques, (t.techniques || []).map((x) => `${x.id} (${x.tactic})`).join(', ') || (inc.attack || []).join(', ')],
    [T.programs, (e.processes || []).map((p) => `${p.name || ''} ${p.exe || ''}`.trim()).join('\n')],
    [T.addresses, (e.ips || []).join(', ')],
    [T.domains, (e.domains || []).join(', ')],
    [T.files, (e.files || []).join('\n')],
    [T.hashes, hashes.join('\n')],
    [T.kinds, (t.kinds || []).join(', ')],
    [T.confidence, inc.confidence != null ? String(inc.confidence) : ''],
    [T.id, inc.id],
  ].filter(([, v]) => v);
  const tree = r.process_tree || [];
  return (
    <div>
      <button type="button" className="disclosure" aria-expanded={open} aria-controls="inc-tech" onClick={() => setOpen((o) => !o)}>
        <Icon name="chevron-right" size={16} className="disclosure-chevron" />
        {copy.common.technicalDetails}
      </button>
      {open && (
        <div id="inc-tech">
          <dl className="kv kv-tech">
            {rows.map(([k, v]) => (
              <div key={k} className="kv-wide">
                <dt>{k}</dt>
                <dd className="mono untrusted incident-pre">{v}</dd>
              </div>
            ))}
            {tree.length > 0 && (
              <div className="kv-wide">
                <dt>{T.tree}</dt>
                <dd className="mono untrusted incident-pre">
                  {tree.map((p) => `${'  '.repeat(p.depth || 0)}${p.name || '?'} (${p.pid})`).join('\n')}
                </dd>
              </div>
            )}
            {r.impact?.outbound_bytes > 0 && (
              <div className="kv-wide">
                <dt>{T.outbound}</dt>
                <dd className="mono">{humanBytes(r.impact.outbound_bytes)}</dd>
              </div>
            )}
          </dl>
        </div>
      )}
    </div>
  );
}
