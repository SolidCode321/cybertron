import { useCallback, useEffect, useState } from 'react';
import Icon from '../icons.jsx';
import { site } from '../site-copy.js';

const S = site.status;
const TONE = { ok: 'ok', degraded: 'warn', down: 'danger', unreachable: 'warn', loading: 'muted' };
const ICON = { ok: 'check-circle', degraded: 'alert-triangle', down: 'alert-octagon', unreachable: 'info', loading: 'clock' };

function compState(v) {
  if (v === true || v === 'ok' || v === 'up') return 'ok';
  if (v === 'degraded') return 'degraded';
  if (v === false || v === 'down') return 'down';
  return 'unknown';
}

export default function StatusPage() {
  const [data, setData] = useState(null);
  const [state, setState] = useState('loading');
  const [checked, setChecked] = useState(null);

  const load = useCallback(async (signal) => {
    try {
      const opts = { signal, headers: { Accept: 'application/json' } };
      const r = await fetch('/api/v1/status', opts);
      let d;
      if (r.status === 404) {
        // Consoles without GET /status: fall back to /health ({status, db, redis}; 503 when degraded).
        const h = await (await fetch('/api/v1/health', opts)).json();
        d = { status: h.status, components: { api: true, database: h.db, queue: h.redis } };
      } else {
        if (!r.ok) throw new Error('bad');
        d = await r.json();
      }
      setData(d);
      setState(['ok', 'degraded', 'down'].includes(d.status) ? d.status : 'unreachable');
      setChecked(new Date(d.checked_at || Date.now()));
    } catch (e) {
      if (e?.name === 'AbortError') return;
      setState('unreachable');
      setChecked(new Date());
    }
  }, []);

  useEffect(() => {
    document.title = S.title;
    const ctl = new AbortController();
    load(ctl.signal);
    const t = setInterval(() => load(ctl.signal), 30000);
    return () => { ctl.abort(); clearInterval(t); };
  }, [load]);

  const [title, text] = S.states[state];
  const comps = state === 'unreachable' ? null : data?.components;
  return (
    <div className="site-wrap doc status-page">
      <header className="doc-head">
        <h1>{S.h1}</h1>
        <p className="page-lead">{S.lead}</p>
      </header>
      <div className={`card status-hero tone-${TONE[state]}`} role="status">
        <span className="alert-icon" aria-hidden="true"><Icon name={ICON[state]} size={24} /></span>
        <div>
          <h2>{title}</h2>
          {text && <p>{text}</p>}
        </div>
      </div>
      {comps && (
        <ul className="card status-list">
          {Object.keys(S.names).map((k) => {
            const c = compState(comps[k]);
            return (
              <li key={k}>
                <span>{S.names[k]}</span>
                <span className={`tag tone-${c === 'ok' ? 'ok' : c === 'unknown' ? 'muted' : c === 'degraded' ? 'warn' : 'danger'}`}>
                  <Icon name={c === 'ok' ? 'check-circle' : c === 'unknown' ? 'info' : 'alert-triangle'} size={16} />
                  {S.component[c]}
                </span>
              </li>
            );
          })}
        </ul>
      )}
      <p className="small muted">
        {data?.model_version && state !== 'unreachable' && <>{S.model}: {data.model_version} · </>}
        {checked && <>{S.checked}: <time dateTime={checked.toISOString()}>{checked.toLocaleTimeString()}</time></>}
      </p>
      <p><button type="button" className="btn btn-secondary btn-sm" onClick={() => load()}>{S.retry}</button></p>
    </div>
  );
}
