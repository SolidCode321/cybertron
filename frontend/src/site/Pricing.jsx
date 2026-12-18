import { useEffect, useState } from 'react';
import Icon from '../icons.jsx';
import { FALLBACK_PLANS, site } from '../site-copy.js';

const P = site.pricing;

// The API may send a list or an object keyed by plan; anything unusable falls back to the contract table.
function normalise(data) {
  const list = Array.isArray(data) ? data : data && typeof data === 'object' ? Object.entries(data.plans || data).map(([key, v]) => ({ key, ...v })) : [];
  const out = FALLBACK_PLANS.map((f) => {
    const p = list.find((x) => (x.key || x.plan || x.name || '').toLowerCase() === f.key);
    if (!p) return f;
    const num = (v, d) => (Number.isFinite(Number(v)) ? Number(v) : d);
    const limits = p.limits || p;
    return {
      ...f,
      price: num(String(p.price ?? '').replace(/[^\d.]/g, '') || undefined, f.price), // API sends '€4 / month'
      devices: num(limits.devices, f.devices),
      history_days: num(limits.history_days, f.history_days),
      members: num(limits.members ?? limits.extra_members, f.members),
      webhooks: typeof limits.webhooks === 'boolean' ? limits.webhooks : f.webhooks,
    };
  });
  return out;
}

function Row({ label, children }) {
  return (
    <li><span className="muted">{label}</span><span>{children}</span></li>
  );
}

export default function Pricing() {
  const [plans, setPlans] = useState(FALLBACK_PLANS);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    document.title = P.title;
    const ctl = new AbortController();
    fetch('/api/v1/plans', { signal: ctl.signal, headers: { Accept: 'application/json' } })
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((d) => setPlans(normalise(d)))
      .catch((e) => e?.name !== 'AbortError' && setFailed(true));
    return () => ctl.abort();
  }, []);

  return (
    <div className="site-wrap doc">
      <header className="doc-head">
        <h1>{P.h1}</h1>
        <p className="page-lead">{P.lead}</p>
        <div className="notice notice-draft" role="note"><Icon name="info" /><p>{P.preview}</p></div>
      </header>
      <ul className="plans">
        {plans.map((p) => (
          <li key={p.key} className={`card plan${p.key === 'home' ? ' plan-feature' : ''}`}>
            <h2>{p.name}</h2>
            {p.key === 'home' && <span className="small plan-badge">{P.popular}</span>}
            <p className="plan-price">
              {p.price === 0 ? P.free : `€${p.price}`}
              {p.price > 0 && <span className="small muted">{P.perMonth}</span>}
            </p>
            <ul className="plan-rows">
              <Row label={P.rows.devices}>{p.devices}</Row>
              <Row label={P.rows.history}>{P.days(p.history_days)}</Row>
              <Row label={P.rows.members}>{p.members}</Row>
              <Row label={P.rows.webhooks}>
                {p.webhooks ? <span className="inline-ic"><Icon name="check" size={16} />{P.yes}</span> : <span className="muted">{P.no}</span>}
              </Row>
            </ul>
            <a href="#/register" className={`btn ${p.key === 'home' ? 'btn-primary' : 'btn-secondary'}`}>{P.cta}</a>
          </li>
        ))}
      </ul>
      {failed && <p className="small muted">{P.loadFailed}</p>}
      <section className="doc-section faq">
        <h2>{P.faqH}</h2>
        {P.faq.map(([q, a]) => (
          <details key={q}>
            <summary>{q}<Icon name="chevron-down" size={18} /></summary>
            <p>{a}</p>
          </details>
        ))}
      </section>
    </div>
  );
}
