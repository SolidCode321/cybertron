import { useEffect } from 'react';
import Icon from '../icons.jsx';
import { Chip, SeverityTag } from '../components/Chips.jsx';
import { site } from '../site-copy.js';

const H = site.home;

function Preview() {
  const s = H.sample;
  return (
    <figure className="preview" aria-label={H.previewTitle}>
      <div className="preview-tag"><Chip tone="muted">{H.previewLabel}</Chip></div>
      <div className="preview-status">
        <span className="alert-icon tone-warn" aria-hidden="true"><Icon name="alert-triangle" size={22} /></span>
        <div>
          <p className="preview-big">{s.status}</p>
          <p className="small muted">{s.statusText}</p>
        </div>
      </div>
      <div className="card preview-alert">
        <h3>{s.headline}</h3>
        <p className="alert-meta">
          <SeverityTag severity="medium" />
          <span className="dot-sep" aria-hidden="true" />
          <span>{s.device}</span>
          <span className="dot-sep" aria-hidden="true" />
          <span>{s.when}</span>
        </p>
        <p className="alert-meta">{s.repeats}</p>
        <div className="preview-step">
          <p className="small muted">{s.stepLabel}</p>
          <p>{s.step}</p>
        </div>
        <div className="preview-actions" aria-hidden="true">
          <span className="btn btn-secondary btn-sm">{s.alwaysWarn}</span>
          <span className="btn btn-secondary btn-sm">{s.fine}</span>
        </div>
      </div>
      <figcaption className="small muted">{H.previewCaption}</figcaption>
    </figure>
  );
}

export default function Landing() {
  useEffect(() => { document.title = H.title; }, []);
  return (
    <>
      <section className="site-wrap lp-hero">
        <div className="hero-text">
          <p className="eyebrow">{H.eyebrow}</p>
          <h1>{H.h1}</h1>
          <p className="lp-lead">{H.lead}</p>
          <div className="hero-cta">
            <a href="#/register" className="btn btn-primary btn-lg">{H.ctaPrimary}</a>
            <a href="#how" className="btn btn-quiet btn-lg" onClick={(e) => { e.preventDefault(); document.getElementById('how')?.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); }}>{H.ctaSecondary}</a>
          </div>
          <p className="small muted">{H.note}</p>
        </div>
        <Preview />
      </section>

      <section id="how" className="site-wrap band">
        <h2>{H.how.h2}</h2>
        <p className="band-lead">{H.how.lead}</p>
        <ol className="how-steps">
          {H.how.steps.map((s, i) => (
            <li key={s.title} className="how-step">
              <span className="step-icon" aria-hidden="true"><Icon name={s.icon} size={22} /></span>
              <span className="step-n small muted">{i + 1}</span>
              <h3>{s.title}</h3>
              <p>{s.text}</p>
            </li>
          ))}
        </ol>
      </section>

      <section className="site-wrap band">
        <h2>{H.layers.h2}</h2>
        <div className="cols-3">
          {H.layers.items.map((l) => (
            <div key={l.title} className="col">
              <h3>{l.title}</h3>
              <p>{l.text}</p>
            </div>
          ))}
        </div>
        <p className="band-note">{H.layers.adaptive}</p>
      </section>

      <section className="site-wrap band split">
        <div>
          <h2>{H.watches.h2}</h2>
          <ul className="ticks">
            {H.watches.items.map((t) => (
              <li key={t}><Icon name="check" size={18} />{t}</li>
            ))}
          </ul>
        </div>
        <div>
          <h2>{H.privacy.h2}</h2>
          <p>{H.privacy.lead}</p>
          <ul className="ticks">
            {H.privacy.points.map((t) => (
              <li key={t}><Icon name="shield-check" size={18} />{t}</li>
            ))}
          </ul>
          <a href="#/security" className="link-quiet">{H.privacy.link}<Icon name="arrow-right" size={16} /></a>
        </div>
      </section>

      <section className="site-wrap band">
        <h2>{H.results.h2}</h2>
        <p className="band-lead">{H.results.lead}</p>
        <dl className="results">
          {H.results.items.map((r) => (
            <div key={r.value} className="result">
              <dt>{r.value}</dt>
              <dd>{r.label}</dd>
            </div>
          ))}
        </dl>
        <p className="small muted">{H.results.foot}</p>
      </section>

      <section className="site-wrap band">
        <h2>{H.devices.h2}</h2>
        <p className="device-line"><Icon name="terminal" size={20} />{H.devices.text}</p>
      </section>

      <section className="site-wrap final">
        <h2>{H.final.h2}</h2>
        <p>{H.final.text}</p>
        <div className="hero-cta">
          <a href="#/register" className="btn btn-primary btn-lg">{H.final.cta}</a>
          <a href="#/login" className="btn btn-quiet btn-lg">{H.final.signIn}</a>
        </div>
      </section>
    </>
  );
}
