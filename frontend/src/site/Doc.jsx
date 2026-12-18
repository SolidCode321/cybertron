import { useEffect, useState } from 'react';
import Icon from '../icons.jsx';
import CopyButton from '../components/CopyButton.jsx';

function Blocks({ body, id }) {
  return body.map((b, i) => {
    if (typeof b === 'string') return <p key={i}>{b}</p>;
    if (b.h) return <h3 key={i}>{b.h}</h3>;
    if (b.ul) return <ul key={i}>{b.ul.map((x) => <li key={x}>{x}</li>)}</ul>;
    if (b.code) {
      const cid = `${id}-code-${i}`;
      return (
        <div key={i} className="doc-code">
          <pre id={cid} className="codebox" tabIndex={0}>{b.code}</pre>
          <CopyButton text={b.code} targetId={cid} className="btn btn-secondary btn-sm" />
        </div>
      );
    }
    return null;
  });
}

/** Long text page: sticky contents on wide screens, a plain list on top on phones. */
export default function Doc({ page, toc }) {
  const [active, setActive] = useState(page.sections[0].id);
  useEffect(() => {
    document.title = page.title;
    const io = new IntersectionObserver(
      (es) => es.forEach((e) => e.isIntersecting && setActive(e.target.id)),
      { rootMargin: '-15% 0px -75% 0px' },
    );
    page.sections.forEach((s) => { const el = document.getElementById(s.id); el && io.observe(el); });
    return () => io.disconnect();
  }, [page]);

  return (
    <div className="site-wrap doc">
      <header className="doc-head">
        <h1>{page.h1}</h1>
        {page.lead && <p className="page-lead">{page.lead}</p>}
        {page.draft && (
          <div className="notice notice-draft" role="note">
            <Icon name="info" />
            <p>{page.draft}</p>
          </div>
        )}
        {page.updated && <p className="small muted">{page.updated}</p>}
      </header>
      <div className="doc-grid">
        {toc && (
          <nav className="doc-toc" aria-label={toc}>
            <p className="doc-toc-title">{toc}</p>
            <ul>
              {page.sections.map((s) => (
                <li key={s.id}>
                  <a href={`#${s.id}`} aria-current={active === s.id ? 'location' : undefined} onClick={(e) => { e.preventDefault(); document.getElementById(s.id)?.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); }}>
                    {s.title}
                  </a>
                </li>
              ))}
            </ul>
          </nav>
        )}
        <div className="doc-body">
          {page.sections.map((s) => (
            <section key={s.id} id={s.id} className="doc-section">
              <h2>{s.title}</h2>
              <Blocks body={s.body} id={s.id} />
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}
