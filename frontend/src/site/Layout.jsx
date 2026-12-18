import { useEffect, useState } from 'react';
import Logo from '../components/Logo.jsx';
import Icon from '../icons.jsx';
import { REPO, site } from '../site-copy.js';

const N = site.nav;
const LINKS = [
  ['#/', N.product, ''],
  ['#/pricing', N.pricing, 'pricing'],
  ['#/docs', N.docs, 'docs'],
  ['#/security', N.security, 'security'],
];

export default function Layout({ route, authed, children }) {
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [route]);
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);

  const links = LINKS.map(([href, label, key]) => (
    <a key={href} href={href} className="site-link" aria-current={route === key ? 'page' : undefined}>
      {label}
    </a>
  ));
  return (
    <div className="site">
      <a href="#site-main" className="skip-link" onClick={(e) => { e.preventDefault(); document.getElementById('site-main')?.focus(); }}>
        {N.skip}
      </a>
      <header className="site-header">
        <div className="site-bar">
          <a href={authed ? '#/home' : '#/'} className="brand" aria-label={site.brand}>
            <Logo size={26} />
            <span className="brand-name">{site.brand}</span>
          </a>
          <nav className="site-nav" aria-label={N.label}>
            {links}
          </nav>
          <div className="site-actions">
            {authed ? (
              <a href="#/home" className="btn btn-primary btn-sm">Open dashboard</a>
            ) : (
              <>
                <a href="#/login" className="btn btn-quiet btn-sm site-signin">{N.signIn}</a>
                <a href="#/register" className="btn btn-primary btn-sm">{N.start}</a>
              </>
            )}
            <button type="button" className="btn btn-quiet btn-sm site-burger" aria-expanded={open} aria-controls="site-drawer" aria-label={open ? N.close : N.menu} onClick={() => setOpen((o) => !o)}>
              <Icon name={open ? 'x' : 'list'} />
            </button>
          </div>
        </div>
        {open && (
          <nav id="site-drawer" className="site-drawer" aria-label={N.label}>
            {links}
            {!authed && <a href="#/login" className="site-link">{N.signIn}</a>}
          </nav>
        )}
      </header>
      <main id="site-main" tabIndex={-1} className="site-main" key={route}>
        {children}
      </main>
      <footer className="site-footer">
        <div className="site-wrap site-foot">
          <p className="small muted">{site.footer.note}</p>
          <nav aria-label={site.footer.label} className="site-foot-links">
            <a href="#/terms">{site.footer.legal}</a>
            <a href="#/privacy">{site.footer.privacy}</a>
            <a href="#/status">{site.footer.status}</a>
            <a href="#/security">{site.footer.security}</a>
            <a href={REPO} target="_blank" rel="noopener noreferrer">{site.footer.github}</a>
          </nav>
        </div>
      </footer>
    </div>
  );
}
