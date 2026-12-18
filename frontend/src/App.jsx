import { useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { api, LOGOUT_EVENT } from './api.js';
import { DataProvider, useData } from './data.jsx';
import Nav from './components/Nav.jsx';
import Login from './views/Login.jsx';
import Home from './views/Home.jsx';
import Devices from './views/Devices.jsx';
import Warnings from './views/Warnings.jsx';
import Activity from './views/Activity.jsx';
import Rules from './views/Rules.jsx';
import { copy } from './copy.js';
import Site, { usePublicRoute } from './site/index.jsx';

const VIEWS = { home: Home, devices: Devices, warnings: Warnings, activity: Activity, rules: Rules };
// Old Phase 1a/1b hashes keep working.
const ALIASES = { overview: 'home', alerts: 'warnings', flows: 'activity' };

function viewFromHash() {
  const key = window.location.hash.replace(/^#\/?/, '').split(/[/?]/)[0];
  const k = ALIASES[key] || key;
  return VIEWS[k] ? k : 'home';
}

export default function App() {
  // null = still asking the server whether our session cookie is valid.
  const [authed, setAuthed] = useState(null);
  const siteRoute = usePublicRoute(); // public marketing/info pages

  useEffect(() => {
    let alive = true;
    api
      .me()
      .then(() => alive && setAuthed(true))
      .catch(() => alive && setAuthed(false));
    const onLogout = () => setAuthed(false);
    window.addEventListener(LOGOUT_EVENT, onLogout);
    return () => {
      alive = false;
      window.removeEventListener(LOGOUT_EVENT, onLogout);
    };
  }, []);

  if (authed === null) {
    return (
      <main className="auth" aria-busy="true">
        <span className="sr-only">{copy.common.loading}</span>
      </main>
    );
  }
  // Signed-in visitors on '#/' go to Home; the other public pages stay reachable.
  if (siteRoute !== null && (!authed || siteRoute !== '')) return <Site route={siteRoute} authed={authed} />;
  if (!authed) return <Login onLoggedIn={() => setAuthed(true)} />;
  return (
    <DataProvider>
      <Shell />
    </DataProvider>
  );
}

function Shell() {
  const [view, setView] = useState(viewFromHash);
  const [user, setUser] = useState(null);
  const main = useRef(null);
  const viewRef = useRef(view);
  viewRef.current = view;
  const { alerts } = useData();
  const newCount = (alerts.data || []).filter((a) => a.status === 'open').length;

  useEffect(() => {
    const onHash = () => {
      const next = viewFromHash();
      const go = () => {
        flushSync(() => setView(next));
        window.scrollTo(0, 0);
        main.current?.focus({ preventScroll: true }); // announce page change to screen readers
      };
      // Pages cross-fade and rise in on a spring (View Transitions), unless motion is reduced.
      const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (!document.startViewTransition || reduced || next === viewRef.current) {
        go();
        return;
      }
      const vt = document.startViewTransition(go);
      vt.ready.catch(() => {});
      vt.finished.catch(() => {});
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    api.me().then(setUser).catch(() => {});
  }, []);

  useEffect(() => {
    const label = { home: copy.nav.home, devices: copy.nav.devices, warnings: copy.nav.warnings, activity: copy.nav.activity, rules: copy.nav.rules }[view];
    document.title = newCount > 0 ? `(${newCount}) ${label} · ${copy.brand}` : `${label} · ${copy.brand}`;
  }, [view, newCount]);

  const View = VIEWS[view];
  return (
    <div className="app">
      <a href="#main" className="skip-link" onClick={(e) => { e.preventDefault(); main.current?.focus(); }}>
        {copy.nav.skip}
      </a>
      <Nav view={view} email={user?.email} newCount={newCount} />
      <main id="main" className="content" ref={main} tabIndex={-1}>
        <View />
      </main>
    </div>
  );
}
