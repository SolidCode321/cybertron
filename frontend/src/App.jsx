import { useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { api, LOGOUT_EVENT } from './api.js';
import { DataProvider, useData } from './data.jsx';
import Nav from './components/Nav.jsx';
import Login from './views/Login.jsx';
import Home from './views/Home.jsx';
import Devices from './views/Devices.jsx';
import Incidents from './views/Incidents.jsx';
import Warnings from './views/Warnings.jsx';
import Activity from './views/Activity.jsx';
import Rules from './views/Rules.jsx';
import Settings from './views/Settings.jsx';
import Admin from './views/Admin.jsx';
import { ForgotPassword, ResetPassword, VerifyEmail, JoinHousehold } from './views/AuthPages.jsx';
import VerifyBanner from './components/VerifyBanner.jsx';
import { copy } from './copy.js';
import Site, { usePublicRoute } from './site/index.jsx';

const VIEWS = { home: Home, devices: Devices, incidents: Incidents, warnings: Warnings, activity: Activity, rules: Rules, settings: Settings, admin: Admin };
// Old Phase 1a/1b hashes keep working.
const ALIASES = { overview: 'home', alerts: 'warnings', flows: 'activity' };

function viewFromHash() {
  const key = window.location.hash.replace(/^#\/?/, '').split(/[/?]/)[0];
  const k = ALIASES[key] || key;
  return VIEWS[k] ? k : 'home';
}

// Account pages that work signed in or out (links from emails). Kept apart from the app views.
const PAGES = { 'forgot-password': ForgotPassword, 'reset-password': ResetPassword, 'verify-email': VerifyEmail, join: JoinHousehold };

function pageFromHash() {
  const key = window.location.hash.replace(/^#\/?/, '').split(/[/?]/)[0];
  return PAGES[key] ? key : null;
}

export default function App() {
  // null = still asking the server whether our session cookie is valid.
  const [authed, setAuthed] = useState(null);
  const [page, setPage] = useState(pageFromHash);
  const siteRoute = usePublicRoute(); // public marketing/info pages

  useEffect(() => {
    let alive = true;
    api
      .me()
      .then(() => alive && setAuthed(true))
      .catch(() => alive && setAuthed(false));
    const onLogout = () => setAuthed(false);
    const onHash = () => setPage(pageFromHash());
    window.addEventListener(LOGOUT_EVENT, onLogout);
    window.addEventListener('hashchange', onHash);
    return () => {
      alive = false;
      window.removeEventListener(LOGOUT_EVENT, onLogout);
      window.removeEventListener('hashchange', onHash);
    };
  }, []);

  if (authed === null) {
    return (
      <main className="auth" aria-busy="true">
        <span className="sr-only">{copy.common.loading}</span>
      </main>
    );
  }
  const Page = PAGES[page];
  // Links from emails work whether or not this browser is signed in.
  if (page === 'join' || page === 'verify-email' || page === 'reset-password') return <Page authed={authed} onLoggedIn={() => setAuthed(true)} />;
  if (!authed && page) return <Page />;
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
  const main = useRef(null);
  const viewRef = useRef(view);
  viewRef.current = view;
  const { alerts, me, canWrite } = useData();
  const [, setTick] = useState(0); // re-render on sub-route changes (settings tabs)
  const user = me.data;
  const newCount = (alerts.data || []).filter((a) => a.status === 'open').length;

  useEffect(() => {
    const onHash = () => {
      const next = viewFromHash();
      const go = () => {
        flushSync(() => {
          setView(next);
          setTick((t) => t + 1);
        });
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
    const label = { home: copy.nav.home, devices: copy.nav.devices, incidents: copy.nav.incidents, warnings: copy.nav.warnings, activity: copy.nav.activity, rules: copy.nav.rules, settings: copy.more.settings, admin: copy.more.admin }[view];
    document.title = newCount > 0 ? `(${newCount}) ${label} · ${copy.brand}` : `${label} · ${copy.brand}`;
  }, [view, newCount]);

  const View = view === 'admin' && !user?.is_admin ? Home : VIEWS[view];
  return (
    <div className="app">
      <a href="#main" className="skip-link" onClick={(e) => { e.preventDefault(); main.current?.focus(); }}>
        {copy.nav.skip}
      </a>
      <Nav view={view} email={user?.email} newCount={newCount} isAdmin={Boolean(user?.is_admin)} canWrite={canWrite} />
      <main id="main" className="content" ref={main} tabIndex={-1}>
        <VerifyBanner me={user} />
        <View />
      </main>
    </div>
  );
}
