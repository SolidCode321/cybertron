import { useEffect, useState } from 'react';
import { api, getToken, logout, LOGOUT_EVENT } from './api.js';
import Login from './views/Login.jsx';
import Overview from './views/Overview.jsx';
import Devices from './views/Devices.jsx';
import Flows from './views/Flows.jsx';
import Alerts from './views/Alerts.jsx';
import Rules from './views/Rules.jsx';

const VIEWS = {
  overview: { label: 'Overview', Component: Overview },
  devices: { label: 'Devices', Component: Devices },
  flows: { label: 'Flows', Component: Flows },
  alerts: { label: 'Alerts', Component: Alerts },
  rules: { label: 'Rules', Component: Rules },
};

function viewFromHash() {
  const key = window.location.hash.replace(/^#\/?/, '');
  return VIEWS[key] ? key : 'overview';
}

export default function App() {
  const [authed, setAuthed] = useState(() => Boolean(getToken()));
  const [view, setView] = useState(viewFromHash);
  const [user, setUser] = useState(null);

  useEffect(() => {
    const onHash = () => setView(viewFromHash());
    const onLogout = () => {
      setAuthed(false);
      setUser(null);
    };
    window.addEventListener('hashchange', onHash);
    window.addEventListener(LOGOUT_EVENT, onLogout);
    return () => {
      window.removeEventListener('hashchange', onHash);
      window.removeEventListener(LOGOUT_EVENT, onLogout);
    };
  }, []);

  useEffect(() => {
    if (!authed) return;
    api.me().then(setUser).catch(() => {});
  }, [authed]);

  if (!authed) return <Login onLoggedIn={() => setAuthed(true)} />;

  const { Component } = VIEWS[view];
  return (
    <div className="app">
      <header className="topbar">
        <div className="topbar-row">
          <span className="brand">CyberTron</span>
          <div className="user">
            <span className="user-email" title={user?.email}>{user?.email || ''}</span>
            <button type="button" className="btn btn-ghost" onClick={logout}>
              Log out
            </button>
          </div>
        </div>
        <nav className="tabs" aria-label="Main">
          {Object.entries(VIEWS).map(([key, v]) => (
            <a key={key} href={`#/${key}`} className="tab" aria-current={key === view ? 'page' : undefined}>
              {v.label}
            </a>
          ))}
        </nav>
      </header>
      <main className="content">
        <Component />
      </main>
    </div>
  );
}
