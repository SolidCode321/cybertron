import { useEffect, useRef, useState } from 'react';
import Icon from '../icons.jsx';
import Logo from './Logo.jsx';
import { copy } from '../copy.js';
import { logout, logoutAll } from '../api.js';
import InviteDialog from './InviteDialog.jsx';
import DeleteAccountDialog from './DeleteAccountDialog.jsx';

export const NAV = [
  { key: 'home', label: copy.nav.home, icon: 'home' },
  { key: 'devices', label: copy.nav.devices, icon: 'laptop' },
  { key: 'warnings', label: copy.nav.warnings, icon: 'bell' },
  { key: 'activity', label: copy.nav.activity, icon: 'activity' },
  { key: 'rules', label: copy.nav.rules, icon: 'rules' },
];

function NavLinks({ view, newCount, className }) {
  return (
    <ul className={className}>
      {NAV.map((n) => (
        <li key={n.key}>
          <a href={`#/${n.key}`} className="nav-link" aria-current={n.key === view ? 'page' : undefined}>
            <span className="nav-icon">
              <Icon name={n.icon} />
              {n.key === 'warnings' && newCount > 0 && (
                <span className="nav-badge" aria-label={copy.nav.newWarnings(newCount)}>
                  {newCount > 99 ? '99+' : newCount}
                </span>
              )}
            </span>
            <span className="nav-label">{n.label}</span>
          </a>
        </li>
      ))}
    </ul>
  );
}

function AccountMenu({ email }) {
  const [open, setOpen] = useState(false);
  const [dialog, setDialog] = useState(null); // 'invite' | 'delete' | null
  const wrap = useRef(null);
  const button = useRef(null);
  const first = useRef(null);

  useEffect(() => {
    if (!open) return undefined;
    first.current?.focus();
    const onDown = (e) => {
      if (!wrap.current?.contains(e.target)) setOpen(false);
    };
    const onKey = (e) => {
      if (e.key === 'Escape') {
        setOpen(false);
        button.current?.focus();
      }
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const initial = (email || '?').charAt(0).toUpperCase();

  return (
    <div className="account" ref={wrap}>
      <button
        ref={button}
        type="button"
        className="account-btn"
        aria-haspopup="true"
        aria-expanded={open}
        aria-controls="account-menu"
        aria-label={copy.nav.account}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="avatar" aria-hidden="true">
          {initial}
        </span>
        <Icon name="chevron-down" size={16} className="account-chevron" />
      </button>
      {open && (
        <div
          id="account-menu"
          className="account-menu"
          onBlur={(e) => {
            if (!wrap.current?.contains(e.relatedTarget)) setOpen(false);
          }}
        >
          <div className="account-who">
            <span className="small muted">{copy.nav.signedInAs}</span>
            <span className="account-email">{email || '—'}</span>
          </div>
          <button
            ref={first}
            type="button"
            className="menu-item"
            onClick={() => {
              setOpen(false);
              setDialog('invite');
            }}
          >
            <Icon name="user" />
            {copy.nav.invite}
          </button>
          <button type="button" className="menu-item" onClick={logout}>
            <Icon name="log-out" />
            {copy.nav.signOut}
          </button>
          <button type="button" className="menu-item" onClick={logoutAll}>
            <Icon name="log-out" />
            {copy.nav.signOutEverywhere}
          </button>
          <div className="menu-sep" role="separator" />
          <button
            type="button"
            className="menu-item menu-item-danger"
            onClick={() => {
              setOpen(false);
              setDialog('delete');
            }}
          >
            <Icon name="trash" />
            {copy.nav.deleteAccount}
          </button>
        </div>
      )}
      {dialog === 'invite' && <InviteDialog onClose={() => setDialog(null)} />}
      {dialog === 'delete' && <DeleteAccountDialog onClose={() => setDialog(null)} />}
    </div>
  );
}

export default function Nav({ view, email, newCount }) {
  return (
    <>
      <header className="topbar">
        <div className="topbar-inner">
          <a href="#/home" className="brand" aria-label={`${copy.brand} — ${copy.nav.home}`}>
            <Logo size={32} />
            <span className="brand-name">{copy.brand}</span>
          </a>
          <nav aria-label={copy.nav.label} className="nav-desktop">
            <NavLinks view={view} newCount={newCount} className="nav-list" />
          </nav>
          <AccountMenu email={email} />
        </div>
      </header>
      <nav aria-label={copy.nav.label} className="nav-mobile">
        <NavLinks view={view} newCount={newCount} className="nav-list-mobile" />
      </nav>
    </>
  );
}
