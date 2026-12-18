import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import Icon from '../icons.jsx';
import Logo from './Logo.jsx';
import { copy } from '../copy.js';
import { logout, logoutAll } from '../api.js';
import { setPref, useThemePref } from '../theme.js';
import InviteDialog from './InviteDialog.jsx';
import DeleteAccountDialog from './DeleteAccountDialog.jsx';

export const NAV = [
  { key: 'home', label: copy.nav.home, icon: 'home' },
  { key: 'devices', label: copy.nav.devices, icon: 'laptop' },
  { key: 'warnings', label: copy.nav.warnings, icon: 'bell' },
  { key: 'activity', label: copy.nav.activity, icon: 'activity' },
  { key: 'rules', label: copy.nav.rules, short: 'Rules', icon: 'rules' },
];

// Desktop sidebar only; on phones these live in the account menu.
const EXTRA = [{ key: 'settings', label: copy.more.settings, icon: 'settings' }];
const ADMIN = { key: 'admin', label: copy.more.admin, icon: 'shield' };

const THEMES = [
  { key: 'system', label: 'Match my device', icon: 'monitor' },
  { key: 'light', label: 'Light', icon: 'sun' },
  { key: 'dark', label: 'Dark', icon: 'moon' },
];

/** Moves a highlight pill to the current link, so it glides between pages. */
function usePill(listRef, view, axis) {
  const [style, setStyle] = useState(null);
  useLayoutEffect(() => {
    const place = () => {
      const list = listRef.current;
      const a = list?.querySelector('[aria-current="page"]');
      if (!a) return setStyle(null);
      // Measure against the list itself (links sit in positioned <li>s, so offsetLeft is 0).
      const r = a.getBoundingClientRect();
      const l = list.getBoundingClientRect();
      setStyle(
        axis === 'y'
          ? { transform: `translateY(${r.top - l.top}px)`, height: r.height }
          : { transform: `translateX(${r.left - l.left}px)`, width: r.width },
      );
    };
    place();
    window.addEventListener('resize', place);
    return () => window.removeEventListener('resize', place);
  }, [listRef, view, axis]);
  return style;
}

function NavLinks({ view, newCount, className, mobile, isAdmin }) {
  const ref = useRef(null);
  const pill = usePill(ref, view, mobile ? 'x' : 'y');
  return (
    <ul className={className} ref={ref}>
      {pill && <li className="nav-pill" style={pill} aria-hidden="true" />}
      {(mobile ? NAV : [...NAV, ...(isAdmin ? [...EXTRA, ADMIN] : EXTRA)]).map((n) => (
        <li key={n.key}>
          <a href={`#/${n.key}`} className="nav-link" aria-current={n.key === view ? 'page' : undefined}>
            <span className="nav-icon">
              <Icon name={n.icon} />
              {mobile && n.key === 'warnings' && newCount > 0 && (
                <span className="nav-badge" aria-hidden="true">
                  {newCount > 99 ? '99+' : newCount}
                </span>
              )}
            </span>
            <span className="nav-label">{mobile ? n.short || n.label : n.label}</span>
            {!mobile && n.key === 'warnings' && newCount > 0 && (
              <span className="nav-count" aria-label={copy.nav.newWarnings(newCount)}>
                {newCount > 99 ? '99+' : newCount}
              </span>
            )}
            {mobile && n.key === 'warnings' && newCount > 0 && <span className="sr-only">{copy.nav.newWarnings(newCount)}</span>}
          </a>
        </li>
      ))}
    </ul>
  );
}

function ThemeSwitch() {
  const pref = useThemePref();
  return (
    <div className="theme-row">
      <span>Theme</span>
      <div className="segmented segmented-icons" role="group" aria-label="Theme">
        {THEMES.map((t) => (
          <button
            key={t.key}
            type="button"
            aria-pressed={pref === t.key}
            aria-label={t.label}
            title={t.label}
            onClick={(e) => setPref(t.key, e.currentTarget)}
          >
            <Icon name={t.icon} size={16} />
          </button>
        ))}
      </div>
    </div>
  );
}

function AccountMenu({ email, compact, isAdmin, canWrite }) {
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
    <div className={`account ${compact ? 'account-compact' : 'account-side'}`} ref={wrap}>
      <button
        ref={button}
        type="button"
        className="account-btn"
        aria-haspopup="true"
        aria-expanded={open}
        aria-controls={compact ? 'account-menu-m' : 'account-menu'}
        aria-label={copy.nav.account}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="avatar" aria-hidden="true">
          {initial}
        </span>
        {!compact && (
          <>
            <span className="account-who-inline">
              <b>{copy.nav.account}</b>
              <span className="untrusted">{email || '—'}</span>
            </span>
            <Icon name="chevrons-up-down" size={16} className="account-chevron" />
          </>
        )}
      </button>
      {open && (
        <div
          id={compact ? 'account-menu-m' : 'account-menu'}
          className="account-menu"
          onBlur={(e) => {
            if (!wrap.current?.contains(e.relatedTarget)) setOpen(false);
          }}
        >
          <div className="account-who">
            <span className="small muted">{copy.nav.signedInAs}</span>
            <span className="account-email untrusted">{email || '—'}</span>
          </div>
          <ThemeSwitch />
          <div className="menu-sep" role="separator" />
          {compact && (
            <>
              <a ref={first} href="#/settings" className="menu-item" onClick={() => setOpen(false)}>
                <Icon name="settings" />
                {copy.more.settings}
              </a>
              {isAdmin && (
                <a href="#/admin" className="menu-item" onClick={() => setOpen(false)}>
                  <Icon name="shield" />
                  {copy.more.admin}
                </a>
              )}
            </>
          )}
          {canWrite && (
            <button
              ref={compact ? undefined : first}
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
          )}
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

export default function Nav({ view, email, newCount, isAdmin, canWrite }) {
  return (
    <>
      <aside className="sidebar" aria-label={copy.brand}>
        <a href="#/home" className="brand" aria-label={`${copy.brand} — ${copy.nav.home}`}>
          <Logo size={26} />
          <span className="brand-name">{copy.brand}</span>
        </a>
        <nav aria-label={copy.nav.label} className="nav-desktop">
          <NavLinks view={view} newCount={newCount} className="nav-list" isAdmin={isAdmin} />
        </nav>
        <AccountMenu email={email} canWrite={canWrite} />
      </aside>
      <header className="topbar">
        <a href="#/home" className="brand" aria-label={`${copy.brand} — ${copy.nav.home}`}>
          <Logo size={26} />
          <span className="brand-name">{copy.brand}</span>
        </a>
        <AccountMenu email={email} compact isAdmin={isAdmin} canWrite={canWrite} />
      </header>
      <nav aria-label={copy.nav.label} className="nav-mobile">
        <NavLinks view={view} newCount={newCount} className="nav-list-mobile" mobile />
      </nav>
    </>
  );
}
