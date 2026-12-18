// Theme preference: 'system' (follow the device), 'light' or 'dark' (true black, for OLED).
// public/theme.js applies it before first paint; this module changes it at runtime.
import { useEffect, useState } from 'react';

const KEY = 'ct-theme';
const mq = () => window.matchMedia('(prefers-color-scheme: dark)');

export function getPref() {
  try {
    return localStorage.getItem(KEY) || 'system';
  } catch {
    return 'system';
  }
}

function resolve(pref) {
  return pref === 'dark' || (pref === 'system' && mq().matches) ? 'dark' : 'light';
}

/** Change the theme. With `origin` (an element), the new theme spreads from it in a circle. */
export function setPref(pref, origin) {
  try {
    localStorage.setItem(KEY, pref);
  } catch {
    /* private mode: still apply for this visit */
  }
  const root = document.documentElement;
  const next = resolve(pref);
  window.dispatchEvent(new CustomEvent('ct-theme', { detail: pref }));
  if (root.dataset.theme === next) return;
  const apply = () => {
    root.dataset.theme = next;
  };
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (!document.startViewTransition || reduced) {
    apply();
    return;
  }
  const r = origin?.getBoundingClientRect();
  root.style.setProperty('--vx', r ? `${r.left + r.width / 2}px` : '50%');
  root.style.setProperty('--vy', r ? `${r.top + r.height / 2}px` : '50%');
  root.classList.add('vt-theme');
  const vt = document.startViewTransition(apply);
  vt.ready.catch(() => {});
  vt.finished.catch(() => {}).finally(() => root.classList.remove('vt-theme'));
}

/** Current preference, kept in sync; also follows the OS while on 'system'. */
export function useThemePref() {
  const [pref, setState] = useState(getPref);
  useEffect(() => {
    const onChange = (e) => setState(e.detail);
    const onOs = () => {
      if (getPref() === 'system') document.documentElement.dataset.theme = resolve('system');
    };
    window.addEventListener('ct-theme', onChange);
    const m = mq();
    m.addEventListener('change', onOs);
    return () => {
      window.removeEventListener('ct-theme', onChange);
      m.removeEventListener('change', onOs);
    };
  }, []);
  return pref;
}
