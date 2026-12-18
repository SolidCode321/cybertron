import { useState } from 'react';
import { copy } from '../../copy.js';

// Runs one async action and tracks busy / error / success message. Resolves to the result
// (or `true` when it returns nothing), and to `undefined` when it failed.
export function useAction() {
  const [state, setState] = useState({ busy: false, error: '', ok: '' });
  async function run(fn, ok = copy.more.saved) {
    setState({ busy: true, error: '', ok: '' });
    try {
      const r = await fn();
      setState({ busy: false, error: '', ok });
      return r ?? true;
    } catch (e) {
      setState({ busy: false, error: e.message, ok: '' });
      return undefined;
    }
  }
  return [state, run];
}

export function download(filename, text, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement('a'), { href: url, download: filename });
  a.click();
  URL.revokeObjectURL(url);
}
