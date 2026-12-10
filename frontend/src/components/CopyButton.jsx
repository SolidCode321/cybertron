import { useEffect, useState } from 'react';
import Icon from '../icons.jsx';
import { copy } from '../copy.js';

// Copies `text`; falls back to selecting `targetId`'s text where the Clipboard API is
// unavailable (plain-HTTP consoles).
export default function CopyButton({ text, targetId, label = copy.common.copy, className = 'btn btn-primary' }) {
  const [state, setState] = useState('');

  useEffect(() => {
    if (!state) return undefined;
    const t = setTimeout(() => setState(''), 2500);
    return () => clearTimeout(t);
  }, [state]);

  async function onCopy() {
    try {
      await navigator.clipboard.writeText(text);
      setState('copied');
    } catch {
      const el = targetId && document.getElementById(targetId);
      if (el) {
        const range = document.createRange();
        range.selectNodeContents(el);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
      setState('select');
    }
  }

  return (
    <>
      <button type="button" className={className} onClick={onCopy}>
        <Icon name={state === 'copied' ? 'check' : 'copy'} />
        {state === 'copied' ? copy.common.copied : label}
      </button>
      <span className="sr-live small muted" role="status">
        {state === 'select' ? copy.common.selectToCopy : state === 'copied' ? copy.common.copied : ''}
      </span>
    </>
  );
}
