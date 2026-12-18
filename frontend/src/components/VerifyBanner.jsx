import { useState } from 'react';
import { api } from '../api.js';
import Icon from '../icons.jsx';
import { copy } from '../copy.js';

const B = copy.banner;
const KEY = 'ct_verify_banner_dismissed'; // per session (tab)

/** Resend control shared by the banner and the onboarding checklist. */
export function useResend() {
  const [state, setState] = useState(''); // '' | 'busy' | 'sent' | message
  const resend = async () => {
    setState('busy');
    try {
      await api.resendVerification();
      setState('sent');
    } catch (e) {
      setState(e.message);
    }
  };
  return [state, resend];
}

export default function VerifyBanner({ me }) {
  const [hidden, setHidden] = useState(() => sessionStorage.getItem(KEY) === '1');
  const [state, resend] = useResend();
  if (!me || me.email_verified !== false || hidden) return null;
  return (
    <div className="verify-banner" role="region" aria-label={B.verify}>
      <Icon name="info" />
      <p>{state === 'sent' ? B.resent : state && state !== 'busy' ? state : B.verify}</p>
      <button type="button" className="btn btn-quiet btn-sm" onClick={resend} disabled={state === 'busy' || state === 'sent'}>
        {B.resend}
      </button>
      <button
        type="button"
        className="icon-btn"
        aria-label={B.dismiss}
        onClick={() => {
          sessionStorage.setItem(KEY, '1');
          setHidden(true);
        }}
      >
        <Icon name="x" />
      </button>
    </div>
  );
}
