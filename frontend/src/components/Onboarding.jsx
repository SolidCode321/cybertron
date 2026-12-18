import { useState } from 'react';
import Icon from '../icons.jsx';
import { useResend } from './VerifyBanner.jsx';
import { NOTIF_SEEN } from '../views/settings/Notifications.jsx';
import { copy } from '../copy.js';

const O = copy.onboarding;
const DISMISSED = 'ct_onboarding_dismissed';

/** Getting-set-up checklist on Home; goes away when finished or dismissed. */
export default function Onboarding({ me, active, onAddDevice }) {
  const [hidden, setHidden] = useState(() => localStorage.getItem(DISMISSED) === '1');
  const [resend, doResend] = useResend();
  if (hidden || !me || me.role === 'viewer') return null;

  const done = {
    verify: me.email_verified !== false,
    device: active.length > 0,
    checkin: active.some((a) => a.last_seen_at),
    notify: localStorage.getItem(NOTIF_SEEN) === '1',
  };
  const keys = Object.keys(done);
  if (keys.every((k) => done[k])) return null;
  const next = keys.find((k) => !done[k]);
  const cta = {
    verify: <button type="button" className="btn btn-secondary btn-sm" onClick={doResend} disabled={resend === 'busy' || resend === 'sent'}>{resend === 'sent' ? copy.banner.resent : O.steps.verify.cta}</button>,
    device: <button type="button" className="btn btn-primary btn-sm" onClick={onAddDevice}>{O.steps.device.cta}</button>,
    checkin: <a href="#/devices" className="btn btn-secondary btn-sm">{O.steps.checkin.cta}</a>,
    notify: <a href="#/settings/notifications" className="btn btn-secondary btn-sm">{O.steps.notify.cta}</a>,
  };

  return (
    <section className="card onboarding" aria-labelledby="onb-h">
      <div className="section-head">
        <div>
          <h2 id="onb-h">{O.title}</h2>
          <p className="muted small">{O.lead}</p>
        </div>
        <button
          type="button"
          className="btn btn-quiet btn-sm"
          onClick={() => {
            localStorage.setItem(DISMISSED, '1');
            setHidden(true);
          }}
        >
          {O.dismiss}
        </button>
      </div>
      <ol className="onb-steps">
        {keys.map((k) => (
          <li key={k} className={done[k] ? 'is-done' : ''}>
            <span className="onb-mark" aria-hidden="true">{done[k] && <Icon name="check" size={14} strokeWidth={2.5} />}</span>
            <span className="onb-text">
              <span className="strong">{O.steps[k].title}</span>
              {done[k] && <span className="sr-only"> ({O.done})</span>}
              <span className="small muted">{O.steps[k].hint}</span>
            </span>
            {k === next && cta[k]}
          </li>
        ))}
      </ol>
    </section>
  );
}
