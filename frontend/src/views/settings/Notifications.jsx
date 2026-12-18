import { useEffect, useState } from 'react';
import { api } from '../../api.js';
import { useData } from '../../data.jsx';
import { usePoll } from '../../usePoll.js';
import CopyButton from '../../components/CopyButton.jsx';
import ConfirmDialog from '../../components/ConfirmDialog.jsx';
import Switch from '../../components/Switch.jsx';
import { ErrorMessage, ReadOnlyNote, Skeleton, SuccessMessage } from '../../components/Status.jsx';
import { useAction } from './useAction.js';
import { relativeTime } from '../../format.js';
import { copy } from '../../copy.js';

const N = copy.settings.notifications;
export const NOTIF_SEEN = 'ct_notif_seen'; // the onboarding checklist's last step

// 404 = nothing saved yet.
const loadWebhook = () => api.webhook().catch((e) => (e.status === 404 ? null : Promise.reject(e)));

function Webhook() {
  const { canWrite } = useData();
  const usage = usePoll(api.usage);
  const hook = usePoll(loadWebhook);
  const [url, setUrl] = useState('');
  const [secret, setSecret] = useState(null);
  const [removing, setRemoving] = useState(false);
  const [st, run] = useAction();
  const [test, runTest] = useAction();
  useEffect(() => setUrl(hook.data?.url || ''), [hook.data?.url]);

  if (!usage.data) return <Skeleton rows={1} height={80} />;
  const allowed = usage.data.limits?.webhooks;
  const set = Boolean(hook.data?.url);

  return (
    <section className="card settings-card stack" aria-labelledby="hook-h">
      <h2 id="hook-h">{N.webhookTitle}</h2>
      <p className="muted">{N.webhookLead}</p>
      {!allowed && !set ? (
        <div className="callout">
          <p>{N.webhookPlan}</p>
        </div>
      ) : (
        <>
          {!canWrite && <ReadOnlyNote />}
          <form
            className="stack"
            onSubmit={async (e) => {
              e.preventDefault();
              const r = await run(() => api.setWebhook(url.trim()));
              if (r) {
                if (r.secret) setSecret(r.secret);
                hook.reload();
              }
            }}
          >
            <label className="field">
              <span className="field-label">{N.webhookUrl}</span>
              <input type="url" inputMode="url" autoComplete="off" spellCheck={false} placeholder="https://" value={url} disabled={!canWrite} onChange={(e) => setUrl(e.target.value)} />
            </label>
            {set && hook.data.last_status != null && hook.data.last_sent_at && (
              <p className="small muted">{N.webhookLast(hook.data.last_status, relativeTime(hook.data.last_sent_at))}</p>
            )}
            <ErrorMessage message={st.error} />
            <SuccessMessage message={st.ok} />
            {secret && (
              <div className="callout callout-warn">
                <div>
                  <p>
                    <strong>{N.webhookSecretTitle}</strong>
                  </p>
                  <p>{N.webhookSecretLead}</p>
                  <pre id="hook-secret" className="codebox mono" tabIndex={0}>
                    {secret}
                  </pre>
                  <div className="row">
                    <CopyButton text={secret} targetId="hook-secret" className="btn btn-secondary btn-sm" />
                  </div>
                </div>
              </div>
            )}
            <div className="row">
              <button type="submit" className="btn btn-primary" disabled={!canWrite || st.busy || !url.trim()}>
                {st.busy ? copy.more.saving : N.webhookSave}
              </button>
              {set && (
                <>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    disabled={!canWrite || test.busy}
                    onClick={() => runTest(async () => { const r = await api.testWebhook(); if (!r?.ok) throw new Error(N.webhookTestFail); hook.reload(); }, N.webhookTestOk)}
                  >
                    {N.webhookTest}
                  </button>
                  <button type="button" className="btn btn-danger-quiet" disabled={!canWrite} onClick={() => setRemoving(true)}>
                    {N.webhookRemove}
                  </button>
                </>
              )}
            </div>
            <ErrorMessage message={test.error} />
            <SuccessMessage message={test.ok} />
          </form>
        </>
      )}
      {removing && (
        <ConfirmDialog
          title={N.webhookRemove}
          body={N.webhookRemoveBody}
          confirmLabel={N.webhookRemove}
          danger
          onConfirm={async () => {
            await api.deleteWebhook();
            setUrl('');
            setSecret(null);
            hook.reload();
          }}
          onClose={() => setRemoving(false)}
        />
      )}
    </section>
  );
}

export default function Notifications() {
  const prefs = usePoll(api.notifications);
  const [st, run] = useAction();
  useEffect(() => localStorage.setItem(NOTIF_SEEN, '1'), []);

  const p = prefs.data;
  const save = async (patch) => {
    if (await run(() => api.setNotifications({ ...p, ...patch }))) prefs.reload();
  };

  if (p?.unavailable) {
    return (
      <section className="card settings-card stack" aria-labelledby="mail-h">
        <h2 id="mail-h">{N.emailTitle}</h2>
        <div className="callout">
          <p>{N.unavailable}</p>
        </div>
      </section>
    );
  }

  return (
    <>
      <section className="card settings-card stack" aria-labelledby="mail-h">
        <h2 id="mail-h">{N.emailTitle}</h2>
        <ErrorMessage message={prefs.error && !p ? prefs.error : ''} onRetry={prefs.reload} />
        {!p ? (
          !prefs.error && <Skeleton rows={2} height={48} />
        ) : (
          <>
            <div className="setting-row">
              <div>
                <p className="strong">{N.emailAlerts}</p>
                <p className="small muted">{N.emailAlertsHint}</p>
              </div>
              <Switch checked={p.email_alerts} label={N.emailAlerts} disabled={st.busy} onChange={(v) => save({ email_alerts: v })} />
            </div>
            <fieldset className="choice-group">
              <legend>{N.digestLabel}</legend>
              <div className="segmented" role="radiogroup" aria-label={N.digestLabel}>
                {['off', 'daily', 'weekly'].map((d) => (
                  <label key={d} className="seg-option">
                    <input type="radio" name="digest" value={d} checked={p.digest === d} disabled={st.busy} onChange={() => save({ digest: d })} />
                    <span>{N.digest[d]}</span>
                  </label>
                ))}
              </div>
              <span className="field-hint">{N.digestHint}</span>
            </fieldset>
            <ErrorMessage message={st.error} />
            <p className="sr-live small muted" role="status">
              {st.ok}
            </p>
          </>
        )}
      </section>
      <Webhook />
    </>
  );
}
