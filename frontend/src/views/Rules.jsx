import { useId, useState } from 'react';
import { api } from '../api.js';
import { useData } from '../data.jsx';
import { usePoll } from '../usePoll.js';
import Switch from '../components/Switch.jsx';
import ConfirmDialog from '../components/ConfirmDialog.jsx';
import Modal from '../components/Modal.jsx';
import { Chip } from '../components/Chips.jsx';
import { Empty, ErrorMessage, PageHeader, Skeleton, ReadOnlyNote } from '../components/Status.jsx';
import Icon from '../icons.jsx';
import { copy } from '../copy.js';
import { formatTime, portName, relativeTime } from '../format.js';

const R = copy.rules;
const F = R.form;

// ---------------------------------------------------------------- sentence
export function ruleSentence(rule, directory) {
  const v = rule.value;
  let target;
  if (rule.field === 'server_name') target = R.targetSite(v);
  else if (rule.field === 'dst_port') target = R.targetPort(v, portName(v));
  else {
    const who = v.includes('/') ? null : directory.resolve(v);
    const name = who && (who.kind === 'own' || who.kind === 'server') ? who.name : null;
    target = R.targetAddress(v, name);
    if (rule.field === 'src_ip') target = R.fromSide(target);
  }
  const what = rule.action === 'allow' ? R.sentenceTrust(target) : R.sentenceWarn(target);
  const where = rule.agent_id ? R.scopeOne(directory.agentName(rule.agent_id)) : R.scopeAll;
  return { what, where, full: `${what} — ${where}` };
}

// ---------------------------------------------------------------- validation (hint only; server decides)
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DOMAIN = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function isIp(v) {
  const [addr, prefix, extra] = v.split('/');
  if (extra !== undefined) return false;
  if (IPV4.test(addr)) return prefix === undefined || (/^\d{1,2}$/.test(prefix) && Number(prefix) <= 32);
  if (addr.includes(':') && /^[0-9a-f:.]+$/i.test(addr))
    return prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= 128);
  return false;
}

const KINDS = {
  site: { field: 'server_name', label: F.site, input: F.siteLabel, ph: F.sitePlaceholder, hint: F.siteHint, bad: F.badSite, ok: (v) => DOMAIN.test(v), icon: 'globe' },
  address: { field: 'dst_ip', label: F.address, input: F.addressLabel, ph: F.addressPlaceholder, hint: F.addressHint, bad: F.badAddress, ok: isIp, icon: 'server' },
  port: { field: 'dst_port', label: F.port, input: F.portLabel, ph: F.portPlaceholder, hint: F.portHint, bad: F.badPort, ok: (v) => /^\d+$/.test(v) && Number(v) <= 65535, icon: 'list' },
};

// ---------------------------------------------------------------- page
export default function Rules() {
  const { data, error, loading, reload } = usePoll(api.rules, 30000);
  const { directory, canWrite } = useData();
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState(null);
  const [pending, setPending] = useState(null);
  const [actionError, setActionError] = useState('');
  const [showGlobal, setShowGlobal] = useState(false);

  const rules = data || [];
  const own = rules.filter((r) => !r.global);
  const global = rules.filter((r) => r.global);

  async function toggle(rule, enabled) {
    setActionError('');
    setPending(rule.id);
    try {
      await api.setRuleEnabled(rule.id, enabled);
      await reload();
    } catch (e) {
      setActionError(e.message);
    } finally {
      setPending(null);
    }
  }

  return (
    <section className="page">
      <PageHeader title={R.title} lead={R.lead}>
        {canWrite && (
          <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
            <Icon name="plus" />
            {R.add}
          </button>
        )}
      </PageHeader>
      {!canWrite && <ReadOnlyNote />}
      <ErrorMessage message={actionError || (error && !data ? error : '')} onRetry={error ? reload : undefined} />

      {loading && !data ? (
        <Skeleton rows={3} height={84} />
      ) : own.length === 0 ? (
        <Empty
          icon="rules"
          action={
            canWrite && (
              <button type="button" className="btn btn-secondary" onClick={() => setAdding(true)}>
                <Icon name="plus" />
                {R.add}
              </button>
            )
          }
        >
          {R.empty}
        </Empty>
      ) : (
        <ul className="stack">
          {own.map((r) => {
            const s = ruleSentence(r, directory);
            return (
              <li key={r.id} className={`rule card${r.enabled ? '' : ' is-off'}`}>
                <span className={`rule-icon tone-${r.action === 'allow' ? 'ok' : 'warn'}`} aria-hidden="true">
                  <Icon name={r.action === 'allow' ? 'check-circle' : 'bell'} size={20} />
                </span>
                <div className="rule-text">
                  <p className="rule-what">{s.what}</p>
                  <p className="rule-meta">
                    <span>{s.where}</span>
                    <span className="dot-sep" aria-hidden="true" />
                    <Chip tone={r.source === 'promoted' ? 'brand' : 'muted'}>
                      {r.source === 'promoted' ? R.fromWarning : R.addedByYou}
                    </Chip>
                    <span className="dot-sep" aria-hidden="true" />
                    <span title={formatTime(r.created_at)}>{R.added(relativeTime(r.created_at))}</span>
                  </p>
                </div>
                <div className="rule-actions">
                  <Switch checked={r.enabled} disabled={pending === r.id || !canWrite} label={R.enabledLabel(s.full)} onChange={(v) => toggle(r, v)} />
                  {canWrite && (
                    <button type="button" className="icon-btn" aria-label={`${R.remove}: ${s.full}`} onClick={() => setRemoving(r)}>
                      <Icon name="trash" />
                    </button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {global.length > 0 && (
        <div className="section">
          <button
            type="button"
            className="disclosure"
            aria-expanded={showGlobal}
            aria-controls="global-rules"
            onClick={() => setShowGlobal((s) => !s)}
          >
            <Icon name="chevron-right" size={16} className="disclosure-chevron" />
            {R.builtInTitle(global.length)}
          </button>
          {showGlobal && (
            <div id="global-rules">
              <p className="muted small">{R.builtInLead}</p>
              <ul className="stack stack-tight">
                {global.map((r) => {
                  const s = ruleSentence(r, directory);
                  return (
                    <li key={r.id} className={`rule rule-global card${r.enabled ? '' : ' is-off'}`}>
                      <span className="rule-icon tone-muted" aria-hidden="true">
                        <Icon name="shield" size={20} />
                      </span>
                      <div className="rule-text">
                        <p className="rule-what">{s.what}</p>
                        <p className="rule-meta">
                          <span>{s.where}</span>
                          <span className="dot-sep" aria-hidden="true" />
                          <Chip>{R.builtIn}</Chip>
                          {r.reason && (
                            <>
                              <span className="dot-sep" aria-hidden="true" />
                              <span>{r.reason}</span>
                            </>
                          )}
                        </p>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </div>
      )}

      {adding && <AddRuleDialog onClose={() => setAdding(false)} onCreated={reload} />}
      {removing && (
        <ConfirmDialog
          title={R.removeTitle}
          body={R.removeBody(ruleSentence(removing, directory).full)}
          confirmLabel={R.removeConfirm}
          icon="trash"
          danger
          onConfirm={async () => {
            await api.deleteRule(removing.id);
            await reload();
          }}
          onClose={() => setRemoving(null)}
        />
      )}
    </section>
  );
}

// ---------------------------------------------------------------- add rule
function AddRuleDialog({ onClose, onCreated }) {
  const { directory } = useData();
  const id = useId();
  const [action, setAction] = useState('deny');
  const [kind, setKind] = useState('site');
  const [value, setValue] = useState('');
  const [where, setWhere] = useState('');
  const [note, setNote] = useState('');
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);

  // CT3-01: a port can't be marked as fine (it would cover every computer), and allow-rule
  // hints say how narrow an address or site has to be.
  const trust = action === 'allow';
  const kinds = Object.entries(KINDS).filter(([k]) => !(trust && k === 'port'));
  const base = KINDS[trust && kind === 'port' ? 'site' : kind];
  const K = trust
    ? { ...base, hint: kind === 'address' ? F.addressHintTrust : kind === 'site' ? F.siteHintTrust : base.hint }
    : base;
  const v = value.trim();
  const invalid = v && !K.ok(v) ? K.bad : '';
  const devices = directory.activeAgents;

  async function submit(e) {
    e.preventDefault();
    setTouched(true);
    if (!v || invalid) return;
    setBusy(true);
    setError('');
    try {
      const body = { action, field: K.field, value: v };
      if (where) body.agent_id = where;
      if (note.trim()) body.reason = note.trim();
      await api.createRule(body);
      setSaved(true);
      onCreated();
    } catch (err) {
      if (err.status === 409) setError(F.exists);
      else if (err.status === 422) setError(err.detail === 'rule_too_broad' ? F.tooBroad : K.bad);
      else setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (saved) {
    return (
      <Modal
        title={F.saved}
        icon="check-circle"
        tone="ok"
        size="sm"
        onClose={onClose}
        footer={
          <button type="button" className="btn btn-primary" onClick={onClose} data-autofocus>
            {copy.common.close}
          </button>
        }
      >
        <p>{ruleSentence({ action, field: K.field, value: v, agent_id: where || null }, directory).full}</p>
      </Modal>
    );
  }

  return (
    <Modal
      title={F.title}
      icon="rules"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-quiet" onClick={onClose}>
            {copy.common.cancel}
          </button>
          <button type="submit" form={`${id}-form`} className="btn btn-primary" disabled={busy}>
            {busy ? F.saving : F.submit}
          </button>
        </>
      }
    >
      <form id={`${id}-form`} className="form" onSubmit={submit} noValidate>
        <fieldset className="choice-group choice-row">
          <legend>{F.intent}</legend>
          {[
            ['deny', F.warn, F.warnHint, 'bell'],
            ['allow', F.trust, F.trustHint, 'check-circle'],
          ].map(([a, label, hint, icon]) => (
            <label key={a} className="choice choice-card">
              <input
                type="radio"
                name={`${id}-action`}
                checked={action === a}
                onChange={() => {
                  setAction(a);
                  if (a === 'allow' && kind === 'port') setKind('site');
                }}
                data-autofocus={a === 'deny' ? true : undefined}
              />
              <span className="choice-body">
                <span className="choice-title">
                  <Icon name={icon} size={18} />
                  {label}
                </span>
                <span className="choice-hint">{hint}</span>
              </span>
            </label>
          ))}
        </fieldset>

        <fieldset className="choice-group">
          <legend>{F.what}</legend>
          <div className="segmented segmented-full">
            {kinds.map(([k, x]) => (
              <label key={k} className="seg-option">
                <input
                  type="radio"
                  name={`${id}-kind`}
                  checked={kind === k}
                  onChange={() => {
                    setKind(k);
                    setTouched(false);
                  }}
                />
                <span>
                  <Icon name={x.icon} size={16} />
                  {x.label}
                </span>
              </label>
            ))}
          </div>
          {trust && <p className="muted small">{F.portTrustUnavailable}</p>}
        </fieldset>

        <label className="field">
          <span className="field-label">{K.input}</span>
          <input
            value={value}
            onChange={(e) => setValue(e.target.value)}
            onBlur={() => setTouched(true)}
            placeholder={K.ph}
            inputMode={kind === 'port' ? 'numeric' : undefined}
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            aria-invalid={touched && invalid ? 'true' : undefined}
            aria-describedby={`${id}-hint`}
          />
          <span id={`${id}-hint`} className={`field-hint${touched && invalid ? ' is-error' : ''}`}>
            {touched && invalid ? invalid : K.hint}
          </span>
        </label>

        <label className="field">
          <span className="field-label">{F.where}</span>
          <select value={where} onChange={(e) => setWhere(e.target.value)}>
            <option value="">{F.whereAll}</option>
            {devices.map((d) => (
              <option key={d.id} value={d.id}>
                {R.scopeOne(d.name)}
              </option>
            ))}
          </select>
        </label>

        <label className="field">
          <span className="field-label">{F.note}</span>
          <input value={note} onChange={(e) => setNote(e.target.value)} placeholder={F.notePlaceholder} maxLength={200} />
        </label>

        {v && !invalid && (
          <div className="callout" aria-live="polite">
            <Icon name="info" />
            <p className="strong">{ruleSentence({ action, field: K.field, value: v, agent_id: where || null }, directory).full}</p>
          </div>
        )}
        <ErrorMessage message={error} />
      </form>
    </Modal>
  );
}
