import { useState } from 'react';
import { api } from '../api.js';
import { usePoll } from '../usePoll.js';
import Badge from '../components/Badge.jsx';
import { Empty, ErrorMessage, Loading, PageHeader } from '../components/Status.jsx';
import { formatTime, relativeTime } from '../format.js';

const FIELDS = [
  { value: 'dst_ip', label: 'Destination IP', hint: 'IPv4/IPv6 address or CIDR, e.g. 203.0.113.66 or 10.0.0.0/8' },
  { value: 'src_ip', label: 'Source IP', hint: 'IPv4/IPv6 address or CIDR, e.g. 192.168.1.23' },
  { value: 'dst_port', label: 'Destination port', hint: 'Port number 0–65535, e.g. 23' },
  { value: 'server_name', label: 'Server name (SNI)', hint: 'Domain or wildcard, e.g. example.com or *.example.com' },
];

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DOMAIN = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function isIp(v) {
  const [addr, prefix, extra] = v.split('/');
  if (extra !== undefined) return false;
  if (IPV4.test(addr)) return prefix === undefined || (/^\d{1,2}$/.test(prefix) && Number(prefix) <= 32);
  // Loose IPv6 check; the server has the final word.
  if (addr.includes(':') && /^[0-9a-f:.]+$/i.test(addr))
    return prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= 128);
  return false;
}

// Client-side hint only — the console validates authoritatively (422).
function validate(field, value) {
  const v = value.trim();
  if (!v) return '';
  if (field === 'dst_ip' || field === 'src_ip') return isIp(v) ? '' : 'Not a valid IP address or CIDR.';
  if (field === 'dst_port') return /^\d+$/.test(v) && Number(v) <= 65535 ? '' : 'Port must be a whole number 0–65535.';
  if (field === 'server_name') return DOMAIN.test(v) ? '' : 'Not a valid domain (wildcard only as leading "*.").';
  return '';
}

export function ruleText(action, field, value) {
  return `${action} ${field} ${value}`;
}

export default function Rules() {
  const { data, error, loading, reload } = usePoll(api.rules, 30000);
  const [actionError, setActionError] = useState('');
  const [pending, setPending] = useState(null);
  const rules = data || [];

  async function toggle(rule) {
    setActionError('');
    setPending(rule.id);
    try {
      await api.setRuleEnabled(rule.id, !rule.enabled);
      await reload();
    } catch (e) {
      setActionError(e.message);
    } finally {
      setPending(null);
    }
  }

  async function remove(rule) {
    if (!window.confirm(`Delete rule "${ruleText(rule.action, rule.field, rule.value)}"? This cannot be undone.`)) return;
    setActionError('');
    setPending(rule.id);
    try {
      await api.deleteRule(rule.id);
      await reload();
    } catch (e) {
      setActionError(e.message);
    } finally {
      setPending(null);
    }
  }

  return (
    <section>
      <PageHeader title="Rules">
        <span className="muted small">Tier 1 · final verdicts</span>
      </PageHeader>
      <AddRuleForm onCreated={reload} />
      <ErrorMessage message={error || actionError} />
      {loading && !data ? (
        <Loading />
      ) : rules.length === 0 ? (
        <Empty>
          No rules yet. Rules are <strong>Tier 1</strong> of the detection engine: an <em>allow</em> rule makes matching
          traffic benign and a <em>deny</em> rule makes it malicious — final verdicts that skip the ML tiers.
          <br />
          Add one above, or open <a href="#/alerts">Alerts</a> and use <strong>Block</strong> or{' '}
          <strong>Mark safe</strong> to promote a detection into a rule — this is how CyberTron adapts.
        </Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Action</th>
                <th>Match</th>
                <th>Reason</th>
                <th>Source</th>
                <th>Created</th>
                <th>Enabled</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id} className={r.enabled ? undefined : 'row-muted'}>
                  <td>
                    <Badge value={r.action} />
                  </td>
                  <td className="mono nowrap">
                    <span className="muted">{r.field}</span> {r.value}
                  </td>
                  <td>{r.reason || <span className="muted">—</span>}</td>
                  <td className="nowrap">
                    <Badge value={r.source} />
                    {r.global && (
                      <>
                        {' '}
                        <span className="badge badge-muted" title="Global rule managed by the console — read-only">
                          global
                        </span>
                      </>
                    )}
                  </td>
                  <td className="nowrap" title={formatTime(r.created_at)}>
                    {relativeTime(r.created_at)}
                  </td>
                  <td>
                    <label className="switch" title={r.global ? 'Global rules are read-only' : undefined}>
                      <input
                        type="checkbox"
                        checked={Boolean(r.enabled)}
                        disabled={r.global || pending === r.id}
                        onChange={() => toggle(r)}
                      />
                      <span className="small">{r.enabled ? 'On' : 'Off'}</span>
                    </label>
                  </td>
                  <td className="actions">
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      disabled={r.global || pending === r.id}
                      title={r.global ? 'Global rules are read-only' : undefined}
                      onClick={() => remove(r)}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function AddRuleForm({ onCreated }) {
  const [action, setAction] = useState('deny');
  const [field, setField] = useState('dst_ip');
  const [value, setValue] = useState('');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const invalid = validate(field, value);
  const fieldInfo = FIELDS.find((f) => f.value === field);

  async function submit(e) {
    e.preventDefault();
    if (!value.trim() || invalid) return;
    setBusy(true);
    setError('');
    setSuccess('');
    try {
      const body = { action, field, value: value.trim() };
      if (reason.trim()) body.reason = reason.trim();
      const rule = await api.createRule(body);
      setSuccess(`Rule created: ${ruleText(rule?.action || action, rule?.field || field, rule?.value || body.value)}`);
      setValue('');
      setReason('');
      onCreated();
    } catch (err) {
      setError(err.status === 409 ? 'This rule already exists.' : err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <form className="card rule-form" onSubmit={submit} noValidate>
        <label className="field">
          <span>Action</span>
          <select value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="deny">Deny</option>
            <option value="allow">Allow</option>
          </select>
        </label>
        <label className="field">
          <span>Field</span>
          <select value={field} onChange={(e) => setField(e.target.value)}>
            {FIELDS.map((f) => (
              <option key={f.value} value={f.value}>
                {f.label}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Value</span>
          <input
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder={field === 'dst_port' ? '23' : field === 'server_name' ? '*.example.com' : '203.0.113.66'}
            aria-invalid={invalid ? 'true' : undefined}
            aria-describedby="rule-value-hint"
            autoComplete="off"
            spellCheck={false}
            required
          />
          <span id="rule-value-hint" className={`field-hint${invalid ? ' invalid' : ''}`}>
            {invalid || fieldInfo.hint}
          </span>
        </label>
        <label className="field">
          <span>
            Reason <span className="muted small">(optional)</span>
          </span>
          <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why this rule exists" />
        </label>
        <div className="form-submit">
          <button type="submit" className="btn btn-primary" disabled={busy || !value.trim() || Boolean(invalid)}>
            {busy ? 'Adding…' : 'Add rule'}
          </button>
        </div>
      </form>
      <ErrorMessage message={error} />
      {success && (
        <p className="success" role="status">
          {success}
        </p>
      )}
    </>
  );
}
