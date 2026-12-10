import { useState } from 'react';
import { api } from '../api.js';
import { usePoll } from '../usePoll.js';
import Modal from '../components/Modal.jsx';
import { Empty, ErrorMessage, Loading, PageHeader } from '../components/Status.jsx';
import { formatTime, relativeTime } from '../format.js';

export default function Devices() {
  const { data, error, loading, reload } = usePoll(api.agents, 30000);
  const [enroll, setEnroll] = useState(null);
  const [actionError, setActionError] = useState('');
  const [busy, setBusy] = useState(false);

  async function addDevice() {
    setActionError('');
    setBusy(true);
    try {
      setEnroll(await api.createEnrollmentToken());
    } catch (e) {
      setActionError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function revoke(agent) {
    if (!window.confirm(`Revoke "${agent.name}"? Its API key stops working immediately. This cannot be undone.`)) return;
    setActionError('');
    try {
      await api.revokeAgent(agent.id);
      reload();
    } catch (e) {
      setActionError(e.message);
    }
  }

  const agents = data || [];

  return (
    <section>
      <PageHeader title="Devices">
        <button type="button" className="btn btn-primary" onClick={addDevice} disabled={busy}>
          {busy ? 'Creating…' : 'Add device'}
        </button>
      </PageHeader>
      <ErrorMessage message={error || actionError} />
      {loading && !data ? (
        <Loading />
      ) : agents.length === 0 ? (
        <Empty>No devices yet — click <strong>Add device</strong> to get an install command for your first agent.</Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Hostname</th>
                <th>OS</th>
                <th>Version</th>
                <th>Status</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {agents.map((a) => {
                const revoked = Boolean(a.revoked_at);
                return (
                  <tr key={a.id} className={revoked ? 'row-muted' : undefined}>
                    <td>
                      <strong>{a.name}</strong>
                      {a.key_prefix && <div className="mono muted small">{a.key_prefix}…</div>}
                    </td>
                    <td>{a.hostname || '—'}</td>
                    <td>{a.os || '—'}</td>
                    <td className="mono">{a.agent_version || '—'}</td>
                    <td>
                      {revoked ? (
                        <span className="muted">Revoked {relativeTime(a.revoked_at)}</span>
                      ) : (
                        <span className="presence" title={a.last_seen_at ? formatTime(a.last_seen_at) : 'Never seen'}>
                          <span className={`dot ${a.online ? 'dot-on' : 'dot-off'}`} aria-hidden="true" />
                          {a.online ? 'Online' : 'Offline'}
                          <span className="muted small"> · {relativeTime(a.last_seen_at)}</span>
                        </span>
                      )}
                    </td>
                    <td className="actions">
                      {!revoked && (
                        <button type="button" className="btn btn-danger btn-sm" onClick={() => revoke(a)}>
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {enroll && (
        <EnrollModal
          enroll={enroll}
          onClose={() => {
            setEnroll(null);
            reload();
          }}
        />
      )}
    </section>
  );
}

function EnrollModal({ enroll, onClose }) {
  const [copied, setCopied] = useState('');

  async function copy() {
    try {
      await navigator.clipboard.writeText(enroll.install_command);
      setCopied('Copied');
    } catch {
      // Clipboard API needs HTTPS/localhost; fall back to selecting the text.
      const el = document.getElementById('install-cmd');
      const range = document.createRange();
      range.selectNodeContents(el);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      setCopied('Selected — press Ctrl/Cmd+C');
    }
  }

  return (
    <Modal title="Add a device" onClose={onClose}>
      <p>Run this command on the device you want to monitor:</p>
      <pre id="install-cmd" className="codebox">{enroll.install_command}</pre>
      <div className="row">
        <button type="button" className="btn btn-primary" onClick={copy}>
          Copy
        </button>
        <span className="muted small" role="status">{copied}</span>
      </div>
      <p className="muted small">
        Run this on a Linux device (Ubuntu/Debian/Raspberry Pi OS). Token is single-use and expires in 60 min.
        <br />
        Expires at {formatTime(enroll.expires_at)}.
      </p>
    </Modal>
  );
}
