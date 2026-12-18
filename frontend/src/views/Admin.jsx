import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { usePoll } from '../usePoll.js';
import ConfirmDialog from '../components/ConfirmDialog.jsx';
import { Empty, ErrorMessage, PageHeader, Skeleton } from '../components/Status.jsx';
import { relativeTime } from '../format.js';
import { copy } from '../copy.js';

const A = copy.admin;

export default function Admin() {
  const [q, setQ] = useState('');
  const [term, setTerm] = useState('');
  const [confirm, setConfirm] = useState(null); // household being switched on/off
  const [error, setError] = useState('');
  const list = usePoll(() => api.adminHouseholds(term));
  useEffect(() => {
    const t = setTimeout(() => setTerm(q.trim()), 300);
    return () => clearTimeout(t);
  }, [q]);
  useEffect(() => {
    list.reload();
  }, [term]); // eslint-disable-line react-hooks/exhaustive-deps

  async function setPlan(h, plan) {
    setError('');
    try {
      await api.adminPatch(h.owner_id, { plan });
      list.reload();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <section className="page">
      <PageHeader title={A.title} lead={A.lead} />
      <label className="field admin-search">
        <span className="sr-only">{A.search}</span>
        <input type="search" placeholder={A.search} autoComplete="off" value={q} onChange={(e) => setQ(e.target.value)} />
      </label>
      <ErrorMessage message={error || (list.error && !list.data ? list.error : '')} onRetry={list.reload} />
      {!list.data ? (
        !list.error && <Skeleton rows={4} height={52} />
      ) : list.data.length === 0 ? (
        <Empty icon="home">{A.empty}</Empty>
      ) : (
        <div className="card table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">{A.household}</th>
                <th scope="col">{A.plan}</th>
                <th scope="col" className="num">{A.devices}</th>
                <th scope="col" className="num">{A.members}</th>
                <th scope="col" className="num">{A.flows}</th>
                <th scope="col">{A.status}</th>
              </tr>
            </thead>
            <tbody>
              {list.data.map((h) => (
                <tr key={h.owner_id}>
                  <th scope="row" className="plan-cell untrusted">
                    {h.email}
                    <span className="muted small"> · {relativeTime(h.created_at)}</span>
                  </th>
                  <td>
                    <select className="plan-select" aria-label={A.planFor(h.email)} value={h.plan} onChange={(e) => setPlan(h, e.target.value)}>
                      {Object.entries(copy.settings.plan.names).map(([k, v]) => (
                        <option key={k} value={k}>
                          {v}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className="num">{h.devices}</td>
                  <td className="num">{h.members}</td>
                  <td className="num">{(h.flows_24h ?? 0).toLocaleString()}</td>
                  <td>
                    <span className={`small tone-${h.disabled ? 'danger' : 'ok'}`}>{h.disabled ? A.disabled : A.active}</span>{' '}
                    <button type="button" className="btn btn-quiet btn-sm" onClick={() => setConfirm(h)}>
                      {h.disabled ? A.enable : A.disable}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {confirm && (
        <ConfirmDialog
          title={confirm.disabled ? A.enableTitle(confirm.email) : A.disableTitle(confirm.email)}
          body={confirm.disabled ? A.enableBody : A.disableBody}
          confirmLabel={confirm.disabled ? A.enable : A.disable}
          danger={!confirm.disabled}
          onConfirm={async () => {
            await api.adminPatch(confirm.owner_id, { disabled: !confirm.disabled });
            list.reload();
          }}
          onClose={() => setConfirm(null)}
        />
      )}
    </section>
  );
}
