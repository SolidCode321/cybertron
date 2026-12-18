import { api } from '../../api.js';
import { usePoll } from '../../usePoll.js';
import Icon from '../../icons.jsx';
import { ErrorMessage, Skeleton } from '../../components/Status.jsx';
import { copy } from '../../copy.js';

const P = copy.settings.plan;

function Meter({ label, used, max }) {
  const pct = max ? Math.min(100, Math.round((used / max) * 100)) : 0;
  return (
    <div className="meter-row">
      <div className="meter-head">
        <span className="strong">{label}</span>
        <span className="muted small">{P.used(used, max)}</span>
      </div>
      <div className={`meter${pct >= 100 ? ' is-full' : ''}`} role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={max} aria-valuenow={used}>
        <span style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

const asList = (d) => (Array.isArray(d) ? d : Object.entries(d || {}).map(([id, v]) => ({ id, ...v })));

export default function Plan() {
  const usage = usePoll(api.usage);
  const plans = usePoll(api.plans);
  const u = usage.data;
  const list = asList(plans.data);

  return (
    <>
      <section className="card settings-card stack" aria-labelledby="plan-h">
        <h2 id="plan-h">{P.current}</h2>
        <ErrorMessage message={usage.error && !u ? usage.error : ''} onRetry={usage.reload} />
        {!u ? (
          !usage.error && <Skeleton rows={2} height={44} />
        ) : (
          <>
            <p>
              <strong className="plan-name">{P.names[u.plan] || u.plan}</strong>
              <span className="muted"> · {P.history}: {P.historyDays(u.limits.history_days)}</span>
            </p>
            <Meter label={P.devices} used={u.devices} max={u.limits.devices} />
            <Meter label={P.members} used={u.members} max={u.limits.members} />
            <p className="small muted">{P.historyNote}</p>
          </>
        )}
        <div className="callout">
          <p>{P.change}</p>
        </div>
      </section>

      {list.length > 0 && (
        <section className="card settings-card stack" aria-labelledby="cmp-h">
          <h2 id="cmp-h">{P.table}</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">{P.current}</th>
                  <th scope="col">{P.devices}</th>
                  <th scope="col">{P.members}</th>
                  <th scope="col">{P.history}</th>
                  <th scope="col">{P.webhooks}</th>
                </tr>
              </thead>
              <tbody>
                {list.map((p) => (
                  <tr key={p.id}>
                    <th scope="row" className="plan-cell">
                      {P.names[p.id] || p.id}
                      <span className="muted small"> {P.price[p.id]}</span>
                      {u?.plan === p.id && <span className="chip"> {P.thisPlan}</span>}
                    </th>
                    <td>{p.devices}</td>
                    <td>{p.members}</td>
                    <td>{P.historyDays(p.history_days)}</td>
                    <td>
                      <Icon name={p.webhooks ? 'check' : 'x'} label={p.webhooks ? P.yes : P.no} size={18} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}
