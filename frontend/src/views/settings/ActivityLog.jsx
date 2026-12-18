import { useEffect, useState } from 'react';
import { api } from '../../api.js';
import { useData } from '../../data.jsx';
import { ErrorMessage, ReadOnlyNote, Skeleton, Empty } from '../../components/Status.jsx';
import { formatTime, relativeTime } from '../../format.js';
import { copy } from '../../copy.js';

const L = copy.settings.activityLog;

export default function ActivityLog() {
  const { canWrite } = useData();
  const [items, setItems] = useState(null);
  const [more, setMore] = useState(false);
  const [error, setError] = useState('');

  async function load(before) {
    setError('');
    try {
      const page = (await api.audit(before)) || [];
      setItems((cur) => (before ? [...(cur || []), ...page] : page));
      setMore(page.length >= 50);
    } catch (e) {
      setError(e.message);
    }
  }
  useEffect(() => {
    if (canWrite) load();
  }, [canWrite]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <section className="card settings-card stack" aria-labelledby="log-h">
      <div>
        <h2 id="log-h">{L.title}</h2>
        <p className="muted">{L.lead}</p>
      </div>
      {!canWrite ? (
        <ReadOnlyNote />
      ) : (
        <>
          <ErrorMessage message={error} onRetry={() => load()} />
          {!items ? (
            !error && <Skeleton rows={4} height={44} />
          ) : items.length === 0 ? (
            <Empty icon="list">{L.empty}</Empty>
          ) : (
            <ul className="people">
              {items.map((e) => (
                <li key={e.id}>
                  <span>
                    {L.actions[e.action] || e.action}
                    {e.target && <span className="muted untrusted"> · {e.target}</span>}
                    <span className="muted small untrusted"> · {L.by(e.actor_email || L.someone)}</span>
                  </span>
                  <time className="muted small nowrap" dateTime={e.created_at} title={formatTime(e.created_at)}>
                    {relativeTime(e.created_at)}
                  </time>
                </li>
              ))}
            </ul>
          )}
          {more && (
            <div className="row">
              <button type="button" className="btn btn-secondary" onClick={() => load(items[items.length - 1].created_at)}>
                {L.more}
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
