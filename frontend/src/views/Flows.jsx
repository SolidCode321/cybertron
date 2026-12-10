import { api } from '../api.js';
import { usePoll } from '../usePoll.js';
import Badge, { TierBadge } from '../components/Badge.jsx';
import { Empty, ErrorMessage, Loading, PageHeader } from '../components/Status.jsx';
import { endpoint, formatTime, humanBytes, pct, protoName, tierOf } from '../format.js';

async function load() {
  const [flows, agents] = await Promise.all([api.flows(100), api.agents()]);
  return { flows, names: Object.fromEntries(agents.map((a) => [a.id, a.name])) };
}

export default function Flows() {
  const { data, error, loading } = usePoll(load, 10000);
  const flows = data?.flows || [];

  return (
    <section>
      <PageHeader title="Flows">
        <span className="muted small">Latest 100 · refreshes every 10 s</span>
      </PageHeader>
      <ErrorMessage message={error} />
      {loading && !data ? (
        <Loading />
      ) : flows.length === 0 ? (
        <Empty>
          No flows yet. Once a device is enrolled and its agent is running, network flows will appear here within a
          few seconds.
        </Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Device</th>
                <th>Source → Destination</th>
                <th>Proto</th>
                <th>App / SNI</th>
                <th className="num">Bytes</th>
                <th>Verdict</th>
                <th>Tier</th>
              </tr>
            </thead>
            <tbody>
              {flows.map((f) => (
                <tr key={f.id}>
                  <td className="nowrap">{formatTime(f.flow_start)}</td>
                  <td>{data.names[f.agent_id] || <span className="muted">unknown</span>}</td>
                  <td className="mono nowrap">
                    {endpoint(f.src_ip, f.src_port)} → {endpoint(f.dst_ip, f.dst_port)}
                  </td>
                  <td>{protoName(f.protocol)}</td>
                  <td className="truncate" title={[f.application, f.server_name].filter(Boolean).join(' · ')}>
                    {f.application || '—'}
                    {f.server_name && <div className="muted small">{f.server_name}</div>}
                  </td>
                  <td className="num nowrap">{humanBytes(f.bytes)}</td>
                  <td title={f.reason || undefined}>
                    <span className="nowrap">
                      <Badge value={f.verdict || 'unknown'} />
                      {f.confidence != null && <span className="muted small"> {pct(f.confidence)}</span>}
                    </span>
                  </td>
                  <td>
                    <TierBadge tier={tierOf(f)} />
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
