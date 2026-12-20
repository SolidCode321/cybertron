import { useState } from 'react';
import { api } from '../api.js';
import { useData } from '../data.jsx';
import { usePoll } from '../usePoll.js';
import { Chip, VerdictChip, verdictLabel } from '../components/Chips.jsx';
import { Empty, ErrorMessage, PageHeader, Skeleton } from '../components/Status.jsx';
import Icon from '../icons.jsx';
import { copy, cap } from '../copy.js';
import { endpoint, formatTime, humanBytes, pct, protoName, relativeTime, serviceName, tierOf } from '../format.js';

const A = copy.activity;
const loadFlows = () => api.flows(150);

// Round 3 (CT3-01): flows matching a "This is fine" rule keep their real result but never
// warn; a subtle chip says so.
function AllowedChip({ flow }) {
  if (!flow.allowed_by_rule) return null;
  return (
    <span className="chip-allowed" title={A.allowedTitle}>
      <Chip tone="muted" icon="eye">
        {A.allowedChip}
      </Chip>
    </span>
  );
}

function remoteLabel(flow, side) {
  // Prefer the website name the device asked for, then a reverse-DNS name, else the label.
  if (side.kind !== 'own' && side.kind !== 'server') {
    if (flow.server_name) return flow.server_name;
    if (flow.resolved_host) return flow.resolved_host;
  }
  return side.name;
}

export default function Activity() {
  const { data, error, loading, reload } = usePoll(loadFlows, 10000);
  const { directory } = useData();
  const [tech, setTech] = useState(false);
  const [flaggedOnly, setFlaggedOnly] = useState(false);

  const flows = (data || []).filter((f) => !flaggedOnly || f.verdict === 'suspicious' || f.verdict === 'malicious');

  return (
    <section className="page">
      <PageHeader title={A.title} lead={A.lead}>
        <div className="segmented" role="group" aria-label={A.filterLabel}>
          <button type="button" aria-pressed={!flaggedOnly} onClick={() => setFlaggedOnly(false)}>
            {A.filterAll}
          </button>
          <button type="button" aria-pressed={flaggedOnly} onClick={() => setFlaggedOnly(true)}>
            {A.filterFlagged}
          </button>
        </div>
        <button type="button" className="btn btn-quiet" aria-pressed={tech} onClick={() => setTech((t) => !t)}>
          <Icon name={tech ? 'eye-off' : 'eye'} />
          {tech ? A.hideTech : A.showTech}
        </button>
      </PageHeader>
      <ErrorMessage message={error && !data ? error : ''} onRetry={reload} />

      {loading && !data ? (
        <Skeleton rows={6} height={60} />
      ) : flows.length === 0 ? (
        <Empty icon="activity">{flaggedOnly ? A.emptyFlagged : A.empty}</Empty>
      ) : tech ? (
        <TechTable flows={flows} directory={directory} />
      ) : (
        <ul className="flow-list card">
          {flows.map((f) => {
            const src = directory.resolve(f.src_ip, f.agent_id);
            const dst = directory.resolve(f.dst_ip, f.agent_id);
            const fromRaw = remoteLabel(f, src);
            const from = fromRaw.includes(' ') ? cap(fromRaw) : fromRaw; // phrases start upper-case; host names stay as-is
            const to = remoteLabel(f, dst);
            const service = serviceName(f);
            const size = humanBytes(f.bytes);
            return (
              <li key={f.id} className={`flow-row verdict-${f.verdict || 'unknown'}`} aria-label={A.rowLabel(from, to, service, size, verdictLabel(f.verdict) + (f.allowed_by_rule ? `, ${A.allowedChip}` : ''))}>
                <div className="flow-who">
                  <span className="flow-from untrusted">{from}</span>
                  <Icon name="arrow-right" size={16} className="flow-arrow" />
                  <span className="flow-to untrusted">{to}</span>
                </div>
                <div className="flow-meta">
                  <span>{service}</span>
                  <span className="dot-sep" aria-hidden="true" />
                  <span>{size}</span>
                  <span className="dot-sep" aria-hidden="true" />
                  <time dateTime={f.flow_start} title={formatTime(f.flow_start)}>
                    {relativeTime(f.flow_start)}
                  </time>
                </div>
                <div className="flow-verdict">
                  <VerdictChip verdict={f.verdict} />
                  <AllowedChip flow={f} />
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

function TechTable({ flows, directory }) {
  const C = A.cols;
  return (
    <div className="table-wrap card">
      <table>
        <thead>
          <tr>
            <th scope="col">{C.time}</th>
            <th scope="col">{C.device}</th>
            <th scope="col">{C.from}</th>
            <th scope="col">{C.to}</th>
            <th scope="col">{C.protocol}</th>
            <th scope="col">{C.app}</th>
            <th scope="col" className="num">{C.size}</th>
            <th scope="col">{C.verdict}</th>
            <th scope="col">{C.tier}</th>
            <th scope="col" className="num">{C.confidence}</th>
          </tr>
        </thead>
        <tbody>
          {flows.map((f) => (
            <tr key={f.id}>
              <td className="nowrap">{formatTime(f.flow_start)}</td>
              <td className="nowrap untrusted">{directory.agentName(f.agent_id)}</td>
              <td className="mono nowrap">{endpoint(f.src_ip, f.src_port)}</td>
              <td className="mono nowrap">
                {endpoint(f.dst_ip, f.dst_port)}
                {(f.server_name || f.resolved_host) && (
                  <div className="muted small untrusted">{f.server_name || f.resolved_host}</div>
                )}
              </td>
              <td>{protoName(f.protocol)}</td>
              <td className="nowrap untrusted">{f.application || '—'}</td>
              <td className="num nowrap">
                {humanBytes(f.bytes)}
                <div className="muted small">{A.packets(f.packets)}</div>
              </td>
              <td>
                <VerdictChip verdict={f.verdict} />
                <AllowedChip flow={f} />
              </td>
              <td className="nowrap">{copy.tier[tierOf(f)] || copy.tier.none}</td>
              <td className="num">{pct(f.confidence)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
