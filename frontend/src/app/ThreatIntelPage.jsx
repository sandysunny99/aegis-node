import { useEffect, useMemo, useState } from 'react';
import { getScanReport, listScans } from '../api';
import { useDetectors } from '../data/useDetectors';
import { NODE_KINDS, buildIocGraph, layoutGraph, neighbourhood, sharedNodes } from '../status/iocGraph';
import { enrichmentSummary } from '../status/layers';
import Icon from '../ui/Icon';
import Skeleton from '../ui/Skeleton';
import StatusPill from '../ui/StatusPill';

const KIND_LABEL = { dataset: 'Dataset', hash: 'File hash', rule: 'Finding rule', indicator: 'Indicator', provider: 'Intel provider' };
const EDGE_LABEL = { hash: 'has hash', finding: 'triggered', contains: 'contains', lookup: 'looked up at' };

/** Latest report + file hash for each scanned dataset from this browser (at most 30). */
function useReports(datasets) {
  const scanned = datasets.filter((d) => d.scanned_at).slice(0, 30);
  const key = scanned.map((d) => `${d.dataset_id}:${d.scans_count}`).join(',');
  const [state, setState] = useState({ kind: 'loading', items: [] });
  useEffect(() => {
    let live = true;
    const hashes = listScans({ target: 'original' }, 1, 100)
      .then((r) => {
        const m = new Map();
        for (const s of r.items ?? []) if (!m.has(s.dataset_id) && s.sha256) m.set(s.dataset_id, s.sha256);
        return m;
      })
      .catch(() => new Map());
    Promise.all([hashes, ...scanned.map((d) => getScanReport(d.dataset_id).catch(() => null))]).then(([hm, ...reports]) => {
      if (!live) return;
      setState({
        kind: 'ready',
        items: scanned.map((d, i) => ({ dataset: d, sha256: hm.get(d.dataset_id), report: reports[i] })),
        failed: reports.filter((r) => !r).length,
      });
    });
    return () => { live = false; };
  }, [key]);
  return state;
}

function Graph({ graph, selected, onSelect, hiddenKinds, query }) {
  const { pos, width, height } = useMemo(() => layoutGraph(graph), [graph]);
  const focus = selected ? neighbourhood(graph, selected) : null;
  const q = query.trim().toLowerCase();
  const hit = (n) => !q || n.label.toLowerCase().includes(q) || (n.full ?? '').includes(q);
  const visible = (n) => !hiddenKinds.has(n.kind);
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));

  return (
    <svg className="iocg" viewBox={`0 0 ${width} ${height}`} role="group" aria-label="Relationship graph">
      {['Datasets', 'Hashes, rules and indicators', 'Intel providers'].map((t, i) => (
        <text key={t} x={[134, width / 2, width - 134][i]} y="14" className="iocg__col" textAnchor="middle">{t}</text>
      ))}
      {graph.edges.map((e) => {
        const a = pos.get(e.from);
        const b = pos.get(e.to);
        if (!visible(byId.get(e.from)) || !visible(byId.get(e.to))) return null;
        const on = focus?.edges.includes(e);
        const mid = (a.x + b.x) / 2;
        return (
          <path
            key={`${e.id}${on ? '-on' : ''}`}
            d={`M${a.x},${a.y} C${mid},${a.y} ${mid},${b.y} ${b.x},${b.y}`}
            className={`iocg__edge iocg__edge--${e.kind}${on ? ' is-on' : ''}${focus && !on ? ' is-dim' : ''}${e.kind === 'lookup' && e.details.some((d) => d === 'match' || d === 'malicious') ? ' is-match' : ''}`}
            pathLength="1"
          />
        );
      })}
      {graph.nodes.filter(visible).map((n) => {
        const p = pos.get(n.id);
        const dim = (focus && !focus.ids.has(n.id)) || !hit(n);
        const left = n.kind === 'dataset';
        return (
          <g
            key={n.id}
            className={`iocg__node iocg__node--${n.kind}${n.id === selected ? ' is-selected' : ''}${dim ? ' is-dim' : ''}`}
            transform={`translate(${p.x},${p.y})`}
            tabIndex={0}
            role="button"
            aria-pressed={n.id === selected}
            aria-label={`${KIND_LABEL[n.kind]} ${n.full ?? n.label}, ${n.degree} connection${n.degree === 1 ? '' : 's'}`}
            onClick={() => onSelect(n.id === selected ? null : n.id)}
            onKeyDown={(ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onSelect(n.id === selected ? null : n.id); } }}
          >
            <polygon points="-7,0 -3.5,-6 3.5,-6 7,0 3.5,6 -3.5,6" />
            <text x={left ? -14 : 14} y="4" textAnchor={left ? 'end' : 'start'}>{n.label.length > 34 ? `${n.label.slice(0, 33)}…` : n.label}</text>
          </g>
        );
      })}
    </svg>
  );
}

function NodeInspector({ graph, id, datasets }) {
  const n = graph.nodes.find((x) => x.id === id);
  if (!n) {
    return (
      <div className="insp__body insp__empty">
        <span className="insp__hex" aria-hidden="true" />
        <p>Select a node to see the evidence behind each of its connections.</p>
      </div>
    );
  }
  const { edges } = neighbourhood(graph, id);
  const label = (nid) => graph.nodes.find((x) => x.id === nid)?.label ?? nid;
  const ds = n.kind === 'dataset' ? datasets.find((d) => d.dataset_id === n.datasetId) : null;
  return (
    <div className="insp__body">
      <header className="insp__head">
        <span className="insp__kicker">{KIND_LABEL[n.kind]}{n.type ? ` (${n.type})` : ''}</span>
        <h2 className="insp__title break">{n.kind === 'hash' ? 'SHA-256' : n.label}</h2>
        {n.full && <p className="mono muted insp__id">{n.full}</p>}
        {ds && <StatusPill status={ds.shown} size="sm" />}
      </header>
      <section className="insp__sec">
        <h3>Connections <span className="muted mono">{edges.length}</span></h3>
        <ul className="iocg__list">
          {edges.map((e) => (
            <li key={e.id}>
              <span className="mono">{label(e.from)}</span> <span className="muted">{EDGE_LABEL[e.kind]}</span> <span className="mono">{label(e.to)}</span>
              {e.details.length > 0 && <span className="muted iocg__detail">{e.details.join('; ')}</span>}
            </li>
          ))}
        </ul>
      </section>
      {ds && <a className="plate-link plate-link--primary" href={`#/app/datasets/${ds.dataset_id}`}>Inspect dataset <Icon name="ArrowRight" size={16} /></a>}
      <p className="muted insp__note">A shared indicator or rule means the datasets contain the same thing. It says nothing about who made them.</p>
    </div>
  );
}

/** Threat Intelligence: datasets, hashes, rules, indicators and providers from real reports. */
export default function ThreatIntelPage({ datasets }) {
  const state = useReports(datasets);
  const catalog = useDetectors();
  const graph = useMemo(() => buildIocGraph(state.items), [state.items]);
  const shared = useMemo(() => sharedNodes(graph), [graph]);
  const [selected, setSelected] = useState(null);
  const [hidden, setHidden] = useState(() => new Set());
  const [query, setQuery] = useState('');
  const intelOn = (catalog ?? []).filter((d) => d.layer === 'L4' && d.enabled);
  const evidenceCount = state.items.reduce((n, it) => n + (it.report?.threat_intel?.evidence?.length ?? 0), 0);
  const enrich = state.items.map((it) => it.report?.threat_intel?.enrichment_status).filter(Boolean);

  const toggle = (k) => setHidden((h) => { const s = new Set(h); if (s.has(k)) s.delete(k); else s.add(k); return s; });

  return (
    <div className="cc">
      <header className="page-head">
        <div>
          <h1 className="page-head__title">Threat Intelligence</h1>
          <p className="page-head__lede">
            How your datasets connect through file hashes, finding rules and the indicators that were looked up. Providers only
            ever receive hashes or extracted IOCs, never the file. A connection is co-occurrence, not attribution.
          </p>
        </div>
      </header>

      <ul className="metrics metrics--4" aria-label="Threat-intelligence figures">
        <li className="metric"><div className="metric__btn metric__btn--static"><span className="metric__label">Providers enabled</span><span className="metric__value mono">{catalog ? intelOn.length : 'n/a'}</span><span className="metric__note">{intelOn.map((d) => d.name).join(', ') || 'none on this server'}</span></div></li>
        <li className="metric"><div className="metric__btn metric__btn--static"><span className="metric__label">Lookups in your reports</span><span className="metric__value mono">{evidenceCount}</span><span className="metric__note">{enrich.length ? `Enrichment: ${[...new Set(enrich)].map((s) => enrichmentSummary({ enrichment_status: s }).word.toLowerCase()).join(', ')}` : 'No scanned datasets'}</span></div></li>
        <li className="metric"><div className="metric__btn metric__btn--static"><span className="metric__label">Shared by 2+ datasets</span><span className="metric__value mono">{shared.length}</span><span className="metric__note">{shared.slice(0, 3).map((n) => n.label).join(', ') || 'Nothing shared'}</span></div></li>
        <li className="metric"><div className="metric__btn metric__btn--static"><span className="metric__label">Graph</span><span className="metric__value mono">{graph.nodes.length}</span><span className="metric__note">{graph.edges.length} connections</span></div></li>
      </ul>

      <div className="cc__grid">
        <section className="panel" aria-labelledby="ti-graph">
          <header className="panel__head">
            <h2 id="ti-graph">Relationships</h2>
            <label className="field-inline">
              <Icon name="Search" size={16} />
              <span className="visually-hidden">Highlight nodes by name or hash</span>
              <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Find a rule, IOC or hash" />
            </label>
          </header>
          <div className="seg" role="group" aria-label="Show node types">
            {NODE_KINDS.map((k) => (
              <button key={k} type="button" className="seg__opt" aria-pressed={!hidden.has(k)} data-kind={k} onClick={() => toggle(k)}>
                <span className="seg__swatch" aria-hidden="true" />{KIND_LABEL[k]} <span className="mono muted">{graph.nodes.filter((n) => n.kind === k).length}</span>
              </button>
            ))}
          </div>
          {state.kind === 'loading' && <Skeleton height="360px" />}
          {state.kind === 'ready' && graph.nodes.length === 0 && <p className="muted panel__empty">No scanned datasets from this browser yet.</p>}
          {state.kind === 'ready' && graph.nodes.length > 0 && (
            <div className="iocg__wrap"><Graph graph={graph} selected={selected} onSelect={setSelected} hiddenKinds={hidden} query={query} /></div>
          )}
          {state.kind === 'ready' && evidenceCount === 0 && graph.nodes.length > 0 && (
            <p className="muted panel__foot">
              No threat-intelligence lookups are recorded in these reports, so the graph shows datasets, hashes and rules only.
              {catalog && intelOn.length === 0 ? ' No provider is enabled on this server.' : ''}
            </p>
          )}
          {state.failed > 0 && <p className="insp__warn">{state.failed} report{state.failed === 1 ? '' : 's'} could not be loaded and are left out.</p>}
        </section>
        <aside className="insp" aria-label="Node inspector">
          <div className="insp__bar"><span className="insp__kicker">Evidence</span></div>
          <NodeInspector graph={graph} id={selected} datasets={datasets} />
        </aside>
      </div>
    </div>
  );
}
