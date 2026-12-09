import { motion } from 'framer-motion';
import { useEffect, useMemo, useState } from 'react';
import { listScans } from '../api';
import { formatTime } from '../data/useDatasets';
import { useDetectors } from '../data/useDetectors';
import Shield from '../shield/Shield';
import { historyMissing, verdictLabel, verdictStatus } from '../status/history';
import { SHIELD_LIMIT, datasetMetrics, detectorMetrics, shieldOrder } from '../status/metrics';
import { SEVERITY_GROUPS, inSeverity } from '../status/statusToPlate';
import Button from '../ui/Button';
import Icon from '../ui/Icon';
import Skeleton from '../ui/Skeleton';
import StatusPill from '../ui/StatusPill';
import EvidenceInspector from './EvidenceInspector';

const SELECTED_KEY = 'aegis.selected';

/** One figure in the metric strip. Clicking it applies the matching severity filter. */
function Metric({ label, value, note, tone, filter, active, onFilter }) {
  const body = (
    <>
      <span className="metric__label">{label}</span>
      <span className={`metric__value mono${tone ? ` metric__value--${tone}` : ''}`}>{value}</span>
      {note && <span className="metric__note">{note}</span>}
    </>
  );
  if (!filter) return <li className="metric"><div className="metric__btn metric__btn--static">{body}</div></li>;
  return (
    <li className="metric">
      <button type="button" className="metric__btn" aria-pressed={active} onClick={() => onFilter(active ? 'all' : filter)}>
        {body}
      </button>
    </li>
  );
}

function MetricStrip({ m, det, severity, onFilter }) {
  const detValue = det ? `${det.localAvailable}/${det.localTotal}` : 'n/a';
  const detNote = !det
    ? 'Detector list not available on this server'
    : det.localDown.length
      ? `Unavailable: ${det.localDown.join(', ')}`
      : 'All local detectors answering';
  return (
    <ul className="metrics" aria-label="Inventory figures">
      <Metric label="Datasets" value={m.total} note={m.notScanned ? `${m.notScanned} not scanned` : 'From this browser'} filter="all" active={false} onFilter={onFilter} />
      <Metric label="Verified clean" value={m.verifiedClean} note={m.limited ? `${m.limited} more clean on a limited scan` : 'Full scan, no findings'} tone="clean" filter="healthy" active={severity === 'healthy'} onFilter={onFilter} />
      <Metric label="Suspicious" value={m.suspicious} tone={m.suspicious ? 'risk' : undefined} filter="threat" active={severity === 'threat'} onFilter={onFilter} />
      <Metric label="Quarantined" value={m.quarantined} tone={m.quarantined ? 'breach' : undefined} note="Automatic on a malicious verdict" filter="threat" active={severity === 'threat'} onFilter={onFilter} />
      <Metric label="Incomplete or failed" value={m.incomplete} tone={m.incomplete ? 'risk' : undefined} filter="degraded" active={severity === 'degraded'} onFilter={onFilter} />
      <Metric label="Verified remediations" value={m.remediatedVerified} note={m.remediationOpen ? `${m.remediationOpen} not yet verified` : undefined} tone={m.remediatedVerified ? 'clean' : undefined} />
      <Metric label="Local detectors" value={detValue} note={detNote} tone={det && det.localDown.length ? 'risk' : undefined} />
    </ul>
  );
}

/** Recent scans of this browser's datasets (GET /api/v1/scans), newest first. */
function RecentEvidence({ datasets }) {
  const [state, setState] = useState({ kind: 'loading', items: [] });
  const byId = useMemo(() => new Map(datasets.map((d) => [d.dataset_id, d])), [datasets]);
  const key = datasets.map((d) => `${d.dataset_id}:${d.scans_count}`).join(',');

  useEffect(() => {
    let live = true;
    listScans({}, 1, 8)
      .then((r) => { if (live) setState({ kind: 'ready', items: r.items ?? [] }); })
      .catch((err) => { if (live) setState({ kind: historyMissing(err) ? 'missing' : 'error', items: [] }); });
    return () => { live = false; };
  }, [key]);

  return (
    <section className="panel" aria-labelledby="cc-evidence">
      <header className="panel__head">
        <h2 id="cc-evidence">Recent evidence</h2>
        <a href="#/app/history" className="panel__link">Verification &amp; audit <Icon name="ArrowRight" size={14} /></a>
      </header>
      {state.kind === 'loading' && <Skeleton height="160px" />}
      {state.kind === 'missing' && <p className="muted">This server has no scan history routes.</p>}
      {state.kind === 'error' && <p className="insp__warn">Scan history could not be loaded.</p>}
      {state.kind === 'ready' && state.items.length === 0 && <p className="muted">No scans yet.</p>}
      {state.items.length > 0 && (
        <ol className="timeline">
          {state.items.map((s) => {
            const d = byId.get(s.dataset_id);
            return (
              <li key={s.scan_id} className="timeline__item">
                <span className="timeline__dot" data-tone={verdictStatus(s.verdict)} aria-hidden="true" />
                <div className="timeline__main">
                  <a href={`#/app/history/${s.scan_id}`} className="break">
                    {d?.original_filename ?? s.dataset_id.slice(0, 12)}
                    {s.target === 'sanitized' ? ' (sanitized copy)' : ''}
                  </a>
                  <span className="muted">
                    {verdictLabel(s.verdict)}, {s.threats_found_count ?? 0} finding{s.threats_found_count === 1 ? '' : 's'}
                    {s.coverage_status && s.coverage_status !== 'FULL' ? `, ${s.coverage_status.toLowerCase()} coverage` : ''}
                  </span>
                </div>
                <time className="mono muted timeline__time" dateTime={s.completed_at ?? s.started_at}>{formatTime(s.completed_at ?? s.started_at, '')}</time>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}

function DatasetRows({ datasets, selectedId, onSelect }) {
  if (datasets.length === 0) return <p className="muted panel__empty">No dataset matches the filter.</p>;
  return (
    <div className="table-wrap">
      <table className="table table--compact">
        <caption className="visually-hidden">Datasets matching the current filter. Selecting a row selects its plate.</caption>
        <thead>
          <tr>
            <th scope="col">Dataset</th>
            <th scope="col">Status</th>
            <th scope="col" className="is-numeric">Findings</th>
            <th scope="col">Last scan</th>
          </tr>
        </thead>
        <tbody>
          {datasets.map((d) => (
            <tr key={d.dataset_id} className={d.dataset_id === selectedId ? 'is-selected' : undefined}>
              <td>
                <button type="button" className="row-btn break" aria-pressed={d.dataset_id === selectedId} onClick={() => onSelect(d)}>
                  {d.original_filename}
                </button>
              </td>
              <td><StatusPill status={d.shown} size="sm" /></td>
              <td className="is-numeric mono">{d.threats_found_count ?? 0}</td>
              <td className="mono muted">{formatTime(d.scanned_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function CommandCenter({ datasets, state, error, reload, theme, health }) {
  const catalog = useDetectors();
  const [severity, setSeverity] = useState('all');
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState(() => {
    try { return window.sessionStorage.getItem(SELECTED_KEY); } catch { return null; }
  });

  useEffect(() => {
    try {
      if (selectedId) window.sessionStorage.setItem(SELECTED_KEY, selectedId);
      else window.sessionStorage.removeItem(SELECTED_KEY);
    } catch { /* storage unavailable */ }
  }, [selectedId]);

  const ordered = useMemo(() => shieldOrder(datasets), [datasets]);
  const onShield = ordered.slice(0, SHIELD_LIMIT);
  const q = query.trim().toLowerCase();
  const matches = (d) => inSeverity(d.shown, severity) && (!q || d.original_filename.toLowerCase().includes(q) || d.dataset_id.startsWith(q));
  const visible = ordered.filter(matches);
  const dimmed = useMemo(
    () => new Set(onShield.filter((d) => !matches(d)).map((d) => d.dataset_id)),
    [onShield, severity, q],
  );
  const m = useMemo(() => datasetMetrics(datasets), [datasets]);
  const det = useMemo(() => detectorMetrics(catalog), [catalog]);
  const selected = datasets.find((d) => d.dataset_id === selectedId) ?? null;
  const select = (d) => setSelectedId(d.dataset_id);

  if (state === 'loading') {
    return (
      <div className="cc">
        <Skeleton height="88px" />
        <div className="cc__grid"><Skeleton height="520px" /><Skeleton height="520px" /></div>
      </div>
    );
  }
  if (state === 'error') {
    return (
      <div className="error-banner" role="alert">
        <Icon name="CircleAlert" />
        <span>Your datasets could not be loaded: {error}</span>
        <Button variant="ghost" onClick={reload}>Retry</Button>
      </div>
    );
  }

  const header = (
    <header className="page-head">
      <div>
        <h1 className="page-head__title">Command Center</h1>
        <p className="page-head__lede">
          Every plate is one dataset uploaded from this browser, coloured by its latest verdict. Figures are counts from
          the scanner&apos;s API; nothing here is estimated.
        </p>
      </div>
      <div className="page-head__actions">
        <Button variant="primary" onClick={() => { window.location.hash = '/app/scan'; }}>Scan a dataset</Button>
      </div>
    </header>
  );

  if (datasets.length === 0) {
    return (
      <div className="cc">
        {header}
        <div className="cc__empty">
          <Shield datasets={[]} mode="compact" theme={theme} label="Empty shield: no datasets yet" />
          <div>
            <h2>The shield is empty</h2>
            <p className="muted">
              Each dataset you upload from this browser becomes one plate. Upload a CSV, JSON, JSONL, Parquet, XLSX or TXT
              file{health?.max_file_size_mb ? ` up to ${health.max_file_size_mb} MB` : ''} and the scanner places it here with its verdict.
            </p>
            <Button variant="primary" onClick={() => { window.location.hash = '/app/scan'; }}>Scan your first dataset</Button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="cc">
      {header}
      <MetricStrip m={m} det={det} severity={severity} onFilter={setSeverity} />

      <div className="cc__grid">
        <div className="cc__main">
          <section className="panel panel--stage" aria-labelledby="cc-shield">
            <header className="panel__head panel__head--stage">
              <h2 id="cc-shield">The Bastion</h2>
              <label className="field-inline">
                <Icon name="Search" size={16} />
                <span className="visually-hidden">Filter datasets by name or id</span>
                <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter by name or id" />
              </label>
            </header>
            <div className="seg" role="radiogroup" aria-label="Severity filter">
              {[{ id: 'all', label: 'All' }, ...SEVERITY_GROUPS].map((g) => {
                const n = g.id === 'all' ? m.total : m.groups[g.id];
                return (
                  <button
                    key={g.id}
                    type="button"
                    role="radio"
                    aria-checked={severity === g.id}
                    className="seg__opt"
                    data-group={g.id}
                    title={g.hint}
                    onClick={() => setSeverity(g.id)}
                  >
                    {g.id !== 'all' && <span className="seg__swatch" aria-hidden="true" />}
                    {g.short ?? g.label} <span className="mono muted">{n}</span>
                  </button>
                );
              })}
            </div>
            <Shield
              datasets={onShield}
              mode="compact"
              theme={theme}
              onSelect={select}
              onClear={() => setSelectedId(null)}
              selectedId={selectedId}
              dimmed={dimmed}
            />
            <p className="muted panel__foot">
              Most urgent plates sit at the centre. Drag to turn the shield, scroll or use the buttons to zoom.
              {ordered.length > SHIELD_LIMIT ? ` The shield shows the ${SHIELD_LIMIT} most urgent of ${ordered.length} datasets; the table lists all.` : ''}
            </p>
          </section>

          <section className="panel" aria-labelledby="cc-table">
            <header className="panel__head">
              <h2 id="cc-table">
                Datasets <span className="mono muted">{visible.length}{visible.length !== ordered.length ? ` of ${ordered.length}` : ''}</span>
              </h2>
              <a href="#/app/datasets" className="panel__link">Dataset vault <Icon name="ArrowRight" size={14} /></a>
            </header>
            <motion.div key={`${severity}|${q}`} initial={{ opacity: 0.4 }} animate={{ opacity: 1 }} transition={{ duration: 0.16 }}>
              <DatasetRows datasets={visible} selectedId={selectedId} onSelect={select} />
            </motion.div>
          </section>
        </div>

        <div className="cc__side">
          <EvidenceInspector dataset={selected} catalog={catalog} onClose={() => setSelectedId(null)} />
          <RecentEvidence datasets={datasets} />
        </div>
      </div>
    </div>
  );
}
