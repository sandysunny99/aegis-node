import { AnimatePresence, motion } from 'framer-motion';
import { useEffect, useState } from 'react';
import { getRemediationReport, getScanReport } from '../api';
import { formatTime } from '../data/useDatasets';
import { describeLimitation } from '../status/limitations';
import { verdictLabel } from '../status/history';
import { plainDashes } from '../status/text';
import Icon from '../ui/Icon';
import Skeleton from '../ui/Skeleton';
import StatusPill from '../ui/StatusPill';

const REMEDIATED = new Set(['remediated', 'partial_remediated', 'remediated_unverified']);
const OUTCOME = {
  completed: 'Verified: the sanitized copy passed its re-scan.',
  partial: 'Partial: the re-scan still found actionable content.',
  unverified: 'Unverified: the re-scan could not confirm the copy is clean.',
};

/** "column='id', row=1" and "col='id', row=1" name the same cell. */
export const cellKey = (loc) => String(loc ?? '').replace(/\bcolumn=/, 'col=').replace(/\s+/g, '');

function Diff({ id }) {
  const [state, setState] = useState({ kind: 'loading' });
  useEffect(() => {
    let live = true;
    Promise.all([getRemediationReport(id), getScanReport(id).catch(() => null)])
      .then(([rem, scan]) => { if (live) setState({ kind: 'ready', rem, scan }); })
      .catch((e) => { if (live) setState({ kind: 'error', msg: e.message }); });
    return () => { live = false; };
  }, [id]);

  if (state.kind === 'loading') return <Skeleton height="320px" />;
  if (state.kind === 'error') return <p className="insp__warn">The remediation report could not be loaded: {state.msg}</p>;
  const { rem, scan } = state;
  const before = new Map((scan?.findings ?? []).map((f) => [`${f.rule_id}|${cellKey(f.location)}`, f]));

  return (
    <div className="rem">
      <dl className="rem__facts">
        <div><dt>Outcome</dt><dd>{OUTCOME[rem.remediation_status] ?? rem.remediation_status}</dd></div>
        <div><dt>Re-scan verdict</dt><dd>{rem.rescan_verdict ? verdictLabel(rem.rescan_verdict) : 'Not recorded'}</dd></div>
        <div><dt>Risk score</dt><dd className="mono">{rem.original_risk_score?.toFixed(1)} → {rem.sanitized_risk_score?.toFixed(1)}</dd></div>
        <div><dt>Findings</dt><dd className="mono">{rem.original_findings_count} → {rem.remaining_findings_count} <span className="muted">({rem.resolved_findings_count} resolved)</span></dd></div>
        <div><dt>Cells changed</dt><dd className="mono">{rem.changes_count}</dd></div>
        <div><dt>Rows unchanged</dt><dd className="mono">{rem.integrity_preserved} % <span className="muted">({rem.integrity_method?.replace('_', ' ')})</span></dd></div>
      </dl>
      <div className="rem__hashes">
        <div><span className="muted">Original SHA-256</span><code className="mono break">{rem.original_sha256}</code></div>
        <div><span className="muted">Sanitized SHA-256</span><code className="mono break">{rem.sanitized_sha256}</code></div>
      </div>

      <div className="rem__grid" role="table" aria-label="Original and sanitized values per changed cell">
        <div className="rem__row rem__row--head" role="row">
          <span role="columnheader">Cell and rule</span>
          <span role="columnheader">Original</span>
          <span role="columnheader">Sanitized</span>
        </div>
        {(rem.actions ?? []).map((a, i) => {
          const f = before.get(`${a.rule_id}|${cellKey(a.location)}`);
          return (
            <motion.div
              key={`${a.rule_id}-${a.location}`}
              className="rem__row"
              role="row"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.2, delay: Math.min(i, 8) * 0.04 }}
            >
              <span role="cell" className="rem__where">
                <span className="mono">{a.location}</span>
                <span className="mono muted">{a.rule_id}{f?.severity ? `, ${f.severity}` : ''}</span>
              </span>
              <span role="cell" className="rem__val rem__val--before">
                {f?.sample != null ? <code className="mono break">{f.sample}</code> : <span className="muted">Not in the scan report</span>}
                {f?.description && <span className="muted rem__why">{plainDashes(f.description)}</span>}
              </span>
              <span role="cell" className="rem__val rem__val--after">
                {a.sample_after != null ? <code className="mono break">{a.sample_after}</code> : <span className="muted">Not recorded</span>}
                <span className="muted rem__why">{a.action_taken}</span>
              </span>
            </motion.div>
          );
        })}
        {(rem.actions ?? []).length === 0 && <p className="muted">The remediator recorded no cell changes.</p>}
      </div>
      {rem.rescan_limitations?.length > 0 && (
        <ul className="rem__limits">
          {rem.rescan_limitations.map((l) => <li key={l} className="insp__warn">{describeLimitation(l)}</li>)}
        </ul>
      )}
      <p className="muted rs__small">
        Remediated {formatTime(rem.remediated_at)}. Values are the truncated samples the scanner and remediator store, rendered as
        inert text. The original file is never modified.
      </p>
    </div>
  );
}

/** Remediation Center: original versus sanitized values for each dataset that has been remediated. */
export default function RemediationPage({ datasets, state }) {
  const list = datasets.filter((d) => REMEDIATED.has(d.shown));
  const [pick, setPick] = useState(null);
  const current = list.find((d) => d.dataset_id === pick) ?? list[0];

  return (
    <div className="cc">
      <header className="page-head">
        <div>
          <h1 className="page-head__title">Remediation Center</h1>
          <p className="page-head__lede">
            What the sanitizer changed, cell by cell, and whether the sanitized copy passed its own re-scan. Only a verified
            re-scan counts as remediated.
          </p>
        </div>
      </header>
      {state === 'loading' && <Skeleton height="320px" />}
      {state !== 'loading' && list.length === 0 && (
        <div className="panel">
          <p>No dataset from this browser has been remediated yet.</p>
          <p className="muted">Open a scanned dataset with findings and choose remediate; its before and after view appears here.</p>
        </div>
      )}
      {list.length > 0 && (
        <div className="rem__layout">
          <nav className="panel rem__list" aria-label="Remediated datasets">
            <ul>
              {list.map((d) => (
                <li key={d.dataset_id}>
                  <button type="button" className="rem__pick" aria-current={d.dataset_id === current.dataset_id ? 'true' : undefined} onClick={() => setPick(d.dataset_id)}>
                    <span className="break">{d.original_filename}</span>
                    <StatusPill status={d.shown} size="sm" />
                  </button>
                </li>
              ))}
            </ul>
          </nav>
          <section className="panel" aria-labelledby="rem-title">
            <header className="panel__head">
              <h2 id="rem-title" className="break">{current.original_filename}</h2>
              <a className="panel__link" href={`#/app/datasets/${current.dataset_id}`}>Open dataset <Icon name="ArrowRight" size={14} /></a>
            </header>
            <AnimatePresence mode="wait" initial={false}>
              <motion.div key={current.dataset_id} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
                <Diff id={current.dataset_id} />
              </motion.div>
            </AnimatePresence>
          </section>
        </div>
      )}
    </div>
  );
}
