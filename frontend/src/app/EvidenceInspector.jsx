import { AnimatePresence, motion } from 'framer-motion';
import { useEffect, useState } from 'react';
import { getScanReport } from '../api';
import { formatBytes, formatTime } from '../data/useDatasets';
import { verdictLabel } from '../status/history';
import { antivirusSummary, coverageSummary, enrichmentSummary } from '../status/layers';
import { statusToPlate } from '../status/statusToPlate';
import { plainDashes } from '../status/text';
import Icon from '../ui/Icon';
import StatusPill from '../ui/StatusPill';

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, informational: 4 };
const LOCAL_LAYERS = new Set(['L1', 'L2', 'L3']);
const DETECTOR_LABEL = {
  clamav: 'Antivirus (ClamAV)',
  yara: 'YARA rules',
  content_rules: 'Content rules',
  encoding_normalization: 'Encoding normalisation',
  heuristics: 'Heuristics',
  libmagic: 'File type (libmagic)',
  pefile: 'PE analysis (pefile)',
};

/** Remediation availability, from the status and the findings the remediator acts on. */
export function remediationState(dataset, findings) {
  const s = dataset.shown;
  if (s === 'uploaded' || s === 'scanning') return { tone: 'neutral', text: 'Scan the dataset first.' };
  if (s === 'remediated') return { tone: 'clean', text: 'Remediated, and the sanitized copy passed its verification re-scan.' };
  if (s === 'remediated_unverified') return { tone: 'risk', text: 'A sanitized copy exists, but its re-scan could not verify it.' };
  if (s === 'partial_remediated') return { tone: 'risk', text: 'A sanitized copy exists; its re-scan still found actionable content.' };
  if (!findings) return { tone: 'neutral', text: 'Loading the findings.' };
  const actionable = findings.filter((f) => f.category !== 'malware_reference' && !['low', 'info', 'informational'].includes(String(f.severity).toLowerCase()));
  if (actionable.length) {
    return { tone: 'risk', text: `${actionable.length} actionable finding${actionable.length === 1 ? '' : 's'}: a sanitized copy can be generated and re-scanned.` };
  }
  return { tone: 'neutral', text: 'Nothing actionable to remediate.' };
}

/** What ran for this scan: each local detector from the catalogue, minus the scan's gaps. */
function detectorCoverage(report, catalog) {
  if (!report) return null;
  const gaps = new Map(
    (report.verification_limitations ?? [])
      .map((code) => String(code).split(':'))
      .filter(([kind]) => kind === 'DETECTOR_UNAVAILABLE' || kind === 'DETECTOR_DISABLED')
      .map(([kind, name]) => [name, kind === 'DETECTOR_DISABLED' ? 'off' : 'unavailable']),
  );
  const local = (catalog ?? []).filter((d) => LOCAL_LAYERS.has(d.layer) && d.name !== 'clamav');
  const rows = local.map((d) => ({
    name: DETECTOR_LABEL[d.name] ?? d.name,
    state: !d.enabled ? 'off' : gaps.get(d.name) ?? (d.available ? 'ran' : 'unavailable'),
  }));
  return { av: antivirusSummary(report), rows };
}

const STATE_ICON = { ran: 'Check', unavailable: 'CircleAlert', off: 'Minus' };
const STATE_WORD = { ran: 'ran', unavailable: 'unavailable', off: 'switched off' };

function Field({ label, children, mono }) {
  return (
    <div className="insp__field">
      <dt>{label}</dt>
      <dd className={mono ? 'mono break' : 'break'}>{children}</dd>
    </div>
  );
}

function InspectorBody({ dataset, catalog }) {
  const [report, setReport] = useState(null);
  const [state, setState] = useState(dataset.scanned_at ? 'loading' : 'none');

  useEffect(() => {
    if (!dataset.scanned_at) return undefined;
    let live = true;
    getScanReport(dataset.dataset_id)
      .then((r) => { if (live) { setReport(r); setState('ready'); } })
      .catch(() => { if (live) setState('error'); });
    return () => { live = false; };
  }, [dataset.dataset_id, dataset.scanned_at]);

  const s = statusToPlate(dataset.shown);
  const findings = report?.findings ?? (state === 'none' ? [] : null);
  const top = (findings ?? []).slice().sort(
    (a, b) => (SEVERITY_ORDER[a.severity?.toLowerCase()] ?? 5) - (SEVERITY_ORDER[b.severity?.toLowerCase()] ?? 5),
  ).slice(0, 3);
  const coverage = coverageSummary(report);
  const detectors = detectorCoverage(report, catalog);
  const enrich = report?.threat_intel ? enrichmentSummary(report.threat_intel) : null;
  const remediation = remediationState(dataset, findings);

  return (
    <>
      <header className="insp__head">
        <StatusPill status={dataset.shown} />
        <h2 className="insp__title break">{dataset.original_filename}</h2>
        <p className="mono muted insp__id">{dataset.dataset_id}</p>
      </header>

      <dl className="insp__grid">
        <Field label="Format">{(dataset.file_format ?? '').toUpperCase() || 'Not recorded'}</Field>
        <Field label="Size" mono>{formatBytes(dataset.file_size_bytes)}</Field>
        <Field label="Last scan" mono>{formatTime(dataset.scanned_at)}</Field>
        <Field label="Scans">{dataset.scans_count ?? 0}</Field>
        <Field label="Verdict">{dataset.verdict ? verdictLabel(dataset.verdict) : 'No verdict yet'}</Field>
        <Field label="Risk score" mono>{dataset.risk_score != null ? dataset.risk_score.toFixed(1) : 'Not scored'}</Field>
      </dl>

      <section className="insp__sec" aria-labelledby="insp-findings">
        <h3 id="insp-findings">
          Findings <span className="muted mono">{dataset.threats_found_count ?? 0}</span>
        </h3>
        {state === 'loading' && <p className="muted">Loading the scan report.</p>}
        {state === 'error' && <p className="insp__warn">The scan report could not be loaded. Open the dataset to retry.</p>}
        {state === 'none' && <p className="muted">Not scanned yet, so there are no findings.</p>}
        {state === 'ready' && top.length === 0 && <p className="muted">The scanner reported no findings.</p>}
        {top.length > 0 && (
          <ul className="insp__findings">
            {top.map((f, i) => (
              <li key={`${f.rule_id}-${i}`}>
                <span className={`finding__sev finding__sev--${(f.severity || 'unknown').toLowerCase()}`}>{(f.severity || 'unknown').toLowerCase()}</span>
                <span className="mono insp__rule">{f.rule_id}</span>
                <span className="insp__desc">{plainDashes(f.description)}</span>
                {f.location && <span className="muted mono insp__loc break">{f.location}</span>}
              </li>
            ))}
          </ul>
        )}
        {findings && findings.length > top.length && <p className="muted insp__more">{findings.length - top.length} more on the dataset page.</p>}
      </section>

      {detectors && (
        <section className="insp__sec" aria-labelledby="insp-coverage">
          <h3 id="insp-coverage">Detector coverage</h3>
          {coverage && <p className={coverage.full ? 'muted' : 'insp__warn'}>{coverage.text}</p>}
          {detectors.av && <p className={detectors.av.tone === 'neutral' ? 'muted' : 'insp__warn'}>{detectors.av.text}</p>}
          {detectors.rows.length > 0 && (
            <ul className="insp__detectors">
              {detectors.rows.map((r) => (
                <li key={r.name} data-state={r.state}>
                  <Icon name={STATE_ICON[r.state]} size={14} />
                  <span>{r.name}</span>
                  <span className="muted">{STATE_WORD[r.state]}</span>
                </li>
              ))}
            </ul>
          )}
          {enrich && <p className="muted">Threat intelligence: {enrich.word.toLowerCase()}. {enrich.text.replace(' below', '')}</p>}
        </section>
      )}

      <section className="insp__sec" aria-labelledby="insp-remed">
        <h3 id="insp-remed">Remediation</h3>
        <p className={remediation.tone === 'risk' ? 'insp__warn' : 'muted'}>{remediation.text}</p>
      </section>

      <div className="insp__actions">
        <a className="plate-link plate-link--primary" href={`#/app/datasets/${dataset.dataset_id}`}>
          Inspect dataset <Icon name="ArrowRight" size={16} />
        </a>
      </div>
      {s.plate === 'breached' && (
        <p className="muted insp__note">Quarantine is automatic on a malicious verdict; the original file is never served back.</p>
      )}
    </>
  );
}

/**
 * Right-hand evidence inspector for the selected plate. Reads the dataset's latest scan
 * report; every line is either a field the API returned or a sentence derived from one.
 */
export default function EvidenceInspector({ dataset, catalog, onClose }) {
  return (
    <aside className="insp" aria-label="Evidence inspector">
      <div className="insp__bar">
        <span className="insp__kicker">Evidence inspector</span>
        {dataset && onClose && (
          <button type="button" className="icon-btn icon-btn--sm" onClick={onClose} aria-label="Close inspector">
            <Icon name="X" size={16} />
          </button>
        )}
      </div>
      <AnimatePresence mode="wait" initial={false}>
        {dataset ? (
          <motion.div
            key={dataset.dataset_id}
            className="insp__body"
            initial={{ opacity: 0, x: 12 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: -8 }}
            transition={{ duration: 0.2, ease: [0.3, 0.7, 0.4, 1] }}
          >
            <InspectorBody dataset={dataset} catalog={catalog} />
          </motion.div>
        ) : (
          <motion.div key="empty" className="insp__body insp__empty" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
            <span className="insp__hex" aria-hidden="true" />
            <p>Select a plate on the shield or a row in the table to see its evidence here.</p>
            <p className="muted">Keyboard: focus the shield, use the arrow keys, then Enter.</p>
          </motion.div>
        )}
      </AnimatePresence>
    </aside>
  );
}
