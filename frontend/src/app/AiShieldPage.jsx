import { useEffect, useState } from 'react';
import { getAnalysis, getLlmProviders } from '../api';
import { formatTime } from '../data/useDatasets';
import { HOLDOUT_RUNS, binaryRates } from '../research/evidence';
import { GUARDRAIL_DECISIONS, GUARDRAIL_SIGNALS, GUARDRAIL_THRESHOLDS } from '../status/guardrail';
import { aiSummary } from '../status/layers';
import Icon from '../ui/Icon';
import Skeleton from '../ui/Skeleton';
import StatusPill from '../ui/StatusPill';

const pct = (x) => `${Math.round(x * 100)} %`;

function Decision({ status }) {
  const d = GUARDRAIL_DECISIONS[status];
  if (!d) return <span className="muted">{status ?? 'n/a'}</span>;
  return <span className={`gr-decision gr-decision--${d.tone}`}>{status}</span>;
}

/** GET /api/v1/datasets/llm/providers: what is configured, in fallback order. */
function Providers() {
  const [state, setState] = useState({ kind: 'loading' });
  useEffect(() => {
    getLlmProviders()
      .then((r) => setState({ kind: 'ready', data: r }))
      .catch((e) => setState({ kind: 'error', msg: e.message }));
  }, []);
  return (
    <section className="panel" aria-labelledby="ai-providers">
      <header className="panel__head"><h2 id="ai-providers">Model providers</h2></header>
      {state.kind === 'loading' && <Skeleton height="160px" />}
      {state.kind === 'error' && <p className="insp__warn">The provider list could not be loaded: {state.msg}</p>}
      {state.kind === 'ready' && (
        <>
          <ol className="prov">
            {state.data.providers.map((p) => (
              <li key={p.id} data-configured={p.configured}>
                <Icon name={p.configured ? 'Check' : 'Minus'} size={14} />
                <span className="prov__name">{p.name}</span>
                <span className="mono muted prov__model break">{p.model}</span>
                <span className="muted">{p.role}{p.configured ? '' : ', not configured'}</span>
              </li>
            ))}
          </ol>
          <p className="muted rs__small">
            Configured means a key is set on this server. Whether a provider answered is shown per analysis below; the chain
            moves to the next provider when one fails.
          </p>
        </>
      )}
    </section>
  );
}

/** Latest analysis of each scanned dataset from this browser (GET .../analysis?optional=true). */
function Decisions({ datasets }) {
  const scanned = datasets.filter((d) => d.scanned_at).slice(0, 30);
  const [rows, setRows] = useState(null);
  const key = scanned.map((d) => d.dataset_id).join(',');
  useEffect(() => {
    let live = true;
    Promise.all(scanned.map((d) => getAnalysis(d.dataset_id).then((a) => ({ d, a })).catch(() => ({ d, a: undefined }))))
      .then((r) => { if (live) setRows(r); });
    return () => { live = false; };
  }, [key]);

  const ran = rows?.filter((r) => r.a) ?? [];
  const counts = { ALLOW: 0, RESTRICT: 0, BLOCK: 0 };
  ran.forEach((r) => { if (counts[r.a.guardrail_status] != null) counts[r.a.guardrail_status] += 1; });

  return (
    <section className="panel" aria-labelledby="ai-decisions">
      <header className="panel__head">
        <h2 id="ai-decisions">Guardrail decisions on your datasets</h2>
        {rows && <span className="muted mono">{ran.length} analysed of {scanned.length} scanned</span>}
      </header>
      {!rows && <Skeleton height="160px" />}
      {rows && scanned.length === 0 && <p className="muted">No scanned datasets from this browser yet.</p>}
      {rows && scanned.length > 0 && (
        <>
          <ul className="gr-counts" aria-label="Decisions">
            {Object.entries(counts).map(([k, n]) => (
              <li key={k}><Decision status={k} /> <span className="mono">{n}</span> <span className="muted">{GUARDRAIL_DECISIONS[k].text}</span></li>
            ))}
          </ul>
          <div className="table-wrap">
            <table className="table table--compact">
              <thead>
                <tr>
                  <th scope="col">Dataset</th>
                  <th scope="col">Scan verdict</th>
                  <th scope="col">Guardrail</th>
                  <th scope="col">Signals</th>
                  <th scope="col">AI layer</th>
                  <th scope="col">When</th>
                </tr>
              </thead>
              <tbody>
                {rows.map(({ d, a }) => (
                  <tr key={d.dataset_id}>
                    <td><a href={`#/app/datasets/${d.dataset_id}`} className="break">{d.original_filename}</a></td>
                    <td><StatusPill status={d.shown} size="sm" /></td>
                    <td>{a ? <><Decision status={a.guardrail_status} /> <span className="mono muted">{a.guardrail_score}</span></> : <span className="muted">{a === null ? 'not analysed' : 'could not load'}</span>}</td>
                    <td className="mono gr-signals">{a && (a.guardrail_signals?.length ? a.guardrail_signals.join(', ') : <span className="muted">none</span>)}</td>
                    <td className="muted">{a ? `${aiSummary(a).word}${a.final_provider ? `, ${a.final_provider}` : ''}${a.fallback_used ? ' (fallback)' : ''}` : ''}</td>
                    <td className="mono muted">{a ? formatTime(a.created_at, '') : ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted rs__small">An analysis runs only when someone asks for it on the dataset page. Its result never changes the scan verdict.</p>
        </>
      )}
    </section>
  );
}

/** AI Shield: how the guardrail decides, which models are set up, what it decided, how well it is measured. */
export default function AiShieldPage({ datasets }) {
  const holdout = binaryRates(HOLDOUT_RUNS[HOLDOUT_RUNS.length - 1]);
  return (
    <div className="cc">
      <header className="page-head">
        <div>
          <h1 className="page-head__title">AI Shield</h1>
          <p className="page-head__lede">
            The model explains findings; it never sets a verdict. Before any model sees a scan, a deterministic guardrail screens
            the evidence for prompt injection and decides whether the model may see it.
          </p>
        </div>
      </header>

      <div className="ai-grid">
        <section className="panel" aria-labelledby="ai-policy">
          <header className="panel__head"><h2 id="ai-policy">Guardrail policy</h2></header>
          <ol className="gr-flow" aria-label="Decision rule">
            <li><span className="mono">score &lt; {GUARDRAIL_THRESHOLDS.RESTRICT}</span><Decision status="ALLOW" /><span className="muted">{GUARDRAIL_DECISIONS.ALLOW.text}</span></li>
            <li><span className="mono">score = {GUARDRAIL_THRESHOLDS.RESTRICT}</span><Decision status="RESTRICT" /><span className="muted">{GUARDRAIL_DECISIONS.RESTRICT.text}</span></li>
            <li><span className="mono">score ≥ {GUARDRAIL_THRESHOLDS.BLOCK}</span><Decision status="BLOCK" /><span className="muted">{GUARDRAIL_DECISIONS.BLOCK.text}</span></li>
          </ol>
          <div className="table-wrap">
            <table className="table table--compact">
              <thead><tr><th scope="col">Signal</th><th scope="col" className="is-numeric">Adds</th><th scope="col">Fires when</th></tr></thead>
              <tbody>
                {GUARDRAIL_SIGNALS.map((s) => (
                  <tr key={s.id}><td className="mono">{s.id}</td><td className="is-numeric mono">+{s.score}</td><td className="muted">{s.what}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="src muted">Source: <span className="mono">backend/services/guardrails.py</span>, checked by a unit test.</p>
        </section>

        <div className="ai-side">
          <section className="panel" aria-labelledby="ai-measured">
            <header className="panel__head">
              <h2 id="ai-measured">Measured</h2>
              <a href="#/app/research" className="panel__link">Research &amp; evaluation <Icon name="ArrowRight" size={14} /></a>
            </header>
            <dl className="insp__grid">
              <div className="insp__field"><dt>Sealed holdout recall</dt><dd className="mono">{pct(holdout.recall)} <span className="muted">({pct(holdout.recallCI[0])} to {pct(holdout.recallCI[1])})</span></dd></div>
              <div className="insp__field"><dt>False positives</dt><dd className="mono">{HOLDOUT_RUNS.at(-1).fp} / {HOLDOUT_RUNS.at(-1).fp + HOLDOUT_RUNS.at(-1).tn}</dd></div>
            </dl>
            <p className="muted rs__small">Indirect prompt injection (BIPIA test split). Attacks phrased as a plain task still pass, by design.</p>
          </section>
          <Providers />
        </div>
      </div>

      <Decisions datasets={datasets} />
    </div>
  );
}
