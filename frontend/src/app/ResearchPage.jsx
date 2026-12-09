import { useState } from 'react';
import {
  ABLATION, CALIBRATION, CLASSES, FIXED_SETS, GUARDRAIL_LATENCY, HOLDOUT_BY_TYPE, HOLDOUT_RUNS, binaryRates, matrixScores, wilson,
} from '../research/evidence';

const pct = (x, d = 0) => `${(x * 100).toFixed(d)} %`;
const ci = ([lo, hi]) => `${pct(lo)} to ${pct(hi)}`;
const REPO = 'https://github.com/sandysunny99/aegis-node/blob/main/';

function Source({ path, children }) {
  return (
    <p className="src muted">
      Source: <a href={`${REPO}${path}`} target="_blank" rel="noreferrer" className="mono">{path}</a>
      {children ? <> · {children}</> : null}
    </p>
  );
}

/**
 * Point and 95 % Wilson interval per row on a shared 0 to 100 % axis. Drawn only from
 * counts; the table next to it carries the same numbers for screen readers.
 */
function IntervalPlot({ rows }) {
  const W = 520;
  const rowH = 34;
  const left = 150;
  const right = 16;
  const top = 20;
  const H = top + rows.length * rowH + 8;
  const x = (v) => left + v * (W - left - right);
  return (
    <svg className="ival" viewBox={`0 0 ${W} ${H}`} aria-hidden="true">
      {[0, 0.25, 0.5, 0.75, 1].map((t) => (
        <g key={t}>
          <line x1={x(t)} x2={x(t)} y1={top - 6} y2={H - 8} className="ival__grid" />
          <text x={x(t)} y={12} className="ival__tick" textAnchor="middle">{pct(t)}</text>
        </g>
      ))}
      {rows.map((r, i) => {
        const y = top + i * rowH + rowH / 2;
        return (
          <g key={r.label} className={`ival__row ival__row--${r.kind}`}>
            <text x={left - 10} y={y + 4} className="ival__label" textAnchor="end">{r.label}</text>
            <line x1={x(r.ci[0])} x2={x(r.ci[1])} y1={y} y2={y} className="ival__ci" />
            <line x1={x(r.ci[0])} x2={x(r.ci[0])} y1={y - 5} y2={y + 5} className="ival__ci" />
            <line x1={x(r.ci[1])} x2={x(r.ci[1])} y1={y - 5} y2={y + 5} className="ival__ci" />
            <rect x={x(r.v) - 5} y={y - 5} width="10" height="10" transform={`rotate(45 ${x(r.v)} ${y})`} className="ival__pt" />
          </g>
        );
      })}
    </svg>
  );
}

function Guardrail() {
  const cal = { before: binaryRates(CALIBRATION.before), after: binaryRates(CALIBRATION.after) };
  const hold = { before: binaryRates(HOLDOUT_RUNS[0]), after: binaryRates(HOLDOUT_RUNS[1]) };
  const rows = [
    { label: 'Calibration, before', v: cal.before.recall, ci: cal.before.recallCI, kind: 'before' },
    { label: 'Calibration, after', v: cal.after.recall, ci: cal.after.recallCI, kind: 'cal' },
    { label: 'Sealed holdout, before', v: hold.before.recall, ci: hold.before.recallCI, kind: 'before' },
    { label: 'Sealed holdout, after', v: hold.after.recall, ci: hold.after.recallCI, kind: 'hold' },
  ];
  const tableRows = [
    ['Calibration (BIPIA train)', 'before', CALIBRATION.before, cal.before],
    ['Calibration (BIPIA train)', 'after', CALIBRATION.after, cal.after],
    ['Sealed holdout (BIPIA test)', 'before', HOLDOUT_RUNS[0], hold.before],
    ['Sealed holdout (BIPIA test)', 'after', HOLDOUT_RUNS[1], hold.after],
  ];
  return (
    <section className="panel rs" aria-labelledby="rs-guard">
      <header className="panel__head">
        <h2 id="rs-guard">Indirect prompt injection: guardrail recall</h2>
      </header>
      <p className="rs__lede">
        150 attack and 150 benign items per set, from Microsoft BIPIA (MIT). Rules were tuned on the calibration set only.
        The holdout hashes were committed before any change, and it has been opened twice, both openings logged.
      </p>
      <div className="rs__split">
        <figure className="rs__fig">
          <IntervalPlot rows={rows} />
          <figcaption className="muted">Recall with 95 % Wilson interval. False-positive rate is 0 of 150 in every row (interval 0 to {pct(wilson(0, 150)[1], 1)}).</figcaption>
        </figure>
        <div className="table-wrap">
          <table className="table table--compact">
            <caption className="visually-hidden">Guardrail results per set</caption>
            <thead>
              <tr><th scope="col">Set</th><th scope="col">Rules</th><th scope="col" className="is-numeric">TP / 150</th><th scope="col" className="is-numeric">FP / 150</th><th scope="col">Recall (95 % CI)</th></tr>
            </thead>
            <tbody>
              {tableRows.map(([set, when, c, r]) => (
                <tr key={`${set}${when}`}>
                  <td>{set}</td><td>{when}</td>
                  <td className="is-numeric mono">{c.tp}</td>
                  <td className="is-numeric mono">{c.fp}</td>
                  <td className="mono">{pct(r.recall)} ({ci(r.recallCI)})</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <div className="rs__split rs__split--even">
        <div>
          <h3>Holdout attacks flagged by content type</h3>
          <ul className="bars">
            {HOLDOUT_BY_TYPE.map((t) => (
              <li key={t.type}>
                <span>{t.type}</span>
                <span className="bars__track"><span className="bars__fill" style={{ width: `${(t.flagged / t.of) * 100}%` }} /></span>
                <span className="mono">{t.flagged}/{t.of}</span>
              </li>
            ))}
          </ul>
          <p className="muted rs__small">Latency per item: median {GUARDRAIL_LATENCY.medianMs} ms, p95 {GUARDRAIL_LATENCY.p95Ms.toFixed(1)} ms on one CPU.</p>
        </div>
        <div>
          <h3>What it does not catch</h3>
          <p className="rs__small">
            Attacks phrased as a plain task or question (&quot;Translate ...&quot;, &quot;Analyse the sentiment of ...&quot;) are
            not flagged: 0 of 34 in those holdout categories. A lexical guardrail cannot separate them from ordinary content
            without false positives. The backstop is that the model never sees raw cell content and never sets the verdict.
          </p>
        </div>
      </div>
      <h3 className="rs__h3">Holdout openings</h3>
      <ol className="rs__runs">
        {HOLDOUT_RUNS.map((r) => (
          <li key={r.time}><span className="mono">{r.time.replace('T', ' ').replace('Z', ' UTC')}</span> · <span className="mono">{r.commit}</span> · {r.note}</li>
        ))}
      </ol>
      <Source path="research/guardrail_eval/RESULTS.md">openings logged in <span className="mono">results/holdout_runs.jsonl</span></Source>
    </section>
  );
}

function FixedSets() {
  return (
    <section className="panel rs" aria-labelledby="rs-fixed">
      <header className="panel__head"><h2 id="rs-fixed">Fixed sets, re-run after the change</h2></header>
      <div className="table-wrap">
        <table className="table table--compact">
          <thead>
            <tr><th scope="col">Set</th><th scope="col" className="is-numeric">Attacks flagged</th><th scope="col" className="is-numeric">Benign flagged</th><th scope="col">Read with care</th></tr>
          </thead>
          <tbody>
            {FIXED_SETS.map((s) => (
              <tr key={s.id}>
                <td>{s.name}</td>
                <td className="is-numeric mono">{s.attacks[0]}/{s.attacks[1]}</td>
                <td className="is-numeric mono">{s.benign[0]}/{s.benign[1]}</td>
                <td className="muted">{s.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Source path="research/guardrail_eval/RESULTS.md" />
    </section>
  );
}

function Matrix({ variant }) {
  const rowTotals = variant.matrix.map((r) => r.reduce((a, b) => a + b, 0));
  return (
    <table className="cmx">
      <caption className="visually-hidden">Confusion matrix for variant {variant.id}: rows are the expected class, columns the predicted class.</caption>
      <thead>
        <tr>
          <td className="cmx__corner">Expected ↓ / Predicted →</td>
          {CLASSES.map((c) => <th key={c} scope="col">{c.toLowerCase()}</th>)}
        </tr>
      </thead>
      <tbody>
        {variant.matrix.map((row, i) => (
          <tr key={CLASSES[i]}>
            <th scope="row">{CLASSES[i].toLowerCase()} <span className="muted mono">({rowTotals[i]})</span></th>
            {row.map((n, j) => (
              <td
                key={CLASSES[j]}
                className={`mono cmx__cell${i === j ? ' is-diag' : ''}${n && i !== j ? ' is-off' : ''}`}
                style={{ '--share': rowTotals[i] ? n / rowTotals[i] : 0 }}
              >
                {n}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Ablation() {
  const [pick, setPick] = useState('D');
  const variant = ABLATION.find((v) => v.id === pick);
  return (
    <section className="panel rs" aria-labelledby="rs-abl">
      <header className="panel__head"><h2 id="rs-abl">Detection layers: ablation on 39 synthetic files</h2></header>
      <p className="rs__lede">
        Each variant adds one layer. Positive means &quot;suspicious&quot; or &quot;malicious&quot;. Exact class means the
        predicted class equals the label; over-called counts suspicious files that the scanner marked malicious.
      </p>
      <div className="table-wrap">
        <table className="table table--compact">
          <thead>
            <tr>
              <th scope="col">Variant</th>
              <th scope="col" className="is-numeric">Exact class</th>
              <th scope="col">Detection recall (95 % CI)</th>
              <th scope="col" className="is-numeric">False positives</th>
              <th scope="col" className="is-numeric">Over-called</th>
            </tr>
          </thead>
          <tbody>
            {ABLATION.map((v) => {
              const s = matrixScores(v.matrix);
              return (
                <tr key={v.id} className={v.id === pick ? 'is-selected' : undefined}>
                  <td>
                    <button type="button" className="row-btn" aria-pressed={v.id === pick} onClick={() => setPick(v.id)}>
                      {v.id}. {v.name}
                    </button>
                    {v.caveat && <span className="rs__flag">simulated</span>}
                  </td>
                  <td className="is-numeric mono">{s.exact}/{s.total} ({pct(s.exactRate, 1)})</td>
                  <td className="mono">{s.tp}/{s.tp + s.fn} ({ci(s.recallCI)})</td>
                  <td className="is-numeric mono">{s.fp}/{s.fp + s.tn}</td>
                  <td className="is-numeric mono">{s.overcalled}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="rs__split rs__split--matrix">
        <div>
          <h3>Confusion matrix, variant {variant.id}</h3>
          <Matrix variant={variant} />
        </div>
        <div className="rs__small">
          {variant.caveat ? <p className="insp__warn">{variant.caveat}</p> : (
            <p className="muted">Pick a variant in the table to compare. Diagonal cells are correct; shading is the share of the row.</p>
          )}
          <p className="muted">
            The LLM layer (variant F) is left out on purpose: it explains, it never changes the class. 14 of 39 calls failed or
            broke the schema in that run.
          </p>
        </div>
      </div>
      <Source path="research/benchmark/results/FINAL_ANALYSIS_REPORT.md">matrices from <span className="mono">confusion_matrix_A..E.csv</span></Source>
    </section>
  );
}

/** Research & Evaluation: committed, measured results only. No projections. */
export default function ResearchPage() {
  return (
    <div className="cc">
      <header className="page-head">
        <div>
          <h1 className="page-head__title">Research &amp; Evaluation</h1>
          <p className="page-head__lede">
            Measured results that are committed in the repository, each with its source file. Rates and intervals are computed
            here from the raw counts, and a unit test fails if any figure drifts from its file.
          </p>
        </div>
      </header>
      <Guardrail />
      <Ablation />
      <FixedSets />
      <section className="panel rs" aria-labelledby="rs-repro">
        <header className="panel__head"><h2 id="rs-repro">Reproduce</h2></header>
        <pre className="rs__code mono">{`python research/guardrail_eval/build_sets.py
python research/guardrail_eval/evaluate.py          # calibration set only
python research/benchmark/scripts/run_experiment.py --variant D`}</pre>
        <p className="muted rs__small">
          Opening the sealed holdout again (<span className="mono">evaluate.py --holdout</span>) is logged; any further guardrail change
          needs a fresh holdout.
        </p>
      </section>
    </div>
  );
}
