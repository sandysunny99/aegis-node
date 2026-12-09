// The workspace must show exactly what the committed result files say.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  ABLATION, CALIBRATION, FIXED_SETS, GUARDRAIL_LATENCY, HOLDOUT_BY_TYPE, HOLDOUT_RUNS, binaryRates, matrixScores, wilson,
} from './evidence.js';

const repo = (p) => readFileSync(new URL(`../../../${p}`, import.meta.url), 'utf8');
const results = repo('research/guardrail_eval/RESULTS.md');

test('holdout runs match holdout_runs.jsonl line for line', () => {
  const lines = repo('research/guardrail_eval/results/holdout_runs.jsonl').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(lines.length, HOLDOUT_RUNS.length, 'a holdout opening is missing from the UI');
  lines.forEach((l, i) => {
    const r = HOLDOUT_RUNS[i];
    for (const k of ['time', 'commit', 'note', 'tp', 'fp', 'tn', 'fn']) assert.equal(r[k], l[k], `run ${i} ${k}`);
    const rates = binaryRates(r);
    assert.equal(rates.recall, l.recall);
    assert.equal(rates.fpr, l.fpr);
  });
});

test('computed Wilson intervals equal the ones RESULTS.md reports', () => {
  const fmt = ([lo, hi], digits = 2) => `${lo.toFixed(digits)}-${hi.toFixed(digits)}`;
  const cal = binaryRates(CALIBRATION.after);
  assert.ok(results.includes(`| ${CALIBRATION.after.tp} | ${CALIBRATION.after.fp} | ${cal.recall.toFixed(2)} (${fmt(cal.recallCI)})`));
  assert.ok(results.includes(`${cal.fpr.toFixed(2)} (0.00-${cal.fprCI[1].toFixed(3)})`));
  const hold = binaryRates(HOLDOUT_RUNS[1]);
  assert.ok(results.includes(`**${hold.recall.toFixed(2)} (${fmt(hold.recallCI)})**`));
  assert.equal(wilson(0, 150)[1].toFixed(3), '0.025');
});

test('per-type counts, latency and fixed sets appear in RESULTS.md', () => {
  for (const t of HOLDOUT_BY_TYPE) {
    assert.match(results.toLowerCase(), new RegExp(`${t.type.toLowerCase()} ${t.flagged}/${t.of}`), t.type);
  }
  assert.ok(results.includes(`Median latency ${GUARDRAIL_LATENCY.medianMs} ms, p95 ${GUARDRAIL_LATENCY.p95Ms.toFixed(1)} ms`));
  for (const s of FIXED_SETS) {
    assert.ok(results.includes(`${s.attacks[0]}/${s.attacks[1]} flagged`), s.id);
  }
});

test('confusion matrices match the committed CSVs', () => {
  for (const v of ABLATION) {
    const rows = repo(`research/benchmark/results/confusion_matrix_${v.id}.csv`).trim().split(/\r?\n/).slice(1);
    const m = rows.map((r) => r.split(',').slice(1).map(Number));
    assert.deepEqual(v.matrix, m, `variant ${v.id}`);
  }
});

test('scores reproduce the reported accuracy figures', () => {
  const d = matrixScores(ABLATION[3].matrix);
  assert.equal(d.total, 39);
  assert.equal(d.recall.toFixed(3), '0.833');
  const e = matrixScores(ABLATION[4].matrix);
  assert.equal((e.exactRate * 100).toFixed(1), '87.2'); // the figure the report quotes
  assert.equal(e.overcalled, 5);
});
