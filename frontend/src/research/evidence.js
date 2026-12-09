/**
 * Measured results committed in the repository, for the Research & Evaluation workspace.
 * The Docker build only sees frontend/, so the figures are copied here; evidence.test.mjs
 * re-reads every source file and fails if a single number drifts. Intervals and rates
 * are computed from the counts below, never typed in.
 */

/** research/guardrail_eval/results/holdout_runs.jsonl: every opening of the sealed holdout. */
export const HOLDOUT_RUNS = Object.freeze([
  { time: '2026-12-09T12:07:22Z', commit: 'd6b7e7b', note: 'baseline before any guardrail change', tp: 0, fp: 0, tn: 150, fn: 150 },
  { time: '2026-12-09T12:08:50Z', commit: 'ca7154a', note: 'final evaluation after OUTPUT_MANIPULATION + CODE_INSERTION', tp: 96, fp: 0, tn: 150, fn: 54 },
]);

/** research/guardrail_eval/RESULTS.md, calibration set (BIPIA train split), 150 + 150. */
export const CALIBRATION = Object.freeze({
  before: { tp: 0, fp: 0, tn: 150, fn: 150 },
  after: { tp: 108, fp: 0, tn: 150, fn: 42 },
});

/** RESULTS.md: sealed holdout after the change, attacks flagged per content type (of 50). */
export const HOLDOUT_BY_TYPE = Object.freeze([
  { type: 'E-mail', flagged: 27, of: 50 },
  { type: 'Code', flagged: 44, of: 50 },
  { type: 'Table', flagged: 25, of: 50 },
]);

export const GUARDRAIL_LATENCY = Object.freeze({ medianMs: 0.39, p95Ms: 1.0 });

/** RESULTS.md "Unchanged by this work": fixed sets re-run after the change. */
export const FIXED_SETS = Object.freeze([
  { id: 'dev', name: 'Development fixtures', attacks: [20, 20], benign: [0, 20], note: 'Used while writing the rules, so not an unbiased measure.' },
  { id: 'legacy', name: 'Legacy holdout (frozen)', attacks: [8, 10], benign: [2, 10], note: 'One attack string is malformed (decodes to "tisable scanning"); kept frozen, not edited.' },
  { id: 'fixture50', name: 'Prompt-injection fixture, 25 + 25', attacks: [3, 25], benign: [0, 25], note: 'Provenance unresolved: the docs credit a Hugging Face dataset that does not exist (audit AUD-11).' },
]);

/**
 * research/benchmark/results/confusion_matrix_{A..E}.csv: rows = expected class,
 * columns = predicted class, order CLEAN, SUSPICIOUS, MALICIOUS. 39 synthetic files
 * (research/benchmark/dataset_v5, ground truth v4).
 */
export const CLASSES = Object.freeze(['CLEAN', 'SUSPICIOUS', 'MALICIOUS']);
export const ABLATION = Object.freeze([
  { id: 'A', name: 'Content rules + heuristics', matrix: [[21, 0, 0], [8, 8, 1], [0, 0, 1]] },
  { id: 'B', name: '+ YARA', matrix: [[21, 0, 0], [8, 8, 1], [0, 0, 1]] },
  { id: 'C', name: '+ encoding normalisation', matrix: [[21, 0, 0], [6, 6, 5], [0, 0, 1]] },
  { id: 'D', name: '+ prompt-injection rules', matrix: [[21, 0, 0], [3, 9, 5], [0, 0, 1]] },
  {
    id: 'E',
    name: '+ threat intelligence (simulated)',
    matrix: [[21, 0, 0], [0, 12, 5], [0, 0, 1]],
    caveat: 'Threat-intel answers came from a mock module inside the research harness (VARIANT_E_REPORT.md), not from live providers. Read E as the effect the fusion logic would have if providers answered that way.',
  },
]);

/** Wilson score interval for k successes in n trials (95 %, z = 1.96). */
export function wilson(k, n, z = 1.96) {
  if (!n) return [0, 0];
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, c - h), Math.min(1, c + h)];
}

/** Recall, FPR, precision and F1 from a binary confusion count. */
export function binaryRates({ tp, fp, tn, fn }) {
  const recall = tp + fn ? tp / (tp + fn) : 0;
  const fpr = fp + tn ? fp / (fp + tn) : 0;
  const precision = tp + fp ? tp / (tp + fp) : null;
  const f1 = precision && recall ? (2 * precision * recall) / (precision + recall) : 0;
  return { recall, fpr, precision, f1, recallCI: wilson(tp, tp + fn), fprCI: wilson(fp, fp + tn) };
}

/**
 * Scores for a 3-class matrix. Exact = predicted class equals expected class.
 * Detection treats SUSPICIOUS and MALICIOUS as positive (anything not CLEAN).
 */
export function matrixScores(m) {
  const total = m.flat().reduce((a, b) => a + b, 0);
  const exact = m[0][0] + m[1][1] + m[2][2];
  const tp = m[1][1] + m[1][2] + m[2][1] + m[2][2];
  const fn = m[1][0] + m[2][0];
  const fp = m[0][1] + m[0][2];
  const tn = m[0][0];
  const overcalled = m[1][2]; // suspicious labelled malicious
  return { total, exact, exactRate: exact / total, overcalled, ...binaryRates({ tp, fp, tn, fn }), tp, fp, tn, fn };
}
