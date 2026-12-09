import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { GUARDRAIL_SIGNALS, GUARDRAIL_THRESHOLDS, decisionFor } from './guardrail.js';

const py = readFileSync(new URL('../../../backend/services/guardrails.py', import.meta.url), 'utf8');
const body = py.slice(py.indexOf('def evaluate_input_guardrail'));

test('every backend signal and its score is listed, and nothing else', () => {
  const found = new Map();
  for (const m of body.matchAll(/score \+= (\d+)\s+signals\.append\("([A-Z_]+)"\)/g)) found.set(m[2], Number(m[1]));
  assert.deepEqual(Object.fromEntries(found), Object.fromEntries(GUARDRAIL_SIGNALS.map((s) => [s.id, s.score])));
});

test('thresholds match the backend', () => {
  assert.match(body, new RegExp(`if score >= ${GUARDRAIL_THRESHOLDS.BLOCK}:\\s+status = "BLOCK"`));
  assert.match(body, new RegExp(`elif score >= ${GUARDRAIL_THRESHOLDS.RESTRICT}:\\s+status = "RESTRICT"`));
  assert.equal(decisionFor(0), 'ALLOW');
  assert.equal(decisionFor(2), 'RESTRICT');
  assert.equal(decisionFor(5), 'BLOCK');
});
