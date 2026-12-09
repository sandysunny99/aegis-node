import assert from 'node:assert/strict';
import { test } from 'node:test';
import { SHIELD_LIMIT, datasetMetrics, detectorMetrics, shieldOrder } from './metrics.js';
import { DATASET_STATUSES, SEVERITY_GROUPS, STATUS_TO_PLATE, inSeverity } from './statusToPlate.js';

const ds = (shown, extra = {}) => ({ dataset_id: Math.random().toString(16).slice(2), shown, ...extra });

test('every status belongs to exactly one known severity group', () => {
  const ids = SEVERITY_GROUPS.map((g) => g.id);
  for (const s of DATASET_STATUSES) assert.ok(ids.includes(STATUS_TO_PLATE[s].group), `${s} has no group`);
});

test('the three newer statuses and partial remediation are never healthy', () => {
  for (const s of ['clean_limited', 'incomplete', 'remediated_unverified', 'partial_remediated']) {
    assert.notEqual(STATUS_TO_PLATE[s].group, 'healthy', s);
    assert.notEqual(STATUS_TO_PLATE[s].plate, 'healthy', s);
  }
});

test('severity filter: all matches everything, a group matches only its statuses', () => {
  assert.ok(inSeverity('quarantined', 'all'));
  assert.ok(inSeverity('quarantined', 'threat'));
  assert.ok(!inSeverity('clean', 'threat'));
  assert.ok(inSeverity('clean_limited', 'degraded'));
});

test('dataset metrics are plain counts of what the API returned', () => {
  const m = datasetMetrics([
    ds('clean'), ds('clean_limited'), ds('quarantined'), ds('suspicious'), ds('suspicious'),
    ds('incomplete'), ds('error'), ds('remediated'), ds('remediated_unverified'), ds('uploaded'),
  ]);
  assert.equal(m.total, 10);
  assert.equal(m.verifiedClean, 1); // clean_limited is not verified clean
  assert.equal(m.suspicious, 2);
  assert.equal(m.quarantined, 1);
  assert.equal(m.incomplete, 2);
  assert.equal(m.remediatedVerified, 1);
  assert.equal(m.remediationOpen, 1);
  assert.equal(m.notScanned, 1);
  assert.equal(Object.values(m.groups).reduce((a, b) => a + b, 0), 10);
});

test('empty inventory gives zeros, not placeholders', () => {
  const m = datasetMetrics([]);
  assert.equal(m.total, 0);
  assert.equal(m.verifiedClean, 0);
});

test('detector metrics split local layers from threat-intel lookups', () => {
  const m = detectorMetrics([
    { name: 'clamav', layer: 'L1', enabled: true, available: false },
    { name: 'yara', layer: 'L1', enabled: true, available: true },
    { name: 'heuristics', layer: 'L3', enabled: true, available: true },
    { name: 'virustotal', layer: 'L4', enabled: true, available: true },
    { name: 'urlhaus', layer: 'L4', enabled: false, available: false },
  ]);
  assert.deepEqual(m, {
    localAvailable: 2, localTotal: 3, localDown: ['clamav'], intelAvailable: 1, intelEnabled: 1, intelTotal: 2,
  });
  assert.equal(detectorMetrics(null), null);
});

test('shield order puts the most urgent first', () => {
  const order = shieldOrder([ds('clean'), ds('quarantined'), ds('uploaded')]).map((d) => d.shown);
  assert.deepEqual(order, ['quarantined', 'uploaded', 'clean']);
  assert.equal(SHIELD_LIMIT, 61);
});
