import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildIocGraph, layoutGraph, neighbourhood, sharedNodes } from './iocGraph.js';

const ds = (id, name) => ({ dataset_id: id, original_filename: name, shown: 'suspicious' });
const items = [
  {
    dataset: ds('a', 'a.csv'),
    sha256: 'f'.repeat(64),
    report: {
      findings: [{ rule_id: 'FORM-001', severity: 'high', location: 'row=1' }],
      threat_intel: { evidence: [
        { provider: 'urlhaus', indicator_type: 'url', indicator: 'http://evil.example/x', result_state: 'MATCH' },
        { provider: 'virustotal', indicator_type: 'sha256', indicator: 'f'.repeat(64), result_state: 'NO_MATCH' },
      ] },
    },
  },
  {
    dataset: ds('b', 'b.csv'),
    report: {
      findings: [{ rule_id: 'FORM-001', severity: 'high', location: 'row=4' }],
      threat_intel: { evidence: [{ provider: 'urlhaus', indicator_type: 'url', indicator: 'http://evil.example/x', error_status: 'TIMEOUT' }] },
    },
  },
];

test('graph holds only what the reports contain', () => {
  const g = buildIocGraph(items);
  const kinds = g.nodes.reduce((m, n) => ({ ...m, [n.kind]: (m[n.kind] ?? 0) + 1 }), {});
  assert.deepEqual(kinds, { dataset: 2, hash: 1, rule: 1, indicator: 1, provider: 2 });
  // The sha256 lookup lands on the same hash node as the dataset's own hash.
  assert.ok(g.edges.find((e) => e.from === `h:${'f'.repeat(64)}` && e.to === 'p:virustotal'));
});

test('lookup edges keep every result state, including failures', () => {
  const g = buildIocGraph(items);
  const look = g.edges.find((e) => e.kind === 'lookup' && e.to === 'p:urlhaus');
  assert.deepEqual(look.details.sort(), ['match', 'unavailable (TIMEOUT)']);
});

test('shared nodes are what two datasets both point to', () => {
  const shared = sharedNodes(buildIocGraph(items)).map((n) => n.id).sort();
  assert.deepEqual(shared, ['i:url:http://evil.example/x', 'r:FORM-001']);
});

test('neighbourhood and layout are deterministic', () => {
  const g = buildIocGraph(items);
  const n = neighbourhood(g, 'd:a');
  assert.ok(n.ids.has('r:FORM-001'));
  const l1 = layoutGraph(g);
  const l2 = layoutGraph(g);
  assert.deepEqual([...l1.pos.entries()], [...l2.pos.entries()]);
  assert.equal(l1.pos.size, g.nodes.length);
});

test('empty input gives an empty graph', () => {
  assert.deepEqual(buildIocGraph([]), { nodes: [], edges: [] });
});
