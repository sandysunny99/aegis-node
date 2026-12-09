/**
 * Relationship graph for the Threat Intelligence workspace, built only from scan reports
 * the API returned. Edges record co-occurrence and lookups, never attribution: two
 * datasets that share an indicator or a rule are shown as sharing it, nothing more.
 *
 * Node kinds: dataset, hash, rule (a finding's rule_id), indicator (url/domain/ip/other
 * from threat-intel evidence), provider. Edge kinds: hash (dataset has file hash),
 * finding (dataset triggered rule), contains (dataset contains indicator), lookup
 * (indicator or hash looked up at provider, with its result state).
 */
export const NODE_KINDS = Object.freeze(['dataset', 'hash', 'rule', 'indicator', 'provider']);

const HASH_TYPES = new Set(['sha256', 'hash', 'file_hash', 'md5', 'sha1']);

/**
 * items: [{ dataset: {dataset_id, original_filename, shown}, sha256?, report? }]
 * report: the /report body (findings[], threat_intel.evidence[]).
 */
export function buildIocGraph(items) {
  const nodes = new Map();
  const edges = new Map();
  const node = (id, kind, label, extra = {}) => {
    if (!nodes.has(id)) nodes.set(id, { id, kind, label, degree: 0, ...extra });
    return nodes.get(id);
  };
  const edge = (from, to, kind, detail) => {
    const id = `${from}|${to}|${kind}`;
    if (!edges.has(id)) {
      edges.set(id, { id, from, to, kind, details: [] });
      nodes.get(from).degree += 1;
      nodes.get(to).degree += 1;
    }
    if (detail && !edges.get(id).details.includes(detail)) edges.get(id).details.push(detail);
  };

  for (const { dataset, sha256, report } of items) {
    const d = node(`d:${dataset.dataset_id}`, 'dataset', dataset.original_filename, { status: dataset.shown, datasetId: dataset.dataset_id });
    if (sha256) {
      node(`h:${sha256}`, 'hash', `${sha256.slice(0, 12)}…`, { full: sha256 });
      edge(d.id, `h:${sha256}`, 'hash');
    }
    for (const f of report?.findings ?? []) {
      node(`r:${f.rule_id}`, 'rule', f.rule_id, { category: f.category });
      edge(d.id, `r:${f.rule_id}`, 'finding', [f.severity, f.location].filter(Boolean).join(', '));
    }
    for (const e of report?.threat_intel?.evidence ?? []) {
      const type = String(e.indicator_type || '').toLowerCase();
      const isHash = HASH_TYPES.has(type);
      const indId = isHash ? `h:${e.indicator}` : `i:${type}:${e.indicator}`;
      if (isHash) {
        node(indId, 'hash', `${String(e.indicator).slice(0, 12)}…`, { full: e.indicator });
        edge(d.id, indId, 'hash');
      } else {
        node(indId, 'indicator', e.indicator, { type });
        edge(d.id, indId, 'contains');
      }
      node(`p:${e.provider}`, 'provider', e.provider);
      const state = e.error_status ? `unavailable (${e.error_status})` : (e.result_state || e.reputation || 'unknown').toLowerCase();
      edge(indId, `p:${e.provider}`, 'lookup', state);
    }
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}

/** Nodes reachable in one step from `id`, plus the connecting edges. */
export function neighbourhood(graph, id) {
  const edges = graph.edges.filter((e) => e.from === id || e.to === id);
  const ids = new Set([id, ...edges.flatMap((e) => [e.from, e.to])]);
  return { ids, edges };
}

/** Indicators, hashes or rules that more than one dataset points to. */
export function sharedNodes(graph) {
  const owners = new Map();
  for (const e of graph.edges) {
    if (!e.from.startsWith('d:')) continue;
    owners.set(e.to, (owners.get(e.to) ?? 0) + 1);
  }
  return graph.nodes.filter((n) => (owners.get(n.id) ?? 0) > 1);
}

/** Column layout: datasets | hashes, rules, indicators | providers. Deterministic. */
export function layoutGraph(graph, { width = 960, rowH = 34, pad = 24 } = {}) {
  const cols = {
    dataset: graph.nodes.filter((n) => n.kind === 'dataset'),
    middle: graph.nodes.filter((n) => ['hash', 'rule', 'indicator'].includes(n.kind))
      .sort((a, b) => a.kind.localeCompare(b.kind) || b.degree - a.degree || a.label.localeCompare(b.label)),
    provider: graph.nodes.filter((n) => n.kind === 'provider'),
  };
  const x = { dataset: pad + 110, middle: width / 2, provider: width - pad - 110 };
  const rows = Math.max(cols.dataset.length, cols.middle.length, cols.provider.length, 1);
  const height = pad * 2 + rows * rowH;
  const pos = new Map();
  for (const [key, list] of Object.entries(cols)) {
    const offset = pad + ((rows - list.length) * rowH) / 2 + rowH / 2;
    list.forEach((n, i) => pos.set(n.id, { x: x[key], y: offset + i * rowH }));
  }
  return { pos, width, height };
}
