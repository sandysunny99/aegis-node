import { SEVERITY_GROUPS, STATUS_TO_PLATE, statusToPlate } from './statusToPlate.js';

/**
 * Command Center figures. Every number is a count over datasets the API returned
 * (GET /api/v1/history for this browser's ids) or over GET /health/detectors; nothing
 * is estimated, smoothed or padded.
 */
export function datasetMetrics(datasets) {
  const count = (...statuses) => datasets.filter((d) => statuses.includes(d.shown)).length;
  const groups = Object.fromEntries(SEVERITY_GROUPS.map((g) => [g.id, 0]));
  for (const d of datasets) groups[statusToPlate(d.shown).group] += 1;
  return {
    total: datasets.length,
    verifiedClean: count('clean'),
    suspicious: count('suspicious'),
    quarantined: count('quarantined'),
    incomplete: count('incomplete', 'error'),
    limited: count('clean_limited'),
    remediatedVerified: count('remediated'),
    remediationOpen: count('partial_remediated', 'remediated_unverified'),
    notScanned: count('uploaded'),
    scanning: count('scanning'),
    groups,
  };
}

const LOCAL_LAYERS = new Set(['L1', 'L2', 'L3']);

/**
 * Detector availability from /health/detectors. Local layers (L1 to L3) run on the
 * server; L4 providers are external threat-intel lookups that only see hashes or IOCs.
 * Returns null when the catalogue is missing (older backend or request failed).
 */
export function detectorMetrics(detectors) {
  if (!Array.isArray(detectors)) return null;
  const local = detectors.filter((d) => LOCAL_LAYERS.has(d.layer));
  const intel = detectors.filter((d) => d.layer === 'L4');
  const up = (list) => list.filter((d) => d.enabled && d.available).length;
  return {
    localAvailable: up(local),
    localTotal: local.length,
    localDown: local.filter((d) => d.enabled && !d.available).map((d) => d.name),
    intelAvailable: up(intel),
    intelEnabled: intel.filter((d) => d.enabled).length,
    intelTotal: intel.length,
  };
}

/** Datasets sorted for the shield: most urgent first, then most recently scanned. */
export function shieldOrder(datasets) {
  return [...datasets].sort((a, b) => {
    const u = STATUS_TO_PLATE[a.shown]?.urgency - STATUS_TO_PLATE[b.shown]?.urgency;
    if (u) return u;
    return new Date(b.scanned_at ?? b.uploaded_at ?? 0) - new Date(a.scanned_at ?? a.uploaded_at ?? 0);
  });
}

/** The shield draws at most this many plates (4 rings); the table always lists all. */
export const SHIELD_LIMIT = 61;
