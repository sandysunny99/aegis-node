import { useEffect, useMemo, useState } from 'react';
import { statusToPlate } from '../status/statusToPlate';
import { buildPlates } from './layout';
import { plateLook, readTokens } from './tones';

const R = 1; // hex radius in layout units

function hexPoints(cx, cy, scale = 0.94) {
  return Array.from({ length: 6 }, (_, i) => {
    const a = (Math.PI / 3) * i;
    return `${(cx + R * scale * Math.cos(a)).toFixed(3)},${(cy + R * scale * Math.sin(a)).toFixed(3)}`;
  }).join(' ');
}

const path = (cx, cy, pts) => `M${pts.map(([x, y]) => `${(cx + x).toFixed(3)},${(cy + y).toFixed(3)}`).join(' L')}`;
const CRACK = [[-0.6, -0.3], [-0.2, 0.05], [0.02, -0.15], [0.3, 0.22], [0.64, 0.08]];

/** Status marks shared with the 3D plates: crack, stitched seam, dashed rim, sweeping rim. */
function Marks({ p, look }) {
  const status = p.dataset.shown;
  return (
    <>
      {look.kind === 'breached' && <path className="shield-grid__crack" d={path(p.x, p.y, CRACK)} />}
      {status === 'remediated' && (
        <g className="shield-grid__seam">
          <path d={path(p.x, p.y, [[-0.72, 0], [0.72, 0]])} />
          {[-0.45, -0.15, 0.15, 0.45].map((x) => <path key={x} d={path(p.x, p.y, [[x, -0.1], [x, 0.1]])} />)}
        </g>
      )}
      {status === 'suspicious' && <polygon className="shield-grid__warn" points={hexPoints(p.x, p.y, 0.86)} />}
      {status === 'error' && <polygon className="shield-grid__dashed" points={hexPoints(p.x, p.y, 0.8)} />}
      {look.kind === 'scanning' && <polygon className="shield-grid__sweep" points={hexPoints(p.x, p.y, 0.86)} pathLength="100" />}
    </>
  );
}

/**
 * 2D plate grid: the shield shown before the 3D canvas loads, on phones and without
 * WebGL. Pointer users click plates; keyboard users move through the shield's listbox
 * (Shield.jsx), so plates themselves are not tab stops.
 */
export default function ShieldGrid({ datasets, onSelect, selectedId, focusedId, dimmed, theme }) {
  const plates = useMemo(() => buildPlates(datasets), [datasets]);
  const [tokens, setTokens] = useState(null);
  useEffect(() => { setTokens(readTokens()); }, [theme]);

  const xs = plates.map((p) => p.x);
  const ys = plates.map((p) => p.y);
  const pad = 1.2;
  const viewBox = `${Math.min(...xs) - pad} ${Math.min(...ys) - pad} ${Math.max(...xs) - Math.min(...xs) + pad * 2} ${Math.max(...ys) - Math.min(...ys) + pad * 2}`;

  return (
    <svg className="shield-grid" viewBox={viewBox} aria-hidden="true">
      {plates.map((p) => {
        const look = tokens ? plateLook(p, tokens) : { kind: p.dataset ? 'unscanned' : 'filler', color: 'currentColor' };
        const id = p.dataset?.dataset_id;
        const cls = [
          'shield-grid__plate',
          `shield-grid__plate--${look.kind}`,
          p.dataset?.shown === 'suspicious' ? 'is-warning' : '',
          id && id === selectedId ? 'is-selected' : '',
          id && id === focusedId ? 'is-focused' : '',
        ].join(' ').trim();
        const dim = id && dimmed?.has(id);
        return (
          <g
            key={p.key}
            className={`shield-grid__cell${dim ? ' is-dimmed' : ''}${p.dataset && onSelect ? ' is-clickable' : ''}`}
            onClick={p.dataset && onSelect ? () => onSelect(p.dataset) : undefined}
          >
            {p.dataset && <title>{`${p.dataset.original_filename}: ${statusToPlate(p.dataset.shown).label}`}</title>}
            <polygon points={hexPoints(p.x, p.y)} className={cls} style={{ '--plate': look.color }} />
            {p.dataset && <Marks p={p} look={look} />}
          </g>
        );
      })}
    </svg>
  );
}
