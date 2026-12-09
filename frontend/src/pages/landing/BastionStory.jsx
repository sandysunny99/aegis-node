import { motion, useMotionValueEvent, useReducedMotion, useScroll, useTransform } from 'framer-motion';
import { useRef, useState } from 'react';

/**
 * Landing narrative (Bastion 2.0, Phase 10): one ILLUSTRATIVE dataset goes through the
 * real pipeline order. Scroll drives every frame, so nothing moves unless the reader
 * scrolls, and the scene costs nothing off screen. Reduced motion shows the final frame
 * and the beats as a list. Labelled as an illustration, never as a live scan.
 */
export const BEATS = [
  { at: 0.0, title: 'The shield assembles', body: 'In the app each plate is one of your datasets. Here they are sample plates.' },
  { at: 0.16, title: 'A dataset arrives', body: 'A sample CSV is uploaded. It is hashed and type-checked before anything reads it.' },
  { at: 0.3, title: 'Layers inspect it', body: 'Antivirus, YARA and heuristics, then cell-by-cell content rules. Threat intelligence sees the hash only.' },
  { at: 0.5, title: 'A payload is isolated', body: 'Row 4 holds a spreadsheet formula. The finding is recorded and the dataset is marked; it is never silently passed.' },
  { at: 0.64, title: 'Remediation repairs the cell', body: 'The sanitizer neutralises the formula with a leading quote. The original stays untouched.' },
  { at: 0.8, title: 'Verification re-scans the copy', body: 'The sanitized copy is scanned again. Only a clean re-scan earns "Remediated"; otherwise it stays unverified.' },
];

const ROWS = [
  ['1', 'acme-ltd', '1,240.00'],
  ['2', 'north-co', '312.50'],
  ['3', 'helio', '88.10'],
  ['4', '=HYPERLINK("http://…")', '0.00'],
  ['5', 'quarry', '1,005.75'],
];
const BAD = 3;
// Plate materials are the same in both themes (tokens.css --plate-*); framer needs literal colours to interpolate.
const PLATE = { clean: '#8fbf9f', breach: '#e5664b', neutral: '#a29d93' };

const HEX = (cx, cy, r) => Array.from({ length: 6 }, (_, i) => {
  const a = (Math.PI / 3) * i;
  return `${(cx + r * Math.cos(a)).toFixed(1)},${(cy + r * Math.sin(a)).toFixed(1)}`;
}).join(' ');
const PLATES = [[0, 0], [1.5, -0.866], [1.5, 0.866], [0, 1.732], [-1.5, 0.866], [-1.5, -0.866], [0, -1.732]];
const SCATTER = [[0, -60], [90, -80], [120, 60], [30, 120], [-110, 70], [-120, -60], [-20, -140]];
const LAYERS = ['Antivirus', 'YARA + heuristics', 'Content rules', 'Threat intel (hash)'];

function Plate({ i, p, cx, cy, r }) {
  const [dx, dy] = SCATTER[i];
  const t = useTransform(p, [0.02 + i * 0.015, 0.12 + i * 0.015], [0, 1], { clamp: true });
  const x = useTransform(t, (v) => (1 - v) * dx);
  const y = useTransform(t, (v) => (1 - v) * dy);
  const centre = i === 0;
  // Centre plate = the sample dataset: unscanned -> breached -> mended.
  const fill = useTransform(p, [0.5, 0.56, 0.86, 0.92], centre
    ? [PLATE.neutral, PLATE.breach, PLATE.breach, PLATE.clean]
    : [PLATE.clean, PLATE.clean, PLATE.clean, PLATE.clean]);
  const crack = useTransform(p, [0.52, 0.56, 0.86, 0.9], [0, 1, 1, 0]);
  const seam = useTransform(p, [0.88, 0.94], [0, 1]);
  const [px, py] = PLATES[i];
  const X = cx + px * r * 1.06;
  const Y = cy + py * r * 1.06;
  return (
    <motion.g style={{ x, y, opacity: t }}>
      <motion.polygon points={HEX(X, Y, r)} style={{ fill: centre ? fill : PLATE.clean }} className={centre ? 'story__plate story__plate--centre' : 'story__plate'} />
      {centre && (
        <>
          <motion.polyline points={`${X - 26},${Y - 10} ${X - 8},${Y + 4} ${X + 2},${Y - 6} ${X + 14},${Y + 10} ${X + 28},${Y + 4}`} className="story__crack" style={{ opacity: crack }} />
          <motion.g style={{ opacity: seam }} className="story__seam">
            <line x1={X - 30} x2={X + 30} y1={Y} y2={Y} />
            {[-18, -6, 6, 18].map((d) => <line key={d} x1={X + d} x2={X + d} y1={Y - 5} y2={Y + 5} />)}
          </motion.g>
        </>
      )}
    </motion.g>
  );
}

function Scene({ p }) {
  const cardX = useTransform(p, [0.16, 0.28], [260, 0], { clamp: true });
  const cardO = useTransform(p, [0.16, 0.22], [0, 1], { clamp: true });
  const bandY = useTransform(p, [0.3, 0.5], [0, 4], { clamp: true });
  const bandTop = useTransform(bandY, (v) => 214 + (v % 1) * 150);
  const bandO = useTransform(p, [0.29, 0.31, 0.49, 0.51], [0, 1, 1, 0]);
  const badFill = useTransform(p, [0.5, 0.54, 0.66, 0.72], ['rgba(229,102,75,0)', 'rgba(229,102,75,0.38)', 'rgba(229,102,75,0.38)', 'rgba(229,102,75,0)']);
  const badX = useTransform(p, [0.54, 0.6, 0.66, 0.72], [0, -40, -40, 0]);
  const fixedO = useTransform(p, [0.66, 0.72], [0, 1]);
  const rawO = useTransform(fixedO, (v) => 1 - v);
  const verifyO = useTransform(p, [0.8, 0.82, 0.9, 0.92], [0, 1, 1, 0]);
  const verifyY = useTransform(p, [0.8, 0.9], [214, 364]);
  const okO = useTransform(p, [0.9, 0.94], [0, 1]);
  const findO = useTransform(p, [0.52, 0.56, 0.64, 0.68], [0, 1, 1, 0]);
  const [layer, setLayer] = useState(0);
  useMotionValueEvent(bandY, 'change', (v) => setLayer(Math.min(3, Math.floor(v))));

  return (
    <svg viewBox="0 0 960 540" className="story__svg" aria-hidden="true">
      {PLATES.map((_, i) => <Plate key={i} i={i} p={p} cx={250} cy={270} r={52} />)}

      <motion.g style={{ x: cardX, opacity: cardO }}>
        <rect x="520" y="150" width="380" height="250" className="story__card" />
        <text x="540" y="182" className="story__file">invoices_sample.csv</text>
        <text x="880" y="182" className="story__tag" textAnchor="end">sample data</text>
        {['id', 'customer', 'amount'].map((h, i) => <text key={h} x={[540, 580, 800][i]} y="206" className="story__th">{h}</text>)}
        {ROWS.map((r, i) => {
          const y = 214 + i * 30;
          const isBad = i === BAD;
          return (
            <motion.g key={r[0]} style={isBad ? { x: badX } : undefined}>
              <motion.rect x="530" y={y} width="360" height="28" fill="transparent" style={isBad ? { fill: badFill } : undefined} />
              <text x="540" y={y + 19} className="story__cell">{r[0]}</text>
              {isBad ? (
                <>
                  <motion.text x="580" y={y + 19} className="story__cell story__cell--mono" style={{ opacity: rawO }}>{r[1]}</motion.text>
                  <motion.text x="580" y={y + 19} className="story__cell story__cell--mono story__cell--fixed" style={{ opacity: fixedO }}>{`'${r[1]}`}</motion.text>
                </>
              ) : <text x="580" y={y + 19} className="story__cell">{r[1]}</text>}
              <text x="880" y={y + 19} className="story__cell" textAnchor="end">{r[2]}</text>
            </motion.g>
          );
        })}
        <motion.rect x="526" width="368" height="30" className="story__band" style={{ y: bandTop, opacity: bandO }} />
        <motion.text x="530" y="428" className="story__layer" style={{ opacity: bandO }}>{`Layer ${layer + 1} of 4: ${LAYERS[layer]}`}</motion.text>
        <motion.text x="530" y="428" className="story__find" style={{ opacity: findO }}>Finding FORM-001, row 4: spreadsheet formula injection.</motion.text>
        <motion.rect x="526" width="368" height="4" className="story__verify" style={{ y: verifyY, opacity: verifyO }} />
        <motion.text x="530" y="428" className="story__ok" style={{ opacity: okO }}>Re-scan of the sanitized copy: no actionable findings</motion.text>
      </motion.g>
    </svg>
  );
}

export default function BastionStory() {
  const reduced = useReducedMotion();
  const ref = useRef(null);
  const { scrollYProgress } = useScroll({ target: ref, offset: ['start start', 'end end'] });
  const [beat, setBeat] = useState(0);
  useMotionValueEvent(scrollYProgress, 'change', (v) => {
    let b = 0;
    BEATS.forEach((x, i) => { if (v >= x.at) b = i; });
    setBeat(b);
  });

  const list = (
    <ol className="story__beats">
      {BEATS.map((b, i) => (
        <li key={b.title} className={!reduced && i === beat ? 'is-active' : undefined}>
          <span className="mono story__n">{String(i + 1).padStart(2, '0')}</span>
          <div><h3>{b.title}</h3><p>{b.body}</p></div>
        </li>
      ))}
    </ol>
  );

  if (reduced) {
    return <div className="story story--static">{list}</div>;
  }

  return (
    <div ref={ref} className="story">
      <div className="story__pin">
        <div className="story__stage">
          <Scene p={scrollYProgress} />
          <p className="story__label">Illustration with sample data. Not a live scan.</p>
        </div>
        {list}
      </div>
    </div>
  );
}
