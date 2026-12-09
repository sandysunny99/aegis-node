import { AdaptiveDpr, Line, OrbitControls } from '@react-three/drei';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { statusToPlate } from '../status/statusToPlate';
import { buildPlates } from './layout';
import { plateLook, readTokens } from './tones';

const DOME = 0.045; // depth curvature of the shield
const PARALLAX = THREE.MathUtils.degToRad(6); // cursor parallax cap (hero only)
const BREACH_TILT = THREE.MathUtils.degToRad(12);
const FACE = 0.085; // just above the plate's top face (plate height 0.16)

const tmp = new THREE.Object3D();
const tmpColor = new THREE.Color();
const WHITE = new THREE.Color('#ffffff');
const GREY = new THREE.Color('#6f6a62');

function plateTransform(p, look, lift, sink = 0) {
  const z = -DOME * (p.x * p.x + p.y * p.y);
  tmp.position.set(p.x, p.y, z + lift - sink + (look.kind === 'breached' ? 0.35 : 0));
  // Each plate faces outward from the dome; breached plates tilt out a further 12 degrees.
  tmp.rotation.set(Math.PI / 2 + p.y * DOME * 2, 0, 0);
  tmp.rotateZ(p.x * DOME * 2);
  if (look.kind === 'breached') tmp.rotateX(-BREACH_TILT);
  tmp.scale.setScalar(1);
  tmp.updateMatrix();
  return tmp.matrix.clone();
}

function plateGeometry() {
  const g = new THREE.CylinderGeometry(0.93, 0.93, 0.16, 6, 1);
  g.rotateY(Math.PI / 6); // flat-top hex, matching the 2D grid layout
  return g;
}

/** The six top-face corners of the plate geometry, in plate-local space (closed loop). */
function rimPoints(geometry, scale = 1) {
  const pos = geometry.getAttribute('position');
  const seen = new Map();
  for (let i = 0; i < pos.count; i += 1) {
    const x = pos.getX(i);
    const y = pos.getY(i);
    const z = pos.getZ(i);
    if (y > 0.07 && Math.hypot(x, z) > 0.5) seen.set(`${x.toFixed(3)},${z.toFixed(3)}`, [x, z]);
  }
  const pts = [...seen.values()].sort((a, b) => Math.atan2(a[1], a[0]) - Math.atan2(b[1], b[0]));
  const loop = pts.map(([x, z]) => [x * scale, FACE, z * scale]);
  return [...loop, loop[0]];
}

// A crack across a breached plate and a stitched seam across a remediated one.
const CRACK = [[-0.62, FACE, -0.28], [-0.22, FACE, 0.04], [0.02, FACE, -0.16], [0.3, FACE, 0.22], [0.66, FACE, 0.08]];
const SEAM = [[-0.74, FACE, 0], [0.74, FACE, 0]];
const STITCHES = [-0.45, -0.15, 0.15, 0.45].map((x) => [[x, FACE, -0.1], [x, FACE, 0.1]]);

/**
 * Line marks drawn on top of a plate: a crack (quarantined), a stitched seam (remediated),
 * a dashed rim (scan failed), a sweeping dashed rim (scanning) and the selection rim.
 * Each mark is a direct reading of the dataset's status, never decoration.
 */
function PlateMarks({ plate, matrix, look, rim, selRim, selected, focused, dimmed, tokens, reducedMotion }) {
  const sweep = useRef();
  useFrame((_, delta) => {
    if (sweep.current && !reducedMotion) sweep.current.material.dashOffset -= delta * 0.6;
  });
  const status = plate.dataset.shown;
  const opacity = dimmed ? 0.25 : 1;
  return (
    <group matrixAutoUpdate={false} matrix={matrix}>
      {look.kind === 'breached' && <Line points={CRACK} color={tokens.ink} lineWidth={2.2} transparent opacity={opacity} />}
      {status === 'remediated' && (
        <>
          <Line points={SEAM} color={tokens.seam} lineWidth={1.6} transparent opacity={opacity} />
          {STITCHES.map((s, i) => <Line key={i} points={s} color={tokens.seam} lineWidth={1.4} transparent opacity={opacity} />)}
        </>
      )}
      {status === 'suspicious' && <Line points={rim} color={tokens.warn} lineWidth={2} transparent opacity={opacity} />}
      {status === 'error' && <Line points={rim} color={tokens.muted} lineWidth={1.6} dashed dashSize={0.18} gapSize={0.12} transparent opacity={opacity} />}
      {look.kind === 'scanning' && (
        <Line ref={sweep} points={rim} color={tokens.accentStrong} lineWidth={2.4} dashed dashSize={0.9} gapSize={0.6} transparent opacity={opacity} />
      )}
      {(selected || focused) && (
        <Line points={selRim} color={tokens.accentStrong} lineWidth={selected ? 3.2 : 2} />
      )}
    </group>
  );
}

function Plates({ plates, tokens, mode, reducedMotion, onHover, onSelect, selectedId, focusedId, dimmed }) {
  const mesh = useRef();
  const group = useRef();
  const hovered = useRef(-1);
  const { invalidate } = useThree();
  const looks = useMemo(() => plates.map((p) => plateLook(p, tokens)), [plates, tokens]);
  const scanning = looks.some((l) => l.kind === 'scanning');
  const animate = !reducedMotion && (mode === 'hero' || scanning);

  const geometry = useMemo(plateGeometry, []);
  const rim = useMemo(() => rimPoints(geometry), [geometry]);
  const selRim = useMemo(() => rimPoints(geometry, 1.06), [geometry]);

  const [hoverIndex, setHoverIndex] = useState(-1);
  const isDim = (p) => Boolean(p.dataset && dimmed?.has(p.dataset.dataset_id));
  const lifted = (p, i) => p.dataset && (i === hoverIndex || p.dataset.dataset_id === focusedId || p.dataset.dataset_id === selectedId);
  const matrices = useMemo(
    () => plates.map((p, i) => plateTransform(p, looks[i], lifted(p, i) ? 0.18 : 0, isDim(p) ? 0.4 : 0)),
    [plates, looks, hoverIndex, focusedId, selectedId, dimmed],
  );

  const paint = (time = 0) => {
    const m = mesh.current;
    if (!m) return;
    plates.forEach((p, i) => {
      const look = looks[i];
      m.setMatrixAt(i, matrices[i]);
      tmpColor.set(look.color);
      // Filler stays a dull empty plate; "not scanned" is a mid-grey plate, clearly not filler.
      if (look.kind === 'filler') tmpColor.multiplyScalar(1.1);
      if (look.kind === 'unscanned') tmpColor.multiplyScalar(0.5);
      // Suspicious keeps its full warning colour (plus a rim mark); other degraded states
      // read as tarnished: greyed and darker, so "limited" never passes for "warning".
      if (look.kind === 'degraded' && p.dataset?.shown !== 'suspicious') tmpColor.lerp(GREY, 0.4).multiplyScalar(0.72);
      if (look.kind === 'scanning' && !reducedMotion) tmpColor.lerp(WHITE, 0.15 + 0.15 * Math.sin(time * 1.6));
      // Hero only: plates light up in sequence, labelled on the page as an illustration.
      if (mode === 'hero' && !reducedMotion && p.dataset) {
        const turn = Math.floor(time / 0.7) % plates.length;
        if (turn === i) tmpColor.lerp(new THREE.Color(tokens.accent), 0.6);
      }
      if (lifted(p, i)) tmpColor.lerp(WHITE, 0.12);
      if (isDim(p)) tmpColor.multiplyScalar(0.16);
      m.setColorAt(i, tmpColor);
    });
    m.instanceMatrix.needsUpdate = true;
    if (m.instanceColor) m.instanceColor.needsUpdate = true;
  };

  useLayoutEffect(() => { paint(0); invalidate(); });

  useFrame((state) => {
    if (!animate) return;
    const t = state.clock.getElapsedTime();
    if (mode === 'hero' && group.current && !reducedMotion) {
      const idle = Math.sin(t * 0.25) * 0.08;
      group.current.rotation.y = THREE.MathUtils.lerp(group.current.rotation.y, state.pointer.x * PARALLAX + idle, 0.05);
      group.current.rotation.x = THREE.MathUtils.lerp(group.current.rotation.x, -state.pointer.y * PARALLAX, 0.05);
    }
    paint(t);
  });

  const marked = plates
    .map((p, i) => ({ p, i }))
    .filter(({ p, i }) => {
      if (!p.dataset) return false;
      const id = p.dataset.dataset_id;
      const k = looks[i].kind;
      return k === 'breached' || k === 'scanning' || ['remediated', 'error', 'suspicious'].includes(p.dataset.shown) || id === selectedId || id === focusedId;
    });

  return (
    <group ref={group}>
      <instancedMesh
        ref={mesh}
        args={[geometry, undefined, plates.length]}
        onPointerMove={(e) => {
          e.stopPropagation();
          const i = e.instanceId;
          if (!plates[i]?.dataset) { setHoverIndex(-1); onHover(null); return; }
          if (i !== hovered.current) setHoverIndex(i);
          hovered.current = i;
          onHover({ dataset: plates[i].dataset, x: e.nativeEvent.offsetX, y: e.nativeEvent.offsetY });
          document.body.style.cursor = onSelect ? 'pointer' : '';
        }}
        onPointerOut={() => { hovered.current = -1; setHoverIndex(-1); onHover(null); document.body.style.cursor = ''; }}
        onClick={(e) => {
          if (e.delta > 4) return; // a drag to rotate is not a click
          const d = plates[e.instanceId]?.dataset;
          if (d && onSelect) onSelect(d);
        }}
      >
        {/* Low metalness keeps the status colour stable from every viewing angle */}
        <meshStandardMaterial metalness={0.3} roughness={0.55} />
      </instancedMesh>
      {marked.map(({ p, i }) => (
        <PlateMarks
          key={p.key}
          plate={p}
          matrix={matrices[i]}
          look={looks[i]}
          rim={rim}
          selRim={selRim}
          selected={p.dataset.dataset_id === selectedId}
          focused={p.dataset.dataset_id === focusedId}
          dimmed={isDim(p)}
          tokens={tokens}
          reducedMotion={reducedMotion}
        />
      ))}
    </group>
  );
}

/** Exposes reset and zoom on the orbit controls to the 2D toolbar outside the canvas. */
function ViewApi({ apiRef, home }) {
  const { controls, camera, invalidate } = useThree();
  useEffect(() => {
    if (!apiRef) return undefined;
    apiRef.current = {
      reset() {
        camera.position.set(...home);
        if (controls) { controls.target.set(0, 0, 0); controls.update(); }
        invalidate();
      },
      zoom(factor) {
        if (!controls) return;
        const min = controls.minDistance;
        const max = controls.maxDistance;
        const dir = camera.position.clone().sub(controls.target);
        const len = THREE.MathUtils.clamp(dir.length() * factor, min, max);
        camera.position.copy(controls.target).add(dir.setLength(len));
        controls.update();
        invalidate();
      },
    };
    return () => { apiRef.current = null; };
  }, [apiRef, controls, camera, invalidate, home]);
  return null;
}

/**
 * The Bastion shield in WebGL: one instanced hex plate per dataset on a shallow dome,
 * lit by one lamp from the top-left (matching the CSS shadows).
 * mode "hero": idle sway + sequential highlight (landing illustration).
 * mode "compact": drag to rotate (limited arc), wheel or buttons to zoom, still unless a
 * dataset is scanning (frameloop "demand" otherwise).
 */
export default function Shield3D({
  datasets, mode = 'compact', theme, reducedMotion, onSelect, selectedId, focusedId, dimmed, viewApi,
}) {
  const plates = useMemo(() => buildPlates(datasets), [datasets]);
  const [tokens, setTokens] = useState(() => readTokens());
  const [hover, setHover] = useState(null);
  useEffect(() => { setTokens(readTokens()); }, [theme]);

  const radius = Math.max(...plates.map((p) => Math.hypot(p.x, p.y))) + 1.2;
  const home = useMemo(() => [0, 0, radius * 2.6], [radius]);
  const scanning = datasets.some((d) => statusToPlate(d.shown).plate === 'scanning');
  const live = !reducedMotion && (mode === 'hero' || scanning);
  const orbit = mode !== 'hero';

  return (
    <div className="shield-3d" onPointerLeave={() => setHover(null)}>
      <Canvas
        dpr={[1, 2]}
        frameloop={live ? 'always' : 'demand'}
        camera={{ position: home, fov: 40 }}
        gl={{ antialias: true, alpha: true, powerPreference: 'low-power' }}
        aria-hidden="true"
      >
        <AdaptiveDpr pixelated={false} />
        <ambientLight intensity={0.85} />
        <directionalLight position={[-6, 6, 8]} intensity={1.7} />
        <Plates
          plates={plates}
          tokens={tokens}
          mode={mode}
          reducedMotion={reducedMotion}
          onHover={setHover}
          onSelect={onSelect}
          selectedId={selectedId}
          focusedId={focusedId}
          dimmed={dimmed}
        />
        {orbit && (
          <OrbitControls
            makeDefault
            enablePan={false}
            enableDamping={!reducedMotion}
            dampingFactor={0.12}
            rotateSpeed={0.6}
            minDistance={radius * 1.3}
            maxDistance={radius * 3.6}
            minAzimuthAngle={-0.5}
            maxAzimuthAngle={0.5}
            minPolarAngle={Math.PI / 2 - 0.45}
            maxPolarAngle={Math.PI / 2 + 0.45}
          />
        )}
        {orbit && <ViewApi apiRef={viewApi} home={home} />}
      </Canvas>
      {hover && (
        <div className="shield-tip" style={{ left: hover.x, top: hover.y }} role="presentation">
          <strong>{hover.dataset.original_filename}</strong>
          <span>{statusToPlate(hover.dataset.shown).label}</span>
          <span className="mono">{hover.dataset.scanned_at ? new Date(hover.dataset.scanned_at).toLocaleString() : 'not scanned'}</span>
        </div>
      )}
    </div>
  );
}
