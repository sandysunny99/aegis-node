import { Suspense, lazy, useEffect, useId, useRef, useState } from 'react';
import { statusToPlate } from '../status/statusToPlate';
import Icon from '../ui/Icon';
import ShieldBoundary from './ShieldBoundary';
import ShieldGrid from './ShieldGrid';

// The WebGL shield (three + R3F) is a separate lazy chunk: it never blocks first paint.
const Shield3D = lazy(() => import('./Shield3D'));

export function useMedia(query) {
  const [matches, setMatches] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const mq = window.matchMedia(query);
    const onChange = () => setMatches(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, [query]);
  return matches;
}

function hasWebGL() {
  try {
    const c = document.createElement('canvas');
    return Boolean(c.getContext('webgl2') || c.getContext('webgl'));
  } catch {
    return false;
  }
}

/**
 * The shield: WebGL plates on capable desktop screens, a 2D plate grid on phones,
 * without WebGL, and while the 3D chunk loads.
 *
 * Interactive (onSelect given): the stage is a keyboard listbox. Arrow keys move through
 * the datasets in shield order, Enter selects, Escape clears; the focused plate lifts in
 * both renderers. View controls (reset, zoom) appear for the 3D shield.
 */
export default function Shield({
  datasets, mode = 'compact', theme, onSelect, onClear, selectedId, dimmed, label = 'Datasets on the shield',
}) {
  const isPhone = useMedia('(max-width: 767px)');
  const reducedMotion = useMedia('(prefers-reduced-motion: reduce)');
  const [webgl] = useState(hasWebGL);
  const [cursor, setCursor] = useState(-1);
  const [keyboard, setKeyboard] = useState(false);
  const viewApi = useRef(null);
  const listId = useId();
  const use3D = webgl && !isPhone;
  const interactive = Boolean(onSelect);
  const focused = keyboard && cursor >= 0 ? datasets[cursor] : null;

  useEffect(() => {
    if (cursor >= datasets.length) setCursor(datasets.length - 1);
  }, [datasets.length, cursor]);

  const grid = (
    <ShieldGrid
      datasets={datasets}
      onSelect={onSelect}
      selectedId={selectedId}
      focusedId={focused?.dataset_id}
      dimmed={dimmed}
      theme={theme}
    />
  );

  const onKeyDown = (e) => {
    if (!datasets.length) return;
    const last = datasets.length - 1;
    const move = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (move) {
      e.preventDefault();
      setKeyboard(true);
      setCursor((c) => (c < 0 ? 0 : Math.min(last, Math.max(0, c + move))));
    } else if (e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      setKeyboard(true);
      setCursor(e.key === 'Home' ? 0 : last);
    } else if ((e.key === 'Enter' || e.key === ' ') && focused) {
      e.preventDefault();
      onSelect(focused);
    } else if (e.key === 'Escape' && onClear) {
      onClear();
    }
  };

  const stage = (
    <div
      className="shield__stage"
      {...(interactive ? {
        role: 'listbox',
        tabIndex: 0,
        'aria-label': `${label}. Use arrow keys to move between datasets and Enter to inspect one.`,
        'aria-activedescendant': focused ? `${listId}-${focused.dataset_id}` : undefined,
        onKeyDown,
        onFocus: () => { if (cursor < 0 && datasets.length) setCursor(Math.max(0, datasets.findIndex((d) => d.dataset_id === selectedId))); },
        onBlur: () => setKeyboard(false),
        onPointerDown: () => setKeyboard(false),
      } : { role: 'img', 'aria-label': label })}
    >
      {use3D ? (
        <ShieldBoundary fallback={grid}>
          <Suspense fallback={grid}>
            <Shield3D
              datasets={datasets}
              mode={mode}
              theme={theme}
              reducedMotion={reducedMotion}
              onSelect={onSelect}
              selectedId={selectedId}
              focusedId={focused?.dataset_id}
              dimmed={dimmed}
              viewApi={viewApi}
            />
          </Suspense>
        </ShieldBoundary>
      ) : grid}
      {interactive && (
        <ul className="visually-hidden">
          {datasets.map((d) => (
            <li
              key={d.dataset_id}
              id={`${listId}-${d.dataset_id}`}
              role="option"
              aria-selected={d.dataset_id === selectedId}
            >
              {`${d.original_filename}: ${statusToPlate(d.shown).label}${dimmed?.has(d.dataset_id) ? ' (filtered out)' : ''}`}
            </li>
          ))}
        </ul>
      )}
    </div>
  );

  return (
    <figure className={`shield shield--${mode}`}>
      {stage}
      {interactive && use3D && (
        <div className="shield__view" role="group" aria-label="Shield view">
          <button type="button" className="icon-btn" onClick={() => viewApi.current?.zoom(0.8)} aria-label="Zoom in" title="Zoom in">
            <Icon name="ZoomIn" size={16} />
          </button>
          <button type="button" className="icon-btn" onClick={() => viewApi.current?.zoom(1.25)} aria-label="Zoom out" title="Zoom out">
            <Icon name="ZoomOut" size={16} />
          </button>
          <button type="button" className="icon-btn" onClick={() => viewApi.current?.reset()} aria-label="Reset view" title="Reset view">
            <Icon name="RotateCcw" size={16} />
          </button>
        </div>
      )}
      {focused && (
        <figcaption className="shield__focus" aria-hidden="true">
          <span className="break">{focused.original_filename}</span>
          <span className="muted">{statusToPlate(focused.shown).label}. Enter to inspect.</span>
        </figcaption>
      )}
    </figure>
  );
}
