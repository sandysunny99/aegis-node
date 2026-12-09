import { useEffect, useMemo, useRef, useState } from 'react';
import { statusToPlate } from '../status/statusToPlate';
import Icon from '../ui/Icon';
import ThemeToggle from '../ui/ThemeToggle';

// Only workspaces with working backend support are listed (Bastion 2.0, Phase 8).
export const NAV = [
  { href: '#/app', label: 'Command Center', icon: 'LayoutGrid', match: (r) => r === '/app' },
  { href: '#/app/datasets', label: 'Dataset Vault', icon: 'Archive', match: (r) => r.startsWith('/app/datasets') },
  { href: '#/app/scan', label: 'Scan Operations', icon: 'ScanLine', match: (r) => r === '/app/scan' },
  { href: '#/app/history', label: 'Verification & Audit', icon: 'ListChecks', match: (r) => r.startsWith('/app/history') },
  { href: '#/app/threat-intel', label: 'Threat Intelligence', icon: 'Network', match: (r) => r === '/app/threat-intel' },
  { href: '#/app/remediation', label: 'Remediation Center', icon: 'Wrench', match: (r) => r === '/app/remediation' },
  { href: '#/app/ai-shield', label: 'AI Shield', icon: 'BrainCircuit', match: (r) => r === '/app/ai-shield' },
  { href: '#/app/research', label: 'Research & Evaluation', icon: 'FlaskConical', match: (r) => r === '/app/research' },
  { href: '#/app/settings', label: 'Settings', icon: 'SlidersHorizontal', match: (r) => r === '/app/settings' },
];

const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);

/**
 * Ctrl/Cmd+K command palette: workspaces, actions and datasets in one filtered list.
 * Arrow keys move, Enter runs, Escape closes.
 */
function CommandPalette({ open, onClose, datasets, state, onToggleTheme }) {
  const [q, setQ] = useState('');
  const [index, setIndex] = useState(0);
  const input = useRef(null);
  const dialog = useRef(null);
  const results = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const commands = [
      ...NAV.map((n) => ({ id: `go-${n.href}`, kind: 'Go to', label: n.label, icon: n.icon, run: () => { window.location.hash = n.href.slice(1); } })),
      { id: 'scan', kind: 'Action', label: 'Scan a dataset', icon: 'Upload', run: () => { window.location.hash = '/app/scan'; } },
      { id: 'theme', kind: 'Action', label: 'Switch light or dark theme', icon: 'SunMoon', run: onToggleTheme },
    ];
    const sets = datasets.map((d) => ({
      id: d.dataset_id, kind: statusToPlate(d.shown).label, label: d.original_filename, icon: statusToPlate(d.shown).icon,
      run: () => { window.location.hash = `/app/datasets/${d.dataset_id}`; },
    }));
    const hit = (r) => !needle || r.label.toLowerCase().includes(needle) || r.id.startsWith(needle);
    return [...commands.filter(hit), ...sets.filter(hit).slice(0, 8)];
  }, [datasets, q, onToggleTheme]);

  useEffect(() => {
    const el = dialog.current;
    if (!el) return;
    if (open && !el.open) { el.showModal(); setQ(''); setIndex(0); setTimeout(() => input.current?.focus(), 0); }
    if (!open && el.open) el.close();
  }, [open]);

  const run = (r) => { onClose(); r.run(); };

  return (
    <dialog ref={dialog} className="search" aria-label="Command palette" onClose={onClose} onCancel={onClose}>
      <div className="search__field">
        <Icon name="Search" size={18} />
        <input
          ref={input}
          type="search"
          value={q}
          placeholder="Search workspaces, actions and datasets"
          aria-label="Search workspaces, actions and datasets"
          aria-controls="search-results"
          aria-activedescendant={results[index] ? `cmd-${results[index].id}` : undefined}
          onChange={(e) => { setQ(e.target.value); setIndex(0); }}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown') { e.preventDefault(); setIndex((i) => Math.min(i + 1, results.length - 1)); }
            if (e.key === 'ArrowUp') { e.preventDefault(); setIndex((i) => Math.max(i - 1, 0)); }
            if (e.key === 'Enter' && results[index]) run(results[index]);
            // A search input swallows the first Escape to clear itself; close the dialog instead.
            if (e.key === 'Escape') { e.preventDefault(); onClose(); }
          }}
        />
        <button type="button" className="icon-btn" onClick={onClose} aria-label="Close command palette"><Icon name="X" size={18} /></button>
      </div>
      <ul id="search-results" className="search__results" role="listbox" aria-label="Results">
        {results.length === 0 && (
          <li className="muted search__empty">
            {state === 'error' ? 'Datasets could not be loaded. Reload the page to retry.'
              : state === 'loading' ? 'Loading datasets.'
              : 'Nothing matches that search.'}
          </li>
        )}
        {results.map((r, i) => (
          <li
            key={r.id}
            id={`cmd-${r.id}`}
            role="option"
            aria-selected={i === index}
            className={i === index ? 'is-active' : undefined}
            onMouseEnter={() => setIndex(i)}
            onClick={() => run(r)}
          >
            <span className="search__label"><Icon name={r.icon} size={16} /><span className="break">{r.label}</span></span>
            <span className="muted">{r.kind}</span>
          </li>
        ))}
      </ul>
      <p className="search__hint muted"><kbd>↑</kbd> <kbd>↓</kbd> to move, <kbd>Enter</kbd> to open, <kbd>Esc</kbd> to close</p>
    </dialog>
  );
}

export default function AppShell({ route, crumbs, datasets, datasetsState, theme, onThemeChange, children }) {
  const [collapsed, setCollapsed] = useState(() => {
    try { return window.localStorage.getItem('aegis.sidebar') === 'collapsed'; } catch { return false; }
  });
  const [navOpen, setNavOpen] = useState(false); // phones: off-canvas sidebar
  const [searchOpen, setSearchOpen] = useState(false);

  useEffect(() => {
    try { window.localStorage.setItem('aegis.sidebar', collapsed ? 'collapsed' : 'open'); } catch { /* storage unavailable */ }
  }, [collapsed]);

  useEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setSearchOpen(true); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => { setNavOpen(false); }, [route]);

  return (
    <div className={`shell${collapsed ? ' is-collapsed' : ''}${navOpen ? ' is-nav-open' : ''}`}>
      <a className="skip-link" href="#app-main">Skip to content</a>
      <aside className="shell__side" aria-label="App navigation">
        <a className="brand shell__brand" href="#/">
          <span className="brand-mark" aria-hidden="true" />
          <span className="shell__label shell__brandtext">
            <span className="brand-name">Aegis Node</span>
            <span className="shell__tag">Dataset security</span>
          </span>
        </a>
        <nav>
          <ul className="shell__nav">
            {NAV.map((n) => (
              <li key={n.href}>
                <a href={n.href} aria-current={n.match(route) ? 'page' : undefined} title={collapsed ? n.label : undefined}>
                  <Icon name={n.icon} size={18} />
                  <span className="shell__label">{n.label}</span>
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <button
          type="button"
          className="shell__collapse"
          onClick={() => setCollapsed((c) => !c)}
          aria-expanded={!collapsed}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          <Icon name={collapsed ? 'PanelLeftOpen' : 'PanelLeftClose'} size={18} />
          <span className="shell__label">Collapse</span>
        </button>
      </aside>
      {navOpen && <button type="button" className="shell__scrim" aria-label="Close navigation" onClick={() => setNavOpen(false)} />}

      <div className="shell__body">
        <header className="topbar">
          <button type="button" className="icon-btn topbar__menu" aria-label="Open navigation" aria-expanded={navOpen} onClick={() => setNavOpen(true)}>
            <Icon name="Menu" size={18} />
          </button>
          <nav aria-label="Breadcrumb" className="crumbs">
            <ol>
              {crumbs.map((c, i) => (
                <li key={c.label}>
                  {i < crumbs.length - 1 && c.href ? <a href={c.href}>{c.label}</a> : <span aria-current="page" className="break">{c.label}</span>}
                </li>
              ))}
            </ol>
          </nav>
          <button type="button" className="topbar__search" onClick={() => setSearchOpen(true)}>
            <Icon name="Search" size={16} />
            <span>Search or jump to</span>
            <kbd>{isMac ? '⌘' : 'Ctrl'} K</kbd>
          </button>
          <ThemeToggle theme={theme} onChange={onThemeChange} />
        </header>
        <main id="app-main" className="shell__main" tabIndex={-1}>
          {/* Every page gets an h1; the dataset page shows its own visible one */}
          {!route.startsWith('/app/datasets/') && !['/app', '/app/research', '/app/ai-shield', '/app/threat-intel', '/app/remediation'].includes(route) && <h1 className="visually-hidden">{crumbs[crumbs.length - 1].label}</h1>}
          {children}
        </main>
      </div>
      <CommandPalette
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        datasets={datasets}
        state={datasetsState}
        onToggleTheme={() => onThemeChange(theme === 'dark' ? 'light' : 'dark')}
      />
    </div>
  );
}
