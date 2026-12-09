# Architectural Decisions
- **ADR-001**: Use FastAPI and SQLite for a lightweight, deployable runtime.
- **ADR-002**: Local Detection First. ClamAV and YARA provide ground truth; LLM provides context, not primary detection.
- **ADR-003**: No AGPL dependencies in runtime. OpenViking ideas used for context only.
- **ADR-004**: Render Free Tier compatibility requires ephemeral SQLite (/tmp) instead of persistent disks.

## Bastion frontend redesign (branch feat/bastion-frontend)
- **2026-10-15, merge**: merged local tag `core-baseline-v2` (571e5d4: fix/audit-2026-10 + c895a6b + 7 core fixes) into feat/bastion-frontend before any P1 work, so the UI is built against the final status and threat-intel shapes. Result: 458 tests pass, ruff clean, frontend lint and build pass. Not pushed.
- **2026-10-15, status defaults**: `clean_limited` → degraded "Clean, limited scan"; `incomplete` → degraded "Scan incomplete"; `remediated_unverified` → degraded "Remediation unverified". Why: a scan or clean-up that could not be fully verified must never look healthy. Defaults pending Sandeep's confirmation; the full map is in DESIGN.md.
- **2026-10-15, re-merge**: `core-baseline-v2` moved to 9f473b0 (Dockerfile creates `/app/db` so the compose SQLite volume is writable); merged again as 920549f. 458 tests pass, ruff clean, `docker compose config` valid. Not pushed.

### 17 Oct brief (one line per choice, R-31)
- **P0 picks**: defaulted to all HIGH findings (#1 to #12, #30 to #34) because Sandeep said "continue" without picking numbers; he can add or drop numbers.
- **Go for steps 3 and 4**: taken from Sandeep's "continue" on 17 Oct after the plan was posted.
- **Stack kept**: React 18 + Vite + plain JavaScript and CSS, as the brief says to keep the existing stack (no TypeScript, Tailwind or shadcn).
- **Design system**: the Raycast entry on styles.refero.design could not be fetched, so tokens follow the brief's §4 rules; bronze stays the one accent because DESIGN.md makes the bronze shield the identity.
- **Surfaces**: four warm near-black steps (#0b0c0e to #202327), never pure black, so raised panels separate without borders everywhere.
- **Type**: IBM Plex Sans for UI and headlines, IBM Plex Mono only for IDs, hashes, sizes and timestamps; one grotesk + one mono per §4 (Instrument Serif dropped).
- **Shape**: one 4px radius for surfaces and inputs; the 6px chamfer is the plate motif on buttons and status chips.
- **Status colour + icon + word**: every status shows a lucide icon and its word, so meaning never depends on colour.
- **Contrast**: body text 12.7:1 or better, muted text 5.7:1 or better in both themes (computed with the WCAG formula).
- **Plate materials**: `--plate-*` tokens stay the same in both themes, because the plates are lit metal in the 3D scene, not page colour.
- **Shield**: one instanced hex plate per dataset (R3F), most urgent at the centre, filler plates for a full ring and never fake datasets.
- **Shield fallbacks**: 2D SVG grid while the 3D chunk loads, on phones (<768px), without WebGL and if the chunk fails (error boundary), so there is never a blank box.
- **Motion**: idle sway, cursor parallax capped at 6 degrees and the sequential scan highlight run on the landing shield only; the app shield is still unless a dataset is scanning; reduced motion turns all of it off.
- **Halftone**: CSS dot pattern behind the hero only, masked and about 9% contrast; the brief asks for a low-contrast background there, and a CSS pattern costs no JavaScript.
- **Smooth scroll**: Lenis on the landing page only, never in the app, off for reduced motion.
- **Scroll chapter**: framer-motion `useScroll` drives the pinned "how a scan works" chapter; chosen over GSAP so there is one motion library.
- **Routing**: hash routes (`#/`, `#/app/...`, `#/styleguide`) with a 20-line hook, because they work on the FastAPI static mount without server rewrites and need no router package.
- **Sidebar**: Overview, Scan a dataset, Datasets, Settings; "Scans" and "Reports" left out because the API has no separate lists for them (R-24).
- **History scope**: the app lists datasets uploaded from this browser (ids kept in localStorage), matching the S1 rule that a public deployment cannot list everyone's datasets.
- **No source or row columns in the table**: the history API returns neither; row counts appear on the dataset page from its scan report.
- **Landing shield data**: sample plates from `landing.fixtures.js`, labelled on the page as an illustration.
- **Fonts and CSP**: IBM Plex loads from Google Fonts, so the CSP now allows fonts.googleapis.com (styles) and fonts.gstatic.com (font files).
- **index.html no-cache**: the backend sends `Cache-Control: no-cache` for index.html so a rebuild is visible on the next reload; hashed assets still cache.
- **Local serving**: `scripts/serve_local.ps1 [-Port 8001]` builds and serves with APP_ENV=development, because the real .env is production and refuses to start with test Turnstile keys.
- **History page (18 Oct)**: built against the scan history contract on `integrate/core-audit` (4d8072d) without merging it. `#/app/history` lists `GET /api/v1/scans` for this browser's dataset ids, with the API's filters and stable paging; `#/app/history/<scan_id>` shows one scan and its event timeline; the dataset page lists that dataset's scans and full timeline. When the routes are absent (a bare 404 "Not Found" from an older backend), each place says the server has no scan history and the dataset page falls back to its latest-scan summary. A failed request is an error with Retry, never an empty list. `persistence.durable: false` shows a warning that history is lost on restart.

### 24 Oct: agent-skill scanning (SkillSpector)
- **Adopted as an isolated, static, local, report-only dev tool** pinned to SkillSpector 2.12.0 at `d7338f5`; LLM analysis off; HTTP(S) to a dead local proxy so SC4 does not call OSV.dev. Why: Aegis has one agent rules file in git and no skills or MCP config, so a gate would add little until the laptop-only agent files are scanned too.
- **Own triage file instead of a SkillSpector baseline**: entries need a classification and an owner, and the raw score stays visible.
- **Incomplete or failed scans fail the gate whatever the score**: SkillSpector exits 0 on a partial scan and reports CAUTION, score 9, on a failed one.
- **Owner review, same day**: triage counts corrected (6 false positives / 7 accepted risks in the first run, not 8 / 5) and now checked by a test; a new match under a reviewed key voids the review; hosted CI install deferred (217 MB, alpha); `cleanup.ps1` keeps data by default and `verify_gateway.py` needs `--confirm-paid-calls`.
- **Owner sign-off, 24 Oct**: Sandeep approved all 14 triage entries (7 false positive, 7 accepted risk) with conditions recorded in the audit, section 5: paid `verify_gateway.py` calls only on explicit request with `--confirm-paid-calls`, wrapper controls kept, `ci.yml` acceptance limited to the `libmagic1` install, SkillSpector CI workflow stays removed.
- **MCP server not adopted**: nothing to gate yet, stdio initialize hang still open upstream, HTTP has no auth.
- **No change to the dataset scanner, verdicts, backend or frontend dependencies, or deploy config.** Details: `docs/security/SKILLSPECTOR_INTEGRATION_AUDIT.md`.

### 9 Dec: Bastion 2.0, first pass (Command Center + interactive shield)
- **Navigation**: Command Center, Dataset Vault, Scan Operations, Verification & Audit, Settings. These are the master prompt's workspace names on the routes that already work. Threat Intelligence, AI Shield, Investigation, Remediation Center and Research & Evaluation are not listed until each has real backend data behind it (Phase 8: only expose modules with functional backend support).
- **Command Center** replaces Overview at `#/app`. Metrics are plain counts over `/api/v1/history` (this browser's datasets) and `/health/detectors`, tested in `status/metrics.test.mjs`. "Verified clean" counts `clean` only; `clean_limited` appears as a note, never in the clean count.
- **Severity groups** live in the shared status map (`group` field: threat, degraded, pending, healthy) and drive the shield, filter chips, metric buttons and table, so they can't disagree. Tested so that every status has one group and the newer statuses are never healthy.
- **Shield interaction**: drei OrbitControls (no pan, rotation limited to about ±29° so the shield always reads as a shield), wheel and button zoom, reset. Keyboard: the stage is a listbox; arrow keys move, Enter inspects, Escape clears. Filtered-out plates sink and darken instead of disappearing, so the layout never jumps.
- **Status marks on plates** (3D and 2D alike): crack = quarantined, stitched seam = remediated (verified), dashed rim = scan failed, sweeping dashed rim = scanning, solid warm rim = suspicious. The other degraded states are greyed or tarnished, so "limited" never looks like "warning".
- **Material**: metalness lowered from 0.55 to 0.3, because when the shield turned, specular highlights washed status colours out to white. Clean plates keep the existing green patina rather than bronze, since bronze sits too close to the amber warning colour to tell apart.
- **Shield limit**: 61 plates (4 rings), most urgent first. The table always lists everything.
- **Display serif**: Instrument Serif comes back for workspace titles only, because the master prompt asks for it. Everything else stays IBM Plex.
- **Inspector**: reads `/api/v1/datasets/{id}/report`. Detector coverage = the local detectors in the catalogue minus the scan's `DETECTOR_UNAVAILABLE`/`DISABLED` codes. Remediation availability follows the backend rule (actionable = not malware_reference, not low or info).
- **Command palette** (Ctrl/Cmd+K): workspaces, actions and datasets in one list.
- **No new dependencies.**
- **Research & Evaluation workspace** (`#/app/research`): shows only results committed in `research/`. The Docker build sees just `frontend/`, so the figures are copied into `src/research/evidence.js`. `evidence.test.mjs` re-reads `RESULTS.md`, `holdout_runs.jsonl` and `confusion_matrix_{A..E}.csv` and fails on any drift. Rates and Wilson intervals are computed from counts. `docs/RESEARCH_BENCHMARK.md`'s "projected" ablation table is not shown, because it is not measured. Variant E is labelled simulated: its threat-intel answers came from a mock module in the harness (`VARIANT_E_REPORT.md`), and the quoted 87.2 % exact-class accuracy (34/39) is variant E. Variant F (LLM) is left out because it never changes the class.
- **AI Shield workspace** (`#/app/ai-shield`). It shows the guardrail policy (signals and thresholds mirrored in `status/guardrail.js` and checked against `backend/services/guardrails.py` by a unit test), the provider chain from `/api/v1/datasets/llm/providers` ("configured" is not the same as "answering"), the latest analysis per scanned dataset from this browser (read-only, `?optional=true`, at most 30), and the sealed-holdout figure from the Research data. It doesn't trigger any analysis.
- **Landing story** (`#story`, Phase 10). One sample CSV goes through the real pipeline order in six scroll-driven beats: the shield assembles, upload, the layers inspect, a finding is isolated, remediation adds the quote prefix (the sanitizer's real FORM-001 fix), and a verification re-scan follows. It's labelled "Illustration with sample data. Not a live scan." Scroll drives every frame, so nothing runs when the reader isn't scrolling. Reduced motion gets the beats as a plain list. It uses framer-motion only. Plate colours are literal hex values because framer can't interpolate CSS variables, and the plate tokens are the same in both themes.
