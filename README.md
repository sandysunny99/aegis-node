# Aegis Node

Aegis Node is a dataset security scanner. It checks uploaded data files (CSV, JSON, JSONL, Parquet,
XLSX, TXT) for malware, embedded payloads and injection content before the data is used to train,
analyse or import anything. It can then produce a sanitized copy and re-scan it to prove the fix.

The guiding rule: **deterministic scanners decide the verdict.** Threat intelligence adds evidence and
the LLM writes an explanation, but neither can change the verdict, and the system still works when
both are switched off.

> Static analysis only: no file is executed or detonated. See [Limitations](#limitations).

| Status | Active prototype · E3 (integration-tested) |
|---|---|
| Verified | 694 tests pass; ruff clean; CI runs lint, tests and the frontend build |
| Not verified yet | Detection rates on real-world poisoned datasets; the guardrail holdout set shows 80% detection |
| License | MIT |

## Trust boundaries

| Boundary | Control |
|---|---|
| Uploader to server | Extension allowlist, size cap, streamed hashing, Turnstile and rate limits on public uploads |
| File to scanners | Parsed as data only, never executed; parser limits mark partial coverage as `clean_with_limitations` |
| Scanners to verdict | Deterministic rules decide; nothing downstream can change the verdict |
| Server to threat intel | Only hashes, URLs and IPs are sent, and only when enabled |
| File content to LLM | Passes an input guardrail first; the LLM explains the verdict and cannot override it |

---

## Pipeline

```mermaid
flowchart LR
    U[Upload<br/>extension allowlist, size cap,<br/>streamed SHA-256, rate limit] --> S0[Stage 0<br/>raw-byte rules:<br/>EICAR, PE/ELF, NOP sled]
    S0 --> S05[Stage 0.5<br/>heuristics]
    S05 --> S1[Stage 1<br/>ClamAV INSTREAM]
    S1 --> S15[Stage 1.5<br/>YARA rules]
    S15 --> S2[Stage 2<br/>content rules per cell:<br/>formula, script, SQL]
    S2 --> V{Deterministic<br/>verdict}
    V --> TI[Optional threat intel<br/>hash / URL / IP only]
    V --> AI[Optional LLM analysis<br/>behind input guardrail]
    V --> R[Remediation<br/>sanitized copy]
    R --> RS[Verification re-scan]
```

Orchestrated by `run_scan()` in [`scanner/engine.py`](scanner/engine.py).

| Stage | What it checks | Code |
|---|---|---|
| Upload | Extension allowlist, configurable size cap (default 50 MB), SHA-256 computed while streaming to disk, Cloudflare Turnstile on public uploads, per-client rate limits | `backend/routers/datasets.py`, `backend/services/file_service.py` |
| 0 — raw bytes | EICAR test string, embedded PE/ELF headers, NOP sleds | `scanner/content_checker.py` (`raw_bytes_scan`), `scanner/pe_detect.py` |
| 0.5 — heuristics | Shannon entropy, non-printable ratio, process-injection and downloader strings, packers, MIME/extension mismatch, base64 payloads, suspicious PE imports | `scanner/heuristics.py` |
| 1 — signature AV | ClamAV over INSTREAM (local daemon, or a remote ClamAV gateway); MetaDefender as an optional provider | `backend/services/av_providers/` |
| 1.5 — YARA | EICAR, embedded PE dropper, shellcode NOP sled, web-shell `eval` rules | `scanner/yara_scanner.py`, `backend/rules/yara/` |
| 2 — content | Per-cell checks for spreadsheet formula injection (`=`, `+`, `-`, `@` and DDE), script/HTML injection, SQL injection patterns and malware names, after multi-encoding normalization (hex, base64) | `scanner/content_checker.py`, `scanner/normalizer.py` |

### Verdicts

`_determine_verdict()` in `scanner/engine.py` returns one of five explicit states:

| Verdict | When |
|---|---|
| `malicious` | ClamAV detection or any critical finding (EICAR, shellcode, critical YARA rule) |
| `suspicious` | High or medium content findings (formula, script or SQL injection) or heuristic risk ≥ 0.4 |
| `clean_with_limitations` | No actionable threat, but verification was incomplete (ClamAV unavailable, partial row coverage, parser limits) or only informational malware references were found |
| `clean_verified` | Every scanner ran and 100% of the content was inspected with no findings |
| `scan_incomplete` | The parser failed and nothing else was found |

Academic mentions of malware (for example "WannaCry" in a metadata table) are recorded as
`malware_reference`, not as a malware artifact.

---

## Threat intelligence (optional, off by default)

Each provider has its own flag (`ENABLE_URLHAUS`, `ENABLE_ABUSEIPDB`, `ENABLE_VIRUSTOTAL`,
`ENABLE_MALWAREBAZAAR`, `ENABLE_THREATFOX`, `ENABLE_CIRCL_HASHLOOKUP`, `ENABLE_YARAIFY`, `ENABLE_URLSCAN`,
`ENABLE_HYBRID_ANALYSIS`, `ENABLE_OTX`).

- **What leaves the system:** only a SHA-256, an already-extracted URL or a public IP, sent to fixed
  official endpoints. Dataset rows and file contents are never uploaded.
- **SSRF bound:** URLs found in a dataset are never fetched; they are only looked up by value.
- **Strict responses:** larger than 1 MB, non-JSON or unexpected shapes are `INVALID_RESPONSE`.
  `NO_MATCH` is not treated as "safe", and a failed lookup is never cached as a no-match.
- **Fusion cannot downgrade:** a known-good hash match (CIRCL) is an annotation only; it can never
  cancel a local finding.

Code: `backend/services/threat_intelligence/`.

## AI analysis (optional)

`POST /api/v1/datasets/{id}/analyse` asks an LLM to explain the scan results. The provider is
configurable (Gemini, Groq, xAI, NVIDIA, Hugging Face, Cloudflare Workers AI, Ollama).

- **Input guardrail** (`backend/services/guardrails.py`): evidence text is canonicalized (Unicode
  normalization, zero-width characters removed, bounded base64 decoding) and checked for instruction
  override, role impersonation, prompt extraction and verdict-manipulation patterns before any
  dataset-derived text reaches the model.
- **Output validation:** the reply must match a strict schema; fields are length-capped and the
  AI verdict is a separate, advisory field.
- **Fail-safe:** if no provider is available or the reply is invalid, the deterministic report is
  returned unchanged with an "AI analysis unavailable" note.

## Remediation

`POST /api/v1/datasets/{id}/remediate` writes a sanitized copy (`scanner/sanitizer.py`): formula
cells are neutralized, script and SQL payloads are escaped or redacted, and binary payloads are
removed. Supported for CSV, JSON, JSONL, Parquet, XLSX and TXT. The sanitized file is re-scanned,
and the report compares before and after. Downloads need a short-lived token.

---

## API

| Endpoint | |
|---|---|
| `POST /api/v1/datasets/upload` | Upload a dataset |
| `POST /api/v1/datasets/{id}/scan` · `GET /api/v1/datasets/{id}/report` | Run the multi-stage scan · latest report |
| `POST /api/v1/datasets/{id}/analyse` · `GET /api/v1/datasets/{id}/analysis` | Optional AI analysis |
| `POST /api/v1/datasets/{id}/remediate` · `GET .../remediation` · `GET .../download-sanitized` | Remediation, report, sanitized download |
| `GET /api/v1/history` · `GET /api/v1/scans` · `GET /api/v1/scans/{id}/events` | Scan history and per-scan timeline |
| `GET /health` · `GET /health/detectors` | Health and which detectors are actually active |

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI, SQLAlchemy + SQLite, pandas/pyarrow/openpyxl, slowapi rate limiting |
| Detection | ClamAV, YARA (`yara-python`), custom raw-byte, heuristic and content rules |
| Frontend | React 18 + Vite, three.js (`@react-three/fiber`) |
| Deployment | Docker / Docker Compose; Render blueprint; optional Cloudflare R2 storage and AI Gateway |

## Quick start

```bash
# Backend
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
uvicorn backend.main:app --reload

# Frontend
cd frontend
npm install
npm run dev
```

Or run everything, including ClamAV, with `docker compose up --build`.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -q
```

Measured on a fresh clone on 9 December 2026 (commit `7ae1e63`): **694 passed, 12 skipped, 1 xfailed**. The suite covers unit,
integration and security cases, including upload limits, gzip bombs, Turnstile, threat-intel response
handling and SSRF bounds, and EICAR handling. Skipped tests need a live ClamAV daemon or provider keys.
Guardrail detection rates are measured separately by `tests/benchmark_guardrails.py` (development set)
and `tests/benchmark_holdout.py` (holdout set).

## Limitations

Full list: [docs/LIMITATIONS.md](docs/LIMITATIONS.md). In short:

- Static analysis only; no sandbox or detonation.
- The prompt-injection guardrail is pattern-based: 100% detection / 0% false positives on the
  development benchmark, but **80% detection / 20% false-positive rate on an independent holdout set**.
- Threat-intel results depend on provider availability and quotas.
- On Render's free tier, storage is ephemeral unless a persistent disk or R2 is configured.

## Local Docker Validation
To validate the local ClamAV integration on Windows, install and start **Docker Desktop**, then run
`.\scripts\final_runtime_validation.ps1` from PowerShell. The script starts the Compose `app`
service and its declared dependencies, waits for ClamAV REST and Aegis readiness, then submits a
harmless CSV and the standard EICAR test signature from memory through Aegis's upload and scan
endpoints. It fails unless Aegis reports an actual ClamAV clean result for the harmless file and a
ClamAV EICAR detection for the test signature. No EICAR file is written to the Windows filesystem,
and host security protection should remain enabled. Artifacts use the
`aegis_node_artifacts` volume at `/app/data` and SQLite uses `aegis_node_db` at `/app/db`. Do not send the EICAR fixture to public threat
intelligence services (for example, VirusTotal).

Docker Compose stores uploaded/sanitized artifacts on the `aegis_node_artifacts` named
volume (`/app/data`) and the SQLite database on `aegis_node_db` (`/app/db`). Named volumes
live inside the Docker VM, so Windows Defender cannot rewrite EICAR/malware samples the way
it does on a `./data` bind mount, and data survives container restarts (unlike tmpfs). The Render free-tier blueprint uses ephemeral `/tmp` storage;
use a persistent disk and point `DATABASE_URL` and `DATA_DIR` at that disk for durable production data.

### Stopping the local stack

`.\scripts\cleanup.ps1` runs `docker compose down` and keeps every volume (scan history,
artifacts, ClamAV database). `-DryRun` shows what it would do. `-StopListeners` offers to stop
python/uvicorn/node dev servers on ports 8000 and 5173, one confirmation per process.
Deleting the Aegis volumes is a separate step: `-RemoveVolumes` lists the volumes and asks
you to type `DELETE AEGIS DATA`; without a console it is refused unless
`-ConfirmDeletion "DELETE AEGIS DATA"` is passed.

### Migrating an existing local `./data` directory

The Compose configuration uses named volumes (`aegis_node_artifacts` for artifacts, `aegis_node_db` for
SQLite) so the non-root container can write them reliably. If an older installation used `./data:/app/data`, the
host directory is not copied automatically: the named volume masks it at `/app/data`. Before
switching, stop the application and make a separate backup of `./data`. After reviewing that
backup, copy its contents into the named volume with Docker Desktop running:

```powershell
docker compose stop app
docker run --rm `
  -v "${PWD}\data:/from:ro" `
  -v aegis_node_artifacts:/to `
  alpine sh -c "cp -a /from/. /to/"
docker compose up -d app
```

Only perform this copy when the named volume is the intended destination and its existing
contents have been backed up; it can overwrite files with matching names. Do not use
`down -v`, `docker volume rm`, or another destructive volume command as part of migration.
Render's `/tmp/aegis_data` and `/tmp/aegis_node.db` remain ephemeral unless persistent storage is
configured separately. Application-container recreation has been verified against the named
volume; recovery after Docker-volume loss or host failure requires a separate backup/restore
drill and is not implied by that persistence check.

The server-side `API_KEY` is a privileged machine-client credential and is never exposed through
the Vite frontend. The browser client does not read or embed `VITE_API_KEY`; if `API_KEY` is
enabled for a deployment, browser write access requires a separately authenticated gateway or
user-session design. Do not place a production API key in any `VITE_*` variable, because Vite
embeds those values in public browser assets.

## Documentation

All project documents are indexed in [docs/README.md](docs/README.md). The current security
state and fix log is [docs/AUDIT_2026-10.md](docs/AUDIT_2026-10.md).
