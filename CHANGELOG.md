# Changelog

## [Unreleased] - P0 audit fixes (2026-12-09)

See `docs/audit/REPOSITORY_AUDIT.md`.

### Fixed
- MAL-004 now detects every base64-encoded MZ header, including the standard `TVqQ` DOS stub (AUD-01).
- Guardrail RESTRICT now actually withholds findings from the LLM prompt (AUD-02).
- `APP_ENV=production` refuses `CLAMAV_MOCK_MODE=true`, so mock antivirus can never yield `clean_verified` (AUD-03).
- `docs/LIMITATIONS.md` describes the MetaDefender hash-lookup fallback correctly (AUD-04).
- Frontend lockfile: `cross-spawn` 7.1.2 and `vite` 6.4.6 (npm audit critical, AUD-05).

### Added
- Guardrail signals `OUTPUT_MANIPULATION` and `CODE_INSERTION` for indirect prompt injection. Sealed BIPIA holdout: recall 0.00 -> 0.64, FPR 0.00 -> 0.00 (`research/guardrail_eval/RESULTS.md`).

## [1.0.0] - Aegis Node Final Release

### Major Capabilities
- Full-stack security pipeline for structured datasets (CSV/JSON/TXT).
- Deterministic scanning via ClamAV and heuristic rules.
- Threat Intelligence fusion via URLhaus and AbuseIPDB.
- AI-assisted threat analysis via Cloudflare AI Gateway.
- Automated remediation and mandatory verification re-scanning.

### Security Architecture
- Lookup-only TI bounding to prevent SSRF.
- Native AI guardrails for prompt-injection defense.
- Absolute isolation of uploaded content (zero execution).
- Deterministic authority over AI probabilistic generation.

### Observability
- Granular UI tracking for Guardrail state (ALLOW/RESTRICT/BLOCK).
- TI Provenance and Conflict resolution tracking.

### Validation
- Validated via 319 regression tests and full Phase 11 production matrix.

### Known Limitations
- Remediation is limited to supported structural formats (binary files are blocked at upload).
- Guardrail evaluations are synthetically constrained (80% holdout detection / 20% FPR).
