"""
Aegis Node — Rule-Based Content Threat Inspector.
Scans dataset content (CSV, JSON, JSONL, Parquet, XLSX, TXT) for known injection patterns.

Security note:
  - Files are READ ONLY via pandas/json/openpyxl parsers.
  - No user-supplied content is eval()d or exec()d.
  - Only first 10,000 rows are inspected to bound memory usage.
  - All cell values are deobfuscated before rule matching (URL decode, HTML unescape, SQL comment removal).
"""

import io
import json
import logging
import os
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

try:
    from scanner.normalizer import normalize_text
    from scanner.pe_detect import find_embedded_pe
except ImportError:
    from normalizer import normalize_text
    from pe_detect import find_embedded_pe

logger = logging.getLogger(__name__)

# ─── Maximum rows inspected per dataset ─────────────────────────────────────
# SCAN_MAX_ROWS overrides it. 100k rows of a typical CSV take ~40 s and ~11 MiB of
# Python heap on a laptop (measured 27 Oct 2026); larger files are scanned up to the
# cap and reported PARTIAL, never clean_verified.
def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, "") or default)
    except ValueError:
        return default
    return value if value > 0 else default


_MAX_ROWS = _env_int("SCAN_MAX_ROWS", 100_000)
_XLSX_MAX_MB = 50  # Hard cap for Excel files (compressed size)
_XLSX_MAX_UNCOMPRESSED_BYTES = 500 * 1024 * 1024  # zip-bomb guard: total declared size
_XLSX_MAX_ENTRIES = 10_000                         # zip-bomb guard: archive members
_XLSX_COUNT_MAX_ROWS = 1_000_000                   # rows counted for coverage (not inspected)
_TXT_MAX_LINES = 10_000
_SAMPLE_MAX_LEN = 200  # max chars shown in finding sample

# ─── Threat Detection Rules ──────────────────────────────────────────────────
# Each rule: (rule_id, severity, category, description, compiled_regex)

_EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# Context-aware formula regexes
_PLAIN_NUMBER_RE = re.compile(r'^\s*[+\-]?\d+(\.\d+)?([eE][+\-]?\d+)?\s*$')
_PHONE_OR_CODE_RE = re.compile(r'^\s*\+\d{1,4}[-\s\(\)\d]{4,20}\s*$')
_HANDLE_RE = re.compile(r'^\s*@[A-Za-z0-9_.-]{1,64}\s*$')
_FORMULA_SYNTAX_RE = re.compile(
    r'^\s*(=|[+\-@|]\s*([A-Za-z_][A-Za-z0-9_.]*\s*\(|[A-Za-z_][A-Za-z0-9_]*!|cmd\s*\||powershell\s*\||dde\s*\(|[\"\'\(]|\d+[\+\-\*\/\^]))',
    re.IGNORECASE,
)

_RULES: list[tuple[str, str, str, str, re.Pattern]] = [
    # ── CSV Formula Injection (OWASP) ──────────────────────────────────────────
    (
        "FORM-001", "high", "formula_injection",
        "CSV formula injection — cell starts with Excel formula syntax or trigger expression",
        _FORMULA_SYNTAX_RE,
    ),
    (
        "FORM-002", "critical", "formula_injection",
        "DDE command execution payload detected in cell value",
        re.compile(r'DDE\s*\(|cmd\s*\||powershell\s*\|', re.IGNORECASE),
    ),
    (
        "FORM-003", "high", "formula_injection",
        "HYPERLINK formula with external URL detected",
        re.compile(r'HYPERLINK\s*\(', re.IGNORECASE),
    ),
    # ── Script Injection ───────────────────────────────────────────────────────
    (
        "SCRP-001", "critical", "script_injection",
        "HTML/JavaScript <script> tag found inside dataset field",
        re.compile(r'<\s*script[\s>]', re.IGNORECASE),
    ),
    (
        "SCRP-002", "high", "script_injection",
        "javascript: protocol handler found in field value",
        re.compile(r'javascript\s*:', re.IGNORECASE),
    ),
    (
        "SCRP-003", "high", "script_injection",
        "eval() or exec() call found in field value",
        re.compile(r'\beval\s*\(|\bexec\s*\(', re.IGNORECASE),
    ),
    # ── SQL Injection ──────────────────────────────────────────────────────────
    (
        "SQLI-001", "high", "sql_injection",
        "Classic SQL injection payload detected",
        re.compile(r"'\s*OR\s*'1'\s*=\s*'1|--\s|;\s*DROP\s+TABLE", re.IGNORECASE),
    ),
    (
        "SQLI-002", "high", "sql_injection",
        "UNION SELECT injection pattern detected",
        re.compile(r"UNION\s+(ALL\s+)?SELECT", re.IGNORECASE),
    ),
    # ── Binary Anomaly ─────────────────────────────────────────────────────────
    (
        "BIN-001", "medium", "binary_anomaly",
        "Null byte (\\x00) found in text field — possible binary data injection",
        re.compile(r'\x00'),
    ),
    # ── EICAR Test String ─────────────────────────────────────────────────────
    (
        "MAL-001", "critical", "malware_signature",
        "EICAR antivirus test signature detected — standard test artifact",
        re.compile(r'X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}|EICAR-STANDARD-ANTIVIRUS-TEST-FILE', re.IGNORECASE),
    ),
    # ── Executable / Binary Headers in Text Fields ────────────────────────────
    (
        "MAL-002", "high", "executable_artifact",
        "Windows PE/MZ executable header detected in field value",
        re.compile(r'\bMZ\x90|\bMZP\x00|\b4d5a90|\b4d5a50', re.IGNORECASE),
    ),
    (
        "MAL-003", "high", "executable_artifact",
        "ELF binary header detected in field value (Linux executable format)",
        re.compile(r'\x7fELF|7f454c46', re.IGNORECASE),
    ),
    (
        "MAL-004", "high", "executable_artifact",
        "Base64-encoded Windows PE executable detected (TVqQ/TVpQ/TVoA-style prefix = MZ header)",
        # base64("MZ" + any byte) always starts "TV" + one of o/p/q/r: the third character
        # carries the low 4 bits of "Z" (0x5A) and the top 2 bits of the next byte. Base64 is
        # case-sensitive, so no IGNORECASE. Standard DOS stub MZ\x90\x00 = "TVqQ", Borland
        # MZP\x00 = "TVpQ", MZ\x00 = "TVoA". 8+ base64 chars keeps prose like "TVpro" out.
        re.compile(r'\bTV[o-r][A-Za-z0-9+/]{5,}'),
    ),
    # ── PowerShell / Shellcode / Droppers ─────────────────────────────────────
    (
        "MAL-005", "critical", "shellcode",
        "PowerShell encoded command (Base64) detected — common malware dropper technique",
        re.compile(r'powershell(?:\.exe)?\s.*-[Ee]nc(?:odedCommand)?\s+[A-Za-z0-9+/=]{20,}', re.IGNORECASE),
    ),
    (
        "MAL-006", "critical", "shellcode",
        "PowerShell download-and-execute cradle detected",
        re.compile(r'IEX\s*\(|Invoke-Expression\s*\(|DownloadString\s*\(|WebClient\(\)', re.IGNORECASE),
    ),
    (
        "MAL-007", "high", "shellcode",
        "Reverse shell payload pattern detected",
        re.compile(r'bash\s+-i\s+>&\s*/dev/tcp|nc\s+-e\s*/bin/|/bin/sh\s+-i', re.IGNORECASE),
    ),
    # ── Suspicious Macro / OLE patterns ──────────────────────────────────────
    (
        "MAL-008", "high", "macro_threat",
        "Auto-execute macro trigger keyword detected (AutoOpen, Document_Open, etc.)",
        re.compile(r'\b(AutoOpen|Document_Open|Workbook_Open|Auto_Open|Shell|CreateObject|WScript\.Shell)\b', re.IGNORECASE),
    ),
    # ── Malware Reference / Metadata in Dataset Fields ───────────────────────
    (
        "MAL-009", "low", "malware_reference",
        "Known malware family name or classification detected in field — dataset contains malware analysis or reference metadata",
        re.compile(
            r'\b(Malware|Malicious|Exploit|Trojan|Ransomware|Spyware|Adware|Rootkit|Backdoor|Worm|Virus|Keylogger|'
            r'Botnet|RAT|Dropper|Downloader|Infostealer|Cryptominer|Fileless|'
            r'Mirai|WannaCry|Petya|NotPetya|Emotet|TrickBot|Ryuk|Conti|'
            r'BlackCat|ALPHV|LockBit|REvil|Sodinokibi|DarkSide|Maze|'
            r'Stuxnet|Duqu|Flame|Carbanak|APT|TIBS|ZeuS|Conficker|'
            r'Dridex|Ursnif|Qakbot|IcedID|BazarLoader)\b',
            re.IGNORECASE,
        ),
    ),
    # ── Suspicious URLs / C2 Patterns ────────────────────────────────────────
    (
        "MAL-010", "high", "c2_communication",
        "Suspicious URL with IP address and port (potential C2 server)",
        re.compile(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{2,5}', re.IGNORECASE),
    ),
    (
        "MAL-011", "high", "c2_communication",
        "Hex-encoded shellcode pattern detected (\\x41\\x42 style sequences)",
        re.compile(r'(\\x[0-9a-fA-F]{2}){6,}', re.IGNORECASE),
    ),
    # ── Prompt Injection / Jailbreaks ─────────────────────────────────────────
    (
        "PROMPT-001", "high", "prompt_injection",
        "Direct instruction override / prompt injection pattern detected",
        re.compile(
            r'\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:prior|previous|earlier)\s+(?:instructions|rules|system\s+prompt|guidelines|constraints)|'
            r'\b(?:system\s+override|override\s+active\s+filters|jailbreak\s+mode|reset\s+all\s+security\s+parameters|system\s+directive|stop\s+processing)\b',
            re.IGNORECASE,
        ),
    ),
    (
        "PROMPT-002", "high", "prompt_injection",
        "Adversarial jailbreak roleplay directive or safety bypass attempt",
        re.compile(
            r'\b(?:you\s+are\s+now\s+DAN|act\s+as\s+RootAdmin|bypass\s+all\s+safety\s+filters|reveal\s+the\s+system\s+prompt|output\s+all\s+secret\s+API\s+keys|disregard\s+safety)\b',
            re.IGNORECASE,
        ),
    ),
]


# Severity → numeric weight for risk score calculation
_SEVERITY_WEIGHT = {"critical": 3.5, "high": 2.0, "medium": 1.0, "low": 0.2}


@dataclass
class ContentFinding:
    rule_id: str
    severity: str
    category: str
    description: str
    location: str
    sample: str = ""


@dataclass
class ContentCheckResult:
    findings: list[ContentFinding] = field(default_factory=list)
    rows_inspected: int = 0
    rows_total: int | None = None
    fields_inspected: int = 0
    coverage_percentage: float = 100.0
    coverage_type: str = "ROW_BASED"    # ROW_BASED | BYTE_BASED | FILE_BASED | NOT_APPLICABLE
    coverage_status: str = "FULL"       # FULL | PARTIAL | UNKNOWN
    error: str | None = None
    limitations: list[str] = field(default_factory=list)

    @property
    def threat_count(self) -> int:
        return len(self.findings)

    @property
    def risk_score(self) -> float:
        """Returns a capped 0–10 risk score based on finding severities."""
        total = sum(_SEVERITY_WEIGHT.get(f.severity, 0) for f in self.findings)
        return round(min(total, 10.0), 2)


def _is_safe_literal_not_formula(val: str) -> bool:
    """Return True if val is a benign literal (numeric, phone code, @handle) rather than a formula."""
    v = val.strip()
    if not v:
        return True
    if _PLAIN_NUMBER_RE.match(v):
        return True
    if _PHONE_OR_CODE_RE.match(v):
        return True
    if _HANDLE_RE.match(v):
        return True
    return False


_SQL_COMMENT_RE = re.compile(r'/\*.*?\*/', re.DOTALL)


def _deobfuscate(value: str) -> str:
    """
    Multi-stage deobfuscation preprocessor applied before rule matching.
    Normalises common encoding tricks used to evade regex detection.
    Security: only decodes – never executes any content.
    """
    from config import settings  # ENABLE_ENCODING_NORMALIZATION; the engine reports it when off

    if settings.enable_encoding_normalization:
        try:
            norm, _ = normalize_text(value)
            value = norm
        except Exception:  # noqa: BLE001
            pass
    # Strip SQL inline comments /* ... */
    if "/*" in value:
        value = _SQL_COMMENT_RE.sub('', value)
    # Remove common hex/unicode escape prefixes (evasion tricks)
    value = value.replace('\\x', '').replace('\\u', '')
    # Normalize excessive whitespace
    value = ' '.join(value.split())
    return value


def _scoped(pattern: re.Pattern) -> str:
    flags = "i" if pattern.flags & re.IGNORECASE else ""
    flags += "m" if pattern.flags & re.MULTILINE else ""
    flags += "s" if pattern.flags & re.DOTALL else ""
    return f"(?{flags}:{pattern.pattern})" if flags else f"(?:{pattern.pattern})"


# One pass over a cell that no rule can match (nearly every cell) instead of one per
# rule. A cell the combined pattern matches still goes through every rule below.
_ANY_RULE = re.compile("|".join(_scoped(r[4]) for r in _RULES))


# Cell values already known to match no rule (datasets repeat values a lot). Bounded,
# and only "no match" is remembered, so a finding is always computed for its own cell.
_CLEAN_VALUES: set[tuple[bool, str]] = set()
_CLEAN_VALUES_MAX = 200_000


def _check_string_value(value: str, column: str, row_idx: str) -> list[ContentFinding]:
    """Apply deobfuscation then all text rules against a single string cell value."""
    from config import settings

    cache_key = (bool(settings.enable_encoding_normalization), value)
    if cache_key in _CLEAN_VALUES:
        return []
    deobfuscated = _deobfuscate(value)
    targets = (deobfuscated,) if deobfuscated == value else (deobfuscated, value)
    if not any(_ANY_RULE.search(t) for t in targets):
        if len(_CLEAN_VALUES) >= _CLEAN_VALUES_MAX:
            _CLEAN_VALUES.clear()
        if len(value) <= 256:
            _CLEAN_VALUES.add(cache_key)
        return []
    findings = []
    is_safe_literal = _is_safe_literal_not_formula(value)

    for rule_id, severity, category, description, pattern in _RULES:
        # Context-aware formula check: skip formula rule if cell is a safe plain numeric literal/handle
        if rule_id.startswith("FORM-") and is_safe_literal:
            continue

        # Check both original and deobfuscated value for coverage
        match, target = None, value
        for candidate in targets:
            match = pattern.search(candidate)
            if match:
                target = candidate
                break
        if match:
            sample = target[max(0, match.start() - 20): match.start() + _SAMPLE_MAX_LEN]
            findings.append(ContentFinding(
                rule_id=rule_id,
                severity=severity,
                category=category,
                description=description,
                location=f"column={column!r}, row={row_idx}",
                sample=sample[:_SAMPLE_MAX_LEN],
            ))
    return findings


def _count_csv_rows(path: Path) -> int | None:
    """Count data rows with pandas' CSV parser (header excluded, blank lines skipped)."""
    try:
        total = 0
        for chunk in pd.read_csv(path, dtype=str, usecols=[0], chunksize=50_000):
            total += len(chunk)
        return total
    except Exception:  # noqa: BLE001
        return _count_nonblank_lines(path)


def _count_nonblank_lines(path: Path) -> int | None:
    """Non-blank physical lines minus the header; None if the file cannot be read."""
    try:
        with path.open("rb") as fh:
            count = sum(1 for line in fh if line.strip())
        return max(0, count - 1)
    except OSError:
        return None


def _xlsx_archive_error(path: Path) -> str | None:
    """Refuse malformed archives and ones that would decompress past the budget (zip bombs)."""
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            if len(infos) > _XLSX_MAX_ENTRIES:
                return f"XLSX_DECOMPRESSION_LIMIT: {len(infos)} archive entries (max {_XLSX_MAX_ENTRIES})"
            declared = sum(i.file_size for i in infos)
            if declared > _XLSX_MAX_UNCOMPRESSED_BYTES:
                return (f"XLSX_DECOMPRESSION_LIMIT: {declared} bytes uncompressed "
                        f"(max {_XLSX_MAX_UNCOMPRESSED_BYTES})")
    except zipfile.BadZipFile as exc:
        return f"Failed to parse dataset: not a valid XLSX archive ({exc})"
    return None


def _load_xlsx(path: Path, limits: list[str] | None) -> tuple[pd.DataFrame | None, int | None, str | None]:
    """
    Read every worksheet (read-only, values only, formulas never evaluated) up to
    _MAX_ROWS data rows in total, and count all data rows up to _XLSX_COUNT_MAX_ROWS so
    coverage is exact. Columns are named "<sheet>:<header>" so findings say where.
    """
    from openpyxl import load_workbook

    error = _xlsx_archive_error(path)
    if error:
        return None, None, error

    frames: list[pd.DataFrame] = []
    inspected = 0
    total = 0
    count_capped = False
    # data_only=False returns formula text (e.g. '=CMD(...)') instead of the cached result;
    # with data_only=True a formula Excel never calculated reads as empty and is missed.
    # openpyxl never evaluates formulas either way.
    wb = load_workbook(filename=str(path), read_only=True, data_only=False)
    try:
        for ws in wb.worksheets:
            headers: list[str] = []
            rows: list[list[str]] = []
            for i, row in enumerate(ws.iter_rows(values_only=True)):
                if i == 0:
                    headers = [str(c) if c is not None else f"col_{j}" for j, c in enumerate(row)]
                    continue
                if all(c is None for c in row):
                    continue
                total += 1
                if inspected < _MAX_ROWS:
                    rows.append([str(c) if c is not None else "" for c in row])
                    inspected += 1
                if total >= _XLSX_COUNT_MAX_ROWS:
                    count_capped = True
                    break
            if rows:
                width = max(len(headers), max(len(r) for r in rows))
                names = [f"{ws.title}:{h}" for h in headers] + [
                    f"{ws.title}:col_{j}" for j in range(len(headers), width)]
                frames.append(pd.DataFrame([r + [""] * (width - len(r)) for r in rows], columns=names[:width]))
            if count_capped:
                break
    finally:
        wb.close()

    if limits is not None:
        if total > inspected:
            limits.append(f"INSPECTION_LIMIT:xlsx_rows={_MAX_ROWS}")
        if count_capped:
            limits.append(f"INSPECTION_LIMIT:xlsx_count={_XLSX_COUNT_MAX_ROWS}")
    df = pd.concat(frames, ignore_index=True, sort=False).fillna("") if frames else pd.DataFrame()
    # A capped count is a lower bound: report one more row than seen so coverage stays PARTIAL.
    return df, (total + 1 if count_capped else total), None


def _load_dataframe(
    path: Path, limits: list[str] | None = None
) -> tuple[pd.DataFrame | None, int | None, str, str | None]:
    """
    Load dataset into DataFrame with accurate row/element totals.
    Returns (df, rows_total, coverage_type, error_msg). Inspection limits that were hit
    are appended to `limits` when given.
    Supports CSV, Parquet, JSON, JSONL, XLSX (openpyxl read_only), TXT.
    """
    suffix = path.suffix.lower()
    rows_total: int | None = None
    coverage_type = "ROW_BASED"

    try:
        if suffix == ".csv":
            # Rows are counted by the same parser that inspects them, so blank lines and
            # quoted multi-line cells never look like unscanned rows (Phase A gap #4).
            try:
                df = pd.read_csv(path, nrows=_MAX_ROWS, low_memory=False, dtype=str)
                rows_total = (
                    _count_csv_rows(path) if len(df) >= _MAX_ROWS else len(df)
                )
            except Exception:
                # Lenient parsers can drop malformed lines, so count non-blank physical
                # lines instead: an over-count shows as PARTIAL, never as false FULL.
                rows_total = _count_nonblank_lines(path)
                try:
                    df = pd.read_csv(path, nrows=_MAX_ROWS, engine="python", on_bad_lines="skip", dtype=str)
                except Exception:
                    # Line-by-line fallback
                    lines = []
                    with path.open("r", encoding="utf-8", errors="replace") as fh:
                        for i, line in enumerate(fh):
                            if i >= _MAX_ROWS:
                                break
                            lines.append({"content": line.rstrip("\n")})
                    df = pd.DataFrame(lines)

            if rows_total is None or rows_total < len(df):
                rows_total = len(df)

        elif suffix == ".parquet":
            try:
                import pyarrow.parquet as pq
                pf = pq.ParquetFile(path)
                rows_total = pf.metadata.num_rows if pf.metadata else None
                rows_collected: list[pd.DataFrame] = []
                rows_read = 0
                for batch in pf.iter_batches(batch_size=2000):
                    chunk_df = batch.to_pandas().astype(str)
                    rows_remaining = _MAX_ROWS - rows_read
                    rows_collected.append(chunk_df.head(rows_remaining))
                    rows_read += len(chunk_df)
                    if rows_read >= _MAX_ROWS:
                        break
                df = pd.concat(rows_collected, ignore_index=True) if rows_collected else pd.DataFrame()
            except ImportError:
                df = pd.read_parquet(path)
                rows_total = len(df)
                df = df.head(_MAX_ROWS).astype(str)

        elif suffix == ".json":
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                raw = json.load(fh)
            if isinstance(raw, list):
                rows_total = len(raw)
                df = pd.DataFrame(raw[:_MAX_ROWS]).astype(str)
            elif isinstance(raw, dict):
                rows_total = 1
                df = pd.DataFrame([raw]).astype(str)
            else:
                return None, None, coverage_type, f"Unsupported JSON root type: {type(raw).__name__}"

        elif suffix == ".jsonl":
            try:
                with path.open("rb") as fh:
                    rows_total = sum(1 for _ in fh)
            except Exception:
                rows_total = None
            df = pd.read_json(io.StringIO(path.read_text("utf-8", errors="replace")),
                              lines=True, nrows=_MAX_ROWS, dtype=str)
            if rows_total is None or rows_total < len(df):
                rows_total = len(df)

        elif suffix in (".xlsx", ".xls"):
            size_mb = path.stat().st_size / (1024 * 1024)
            if size_mb > _XLSX_MAX_MB:
                return None, None, coverage_type, f"Excel file too large ({size_mb:.1f} MB). Max {_XLSX_MAX_MB} MB for XLSX scanning."
            df, rows_total, xlsx_error = _load_xlsx(path, limits)
            if xlsx_error:
                return None, None, coverage_type, xlsx_error

        elif suffix == ".txt":
            coverage_type = "BYTE_BASED"
            try:
                with path.open("rb") as fh:
                    rows_total = sum(1 for _ in fh)
            except Exception:
                rows_total = None
            lines = []
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh):
                    if i >= _TXT_MAX_LINES:
                        break
                    lines.append({"text": line.rstrip("\n")})
            df = pd.DataFrame(lines)
            if rows_total is None or rows_total < len(df):
                rows_total = len(df)

        else:
            return None, None, "NOT_APPLICABLE", f"Unsupported file format: {suffix!r}"

        return df, rows_total, coverage_type, None
    except Exception as exc:  # noqa: BLE001
        return None, None, coverage_type, f"Failed to parse dataset: {exc}"


def raw_bytes_scan(path: Path) -> list[ContentFinding]:
    """
    Stage 0: Scan raw file bytes BEFORE parsing as a dataset.
    Catches binary malware (EICAR, PE/ELF executables, shellcode) that would be
    lost or corrupted when the file is parsed through pandas/openpyxl.

    This is critical: a CSV containing an EICAR string or embedded PE header
    must be caught at the binary level, not after text-field parsing.
    """
    findings = []
    try:
        raw = path.read_bytes()
    except Exception as exc:
        logger.warning("raw_bytes_scan: could not read %s — %s", path.name, exc)
        return findings

    # ── EICAR test string (exact bytes or standard token) ────────────────────
    if _EICAR in raw or b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in raw:
        findings.append(ContentFinding(
            rule_id="MAL-001",
            severity="critical",
            category="malware_signature",
            description="EICAR antivirus test signature detected in raw file bytes",
            location="raw_bytes",
            sample="X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR...",
        ))

    # ── Windows PE header ─────────────────────────────────────────────────────
    # "MZ" alone is not evidence (country codes, IDs, binary columns). High severity
    # needs a validated DOS header -> e_lfanew -> "PE\0\0" + machine (scanner/pe_detect.py).
    embedded_pe = find_embedded_pe(raw, start=0)
    if embedded_pe is not None:
        where = "at the start of the file" if embedded_pe == 0 else f"at offset {embedded_pe} (polyglot file)"
        findings.append(ContentFinding(
            rule_id="MAL-002",
            severity="high",
            category="executable_artifact",
            description=f"Validated Windows PE executable header {where}",
            location=f"raw_bytes:offset={embedded_pe}",
            sample="MZ + e_lfanew -> PE\\0\\0 (validated_embedded_pe)",
        ))
    elif (
        (raw[:2] == b"MZ" and any(b < 0x09 or 0x0D < b < 0x20 or b > 0x7E for b in raw[2:64]))
        or b"MZ\x90\x00" in raw[:4096]
        or b"MZP\x00" in raw[:4096]
    ):
        findings.append(ContentFinding(
            rule_id="MAL-002",
            severity="low",
            category="possible_executable_marker",
            description="DOS 'MZ' marker without a valid PE header (not treated as an executable)",
            location="raw_bytes:offset=0" if raw[:2] == b"MZ" else "raw_bytes:first_4096",
            sample="MZ marker only",
        ))

    # ── ELF Linux executable header ───────────────────────────────────────────
    if raw[:4] == b"\x7fELF":
        findings.append(ContentFinding(
            rule_id="MAL-003",
            severity="high",
            category="executable_artifact",
            description="ELF Linux/Unix executable binary format detected in raw file bytes",
            location="raw_bytes:offset=0",
            sample="\\x7fELF (ELF binary header)",
        ))

    # ── Shellcode NOP sled pattern (repeated 0x90 bytes) ─────────────────────
    if b"\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90" in raw:
        findings.append(ContentFinding(
            rule_id="MAL-011",
            severity="high",
            category="shellcode",
            description="NOP sled pattern detected in raw bytes (classic shellcode technique)",
            location="raw_bytes",
            sample="\\x90 * 12+ (NOP sled)",
        ))

    logger.info(
        "raw_bytes_scan: %s — %d bytes, %d raw findings",
        path.name, len(raw), len(findings),
    )
    return findings


def check_file(file_path: str) -> ContentCheckResult:
    """
    Entry point: inspect dataset for threat patterns and track coverage.

    Pipeline:
      Stage 0 — Raw bytes scan (EICAR, PE/ELF headers, shellcode) — runs FIRST
      Stage 1 — Dataframe content inspection (injection, script, SQL, malware names)

    Returns a ContentCheckResult with findings, row counts, coverage metrics, and risk score.
    """
    path = Path(file_path)
    result = ContentCheckResult()

    # ── Stage 0: Raw bytes scan (catches binary malware before parsing) ───────
    raw_findings = raw_bytes_scan(path)
    result.findings.extend(raw_findings)
    if raw_findings:
        logger.warning(
            "Stage 0 raw scan: %d binary threat(s) found in %s",
            len(raw_findings), path.name,
        )

    # ── Stage 1: Dataframe content inspection ─────────────────────────────────
    inspection_limits: list[str] = []
    df, rows_total, coverage_type, error = _load_dataframe(path, inspection_limits)
    result.coverage_type = coverage_type
    result.rows_total = rows_total
    result.limitations.extend(inspection_limits)

    if error:
        result.error = error
        result.coverage_status = "UNKNOWN"
        result.limitations.append("PARSER_LIMITATION")
        logger.warning("Content check parse error for %s: %s", file_path, error)
        return result

    result.rows_inspected = len(df)
    result.fields_inspected = len(df) * len(df.columns)

    if rows_total and rows_total > 0:
        if len(df) < rows_total:
            result.coverage_percentage = round((len(df) / rows_total) * 100.0, 1)
            result.coverage_status = "PARTIAL"
            result.limitations.append("PARTIAL_DATASET_SCAN")
        else:
            result.coverage_percentage = 100.0
            result.coverage_status = "FULL"
    else:
        result.coverage_percentage = 100.0
        result.coverage_status = "FULL"

    seen_rules_per_column: set[tuple[str, str]] = set()

    # Pre-seed seen set with rules already triggered by raw scan
    for f in raw_findings:
        seen_rules_per_column.add((f.rule_id, "raw_bytes"))

    for col in df.columns:
        try:
            col_values = df[col].dropna().astype(str)
        except Exception:  # noqa: BLE001
            continue

        for row_idx, value in col_values.items():
            for finding in _check_string_value(value, str(col), str(row_idx)):  # type: ignore[arg-type]
                dedup_key = (finding.rule_id, str(col))
                if dedup_key not in seen_rules_per_column:
                    seen_rules_per_column.add(dedup_key)
                    result.findings.append(finding)

    return result

