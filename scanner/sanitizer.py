"""
Aegis Node — Dataset Sanitizer & Remediation Engine.
Applies format-aware, deterministic, non-destructive threat remediation to CSV & JSON datasets.

Security Principles Enforced:
  1. Original Immutability: The original file is never overwritten.
  2. Format-Aware Parsing: Operates on parsed pandas/json data structures in memory.
  3. No Execution Guarantee: Zero eval(), exec(), or SQL evaluation.
  4. Formula Neutralization: Spreadsheet trigger chars (=, +, -, @, |, DDE) are prefixed with a single quote (').
  5. Script Tag & Payload Neutralization: Dangerous executable markup is converted to inert text.
  6. Severity-Based SQL Redaction: HIGH/CRITICAL SQL threats replace the ENTIRE field value with [REMOVED].
  7. Auditable Transformations: Every change is logged with rule_id, category, location, and action taken.
"""

import io
import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

logger = logging.getLogger(__name__)

# Maximum rows remediated per dataset: the scanner's inspection limit (SCAN_MAX_ROWS,
# default 100k). A larger file is refused with a clear error; it is never cut down to the
# first N rows, which used to return a smaller "sanitized" file without saying so.
def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, "") or default)
    except ValueError:
        return default
    return value if value > 0 else default


_MAX_ROWS = _env_int("SCAN_MAX_ROWS", 100_000)


class _TooManyRows(Exception):
    pass


def _check_rows(count: int) -> None:
    if count > _MAX_ROWS:
        raise _TooManyRows(
            f"Dataset has more than {_MAX_ROWS:,} rows; remediation is limited to {_MAX_ROWS:,} "
            "rows so that no row is silently dropped"
        )


@dataclass
class RemediationAction:
    rule_id: str
    category: str
    location: str
    action_taken: str
    sample_after: str = ""


@dataclass
class SanitizerResult:
    sanitized_bytes: bytes = b""
    changes_count: int = 0
    actions: list[RemediationAction] = field(default_factory=list)
    error: str | None = None
    too_large: bool = False   # more rows than _MAX_ROWS: refused, nothing written


# Context-aware formula helpers
_PLAIN_NUMBER_RE = re.compile(r'^\s*[+\-]?\d+(\.\d+)?([eE][+\-]?\d+)?\s*$')
_PHONE_OR_CODE_RE = re.compile(r'^\s*\+\d{1,4}[-\s\(\)\d]{4,20}\s*$')
_HANDLE_RE = re.compile(r'^\s*@[A-Za-z0-9_.-]{1,64}\s*$')
_FORMULA_SYNTAX_RE = re.compile(
    r'^\s*(=|[+\-@|]\s*([A-Za-z_][A-Za-z0-9_.]*\s*\(|[A-Za-z_][A-Za-z0-9_]*!|cmd\s*\||powershell\s*\||dde\s*\(|[\"\'\(]))',
    re.IGNORECASE,
)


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


# ─── Transformation functions per category ───────────────────────────────────

def _remediate_formula_cell(val: str) -> tuple[str, bool, str]:
    """
    Neutralize CSV Formula Injection.
    Prepends a single quote (') and neutralizes executable keywords (DDE, cmd, powershell, HYPERLINK).
    Preserves safe numeric literals (-10.5, +91) and usernames (@alice).
    """
    if _is_safe_literal_not_formula(val):
        return val, False, ""

    new_val = val
    # Check DDE/cmd patterns first (FORM-002 critical)
    if re.search(r'DDE\s*\(|cmd\s*\||powershell\s*\|', new_val, re.IGNORECASE):
        new_val = re.sub(r'DDE\s*\(', '[dde_neutralized](', new_val, flags=re.IGNORECASE)
        new_val = re.sub(r'cmd\s*\|', '[cmd_neutralized]|', new_val, flags=re.IGNORECASE)
        new_val = re.sub(r'powershell\s*\|', '[powershell_neutralized]|', new_val, flags=re.IGNORECASE)
        if not new_val.startswith("'"):
            new_val = "'" + new_val
        return new_val, True, "FORM-002"

    if re.search(r'HYPERLINK\s*\(', new_val, re.IGNORECASE):
        new_val = re.sub(r'HYPERLINK\s*\(', '[hyperlink_neutralized](', new_val, flags=re.IGNORECASE)
        if not new_val.startswith("'"):
            new_val = "'" + new_val
        return new_val, True, "FORM-003"

    # Context-aware formula trigger check (FORM-001)
    if _FORMULA_SYNTAX_RE.match(new_val) or (new_val.strip().startswith(('+', '-', '@', '|')) and any(c in new_val for c in '|(;!')):
        new_val = "'" + new_val
        return new_val, True, "FORM-001"

    if new_val.strip().startswith('='):
        new_val = "'" + new_val
        return new_val, True, "FORM-001"

    return val, False, ""


def _remediate_script_cell(val: str) -> tuple[str, bool, str]:
    """
    Neutralize Script / HTML Injection.
    Converts <script> to [script_removed], javascript: to [js_removed]:, eval()/exec() to [eval_removed].
    """
    changed = False
    rule_id = ""
    new_val = val

    if re.search(r'<\s*script[\s>]', new_val, re.IGNORECASE):
        new_val = re.sub(r'<\s*script[^>]*>', '[script_removed]', new_val, flags=re.IGNORECASE)
        new_val = re.sub(r'</\s*script\s*>', '[/script_removed]', new_val, flags=re.IGNORECASE)
        changed = True
        rule_id = "SCRP-001"

    if re.search(r'javascript\s*:', new_val, re.IGNORECASE):
        new_val = re.sub(r'javascript\s*:', '[js_removed]:', new_val, flags=re.IGNORECASE)
        changed = True
        if not rule_id:
            rule_id = "SCRP-002"

    if re.search(r'\beval\s*\(|\bexec\s*\(', new_val, re.IGNORECASE):
        new_val = re.sub(r'\beval\s*\(', '[eval_removed](', new_val, flags=re.IGNORECASE)
        new_val = re.sub(r'\bexec\s*\(', '[exec_removed](', new_val, flags=re.IGNORECASE)
        changed = True
        if not rule_id:
            rule_id = "SCRP-003"

    return new_val, changed, rule_id


# SQL injection severity thresholds:
# HIGH/CRITICAL: the field is completely wiped to [REMOVED] (zero residual risk)
# MEDIUM/LOW:    keywords are redacted inline
_SQL_HIGH_SEVERITY_RULES = {"SQLI-001", "SQLI-002"}  # both are high-severity by design


def _remediate_sql_cell(
    val: str,
    force_full_remove: bool = False,
) -> tuple[str, bool, str]:
    """
    Neutralize SQL-like injection strings in text fields without SQL execution.
    If force_full_remove=True (HIGH/CRITICAL severity), the entire field value is replaced with [REMOVED].
    """
    changed = False
    rule_id = ""
    new_val = val

    has_or_injection = bool(re.search(r"'\s*OR\s*'1'\s*=\s*'1|--\s|;\s*DROP\s+TABLE", new_val, re.IGNORECASE))
    has_union = bool(re.search(r"UNION\s+(ALL\s+)?SELECT", new_val, re.IGNORECASE))

    if has_or_injection:
        rule_id = "SQLI-001"
        changed = True
    if has_union:
        if not rule_id:
            rule_id = "SQLI-002"
        changed = True

    if not changed:
        return new_val, False, ""

    if force_full_remove or rule_id in _SQL_HIGH_SEVERITY_RULES:
        # Complete field removal for HIGH/CRITICAL severity — zero remnant risk
        return "[REMOVED]", True, rule_id

    # Medium/LOW severity: inline keyword redaction only
    if has_or_injection:
        new_val = re.sub(r"'\s*OR\s*'1'\s*=\s*'1", "[sql_payload_neutralized]", new_val, flags=re.IGNORECASE)
        new_val = re.sub(r";\s*DROP\s+TABLE", "; [drop_table_neutralized]", new_val, flags=re.IGNORECASE)
    if has_union:
        new_val = re.sub(r"UNION\s+(ALL\s+)?SELECT", "[union_select_neutralized]", new_val, flags=re.IGNORECASE)
    return new_val, True, rule_id


# Malware signature patterns for cell-level neutralization (EICAR, offensive malware tools, etc.)
# Research text metadata mentioning family names (MAL-009) is preserved and NOT wiped.
_EICAR_STR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
_MALWARE_PATTERNS = [
    (re.compile(r"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}|EICAR-STANDARD-ANTIVIRUS-TEST-FILE", re.IGNORECASE), "MAL-001"),
    (re.compile(r"\b(mimikatz|sekurlsa|kerberos::|lsadump)\b", re.IGNORECASE), "MAL-004"),
    (re.compile(r"\b(cobalt\s*strike|beacon\.dll|beacon\.exe)\b", re.IGNORECASE), "MAL-005"),
    (re.compile(r"\b(metasploit|meterpreter|reverse_tcp)\b", re.IGNORECASE), "MAL-006"),
    (re.compile(r"\b(Invoke-Mimikatz|Invoke-ReflectivePEInjection)\b", re.IGNORECASE), "MAL-005"),
]


def _remediate_malware_cell(val: str) -> tuple[str, bool, str]:
    """
    Neutralize active malware signatures/strings (EICAR, offensive malware tool invocations).
    Replaces actual malicious artifacts with [REMOVED].
    Preserves legitimate cybersecurity research text (MAL-009).
    """
    for pattern, rule_id in _MALWARE_PATTERNS:
        if pattern.search(val):
            return "[REMOVED]", True, rule_id
    return val, False, ""


def _remediate_binary_cell(val: str) -> tuple[str, bool, str]:
    """Strip null bytes (\\x00) from string fields."""
    if '\x00' in val:
        new_val = val.replace('\x00', '')
        return new_val, True, "BIN-001"
    return val, False, ""


def _format_sample_after(val: str, is_redacted: bool = False) -> str:
    """Format sample_after with max 50 chars and redaction support (A-012)."""
    if is_redacted or val == "[REMOVED]":
        return "[REMOVED]"
    return val[:50]


def _sanitize_cell_value(val: str, col_name: str, row_idx: str) -> tuple[str, list[RemediationAction]]:
    """Apply all category transformations sequentially to a single cell string."""
    actions = []
    current = val

    # 0. Malware signatures & EICAR test string removal (CRITICAL -> full field removal)
    current, c0, r0 = _remediate_malware_cell(current)
    if c0:
        actions.append(RemediationAction(
            rule_id=r0, category="malware_signature", location=f"col='{col_name}', row={row_idx}",
            action_taken="Completely removed malware signature from field (severity=critical)",
            sample_after="[REMOVED]",
        ))
        return current, actions

    # 1. Null byte removal
    current, c1, r1 = _remediate_binary_cell(current)
    if c1:
        actions.append(RemediationAction(
            rule_id=r1, category="binary_anomaly", location=f"col='{col_name}', row={row_idx}",
            action_taken="Stripped null byte (\\x00) control characters",
            sample_after=_format_sample_after(current),
        ))

    # 2. Formula injection neutralization
    current, c2, r2 = _remediate_formula_cell(current)
    if c2:
        actions.append(RemediationAction(
            rule_id=r2, category="formula_injection", location=f"col='{col_name}', row={row_idx}",
            action_taken="Prefixed formula trigger with single quote (') to prevent execution",
            sample_after=_format_sample_after(current),
        ))

    # 3. Script / HTML injection neutralization
    current, c3, r3 = _remediate_script_cell(current)
    if c3:
        actions.append(RemediationAction(
            rule_id=r3, category="script_injection", location=f"col='{col_name}', row={row_idx}",
            action_taken="Replaced executable script markup with inert text tag",
            sample_after=_format_sample_after(current),
        ))

    # 4. SQL injection string neutralization (HIGH/CRITICAL → full field removal)
    # Since both SQLI rules are treated as high-severity, use full removal by default
    current, c4, r4 = _remediate_sql_cell(current, force_full_remove=True)
    if c4:
        action_desc = (
            "Completely removed field value (severity=high — zero residual SQL payload risk)"
            if current == "[REMOVED]"
            else "Neutralized SQL injection payload string"
        )
        actions.append(RemediationAction(
            rule_id=r4, category="sql_injection", location=f"col='{col_name}', row={row_idx}",
            action_taken=action_desc,
            sample_after=_format_sample_after(current, is_redacted=(current == "[REMOVED]")),
        ))

    return current, actions


def sanitize_dataframe(df: pd.DataFrame) -> tuple[pd.DataFrame, int, list[RemediationAction]]:
    """Sanitize all string columns in a DataFrame."""
    df_clean = df.copy()
    total_changes = 0
    all_actions = []

    for col in df_clean.columns:
        col_name = str(col)
        # Process non-null string series
        col_series = df_clean[col].dropna().astype(str)

        for row_idx, val in col_series.items():
            new_val, actions = _sanitize_cell_value(val, col_name, str(row_idx))
            if actions:
                df_clean.at[row_idx, col] = new_val
                total_changes += len(actions)
                all_actions.extend(actions)

    return df_clean, total_changes, all_actions


def sanitize_file(file_path: str, file_format: str) -> SanitizerResult:
    """
    Main entry point: Read file, sanitize string columns, export sanitized bytes.
    Supports CSV and JSON formats.
    Does NOT overwrite original file.
    """
    path = Path(file_path)
    result = SanitizerResult()

    if not path.exists():
        result.error = f"Original file not found: {file_path}"
        return result

    fmt = file_format.lower()
    ext = path.suffix.lower()

    try:
        if fmt == "csv" or ext == ".csv":
            try:
                df = pd.read_csv(path, nrows=_MAX_ROWS + 1, low_memory=False, dtype=str)
            except Exception:
                try:
                    df = pd.read_csv(path, nrows=_MAX_ROWS + 1, engine="python", on_bad_lines="skip", dtype=str)
                except Exception:
                    lines = []
                    with path.open("r", encoding="utf-8", errors="replace") as fh:
                        for i, line in enumerate(fh):
                            if i > _MAX_ROWS:
                                break
                            lines.append({"content": line.rstrip("\n")})
                    df = pd.DataFrame(lines)
            _check_rows(len(df))
            df_clean, total_changes, actions = sanitize_dataframe(df)

            out_buffer = io.StringIO()
            df_clean.to_csv(out_buffer, index=False)
            result.sanitized_bytes = out_buffer.getvalue().encode("utf-8")
            result.changes_count = total_changes
            result.actions = actions

        elif fmt == "jsonl" or ext == ".jsonl":
            # One JSON object per line. json.load() on the whole file fails with
            # "Extra data: line 2 column 1", so JSONL is read and written line by line.
            records_in = []
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for line_no, line in enumerate(fh, start=1):
                    if not line.strip():
                        continue
                    _check_rows(len(records_in) + 1)
                    obj = json.loads(line)
                    if not isinstance(obj, dict):
                        result.error = (f"Unsupported JSONL structure on line {line_no}: "
                                        f"{type(obj).__name__} (expected an object)")
                        return result
                    records_in.append(obj)
            if records_in:
                df = pd.DataFrame(records_in).astype(str)
                df_clean, total_changes, actions = sanitize_dataframe(df)
                records = df_clean.to_dict(orient="records")
            else:
                records, total_changes, actions = [], 0, []
            result.sanitized_bytes = "".join(json.dumps(r) + "\n" for r in records).encode("utf-8")
            result.changes_count = total_changes
            result.actions = actions

        elif fmt == "json" or ext == ".json":
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                raw_data = json.load(fh)

            if isinstance(raw_data, list):
                _check_rows(len(raw_data))
                df = pd.DataFrame(raw_data).astype(str)
                df_clean, total_changes, actions = sanitize_dataframe(df)
                records = df_clean.to_dict(orient="records")
                result.sanitized_bytes = json.dumps(records, indent=2).encode("utf-8")
            elif isinstance(raw_data, dict):
                df = pd.DataFrame([raw_data]).astype(str)
                df_clean, total_changes, actions = sanitize_dataframe(df)
                rec = df_clean.to_dict(orient="records")[0]
                result.sanitized_bytes = json.dumps(rec, indent=2).encode("utf-8")
            else:
                result.error = f"Unsupported JSON structure: {type(raw_data).__name__}"
                return result

            result.changes_count = total_changes
            result.actions = actions

        elif fmt == "parquet" or ext == ".parquet":
            import pyarrow.parquet as pq

            _check_rows(pq.ParquetFile(path).metadata.num_rows)
            df = pd.read_parquet(path).astype(str)
            df_clean, total_changes, actions = sanitize_dataframe(df)

            out_buffer = io.BytesIO()
            df_clean.to_parquet(out_buffer, index=False)
            result.sanitized_bytes = out_buffer.getvalue()
            result.changes_count = total_changes
            result.actions = actions

        elif fmt == "xlsx" or ext == ".xlsx":
            df = pd.read_excel(path, nrows=_MAX_ROWS + 1, dtype=str)
            _check_rows(len(df))
            df_clean, total_changes, actions = sanitize_dataframe(df)

            out_buffer = io.BytesIO()
            df_clean.to_excel(out_buffer, index=False)
            result.sanitized_bytes = out_buffer.getvalue()
            result.changes_count = total_changes
            result.actions = actions

        elif fmt == "txt" or ext == ".txt":
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                lines = [line.rstrip("\r\n") for line in fh]

            sanitized_lines = []
            total_changes = 0
            actions = []
            _check_rows(len(lines))
            for idx, line in enumerate(lines):
                clean_line, line_actions = _sanitize_cell_value(line, "line", str(idx + 1))
                sanitized_lines.append(clean_line)
                if line_actions:
                    total_changes += len(line_actions)
                    actions.extend(line_actions)

            result.sanitized_bytes = "\n".join(sanitized_lines).encode("utf-8")
            result.changes_count = total_changes
            result.actions = actions

        else:
            result.error = f"Unsupported file format for remediation: {file_format!r}"

    except _TooManyRows as exc:
        result.error = str(exc)
        result.too_large = True
    except Exception as exc:  # noqa: BLE001
        logger.error("Sanitization error for %s: %s", file_path, exc)
        result.error = f"Failed to sanitize file: {exc}"

    return result
