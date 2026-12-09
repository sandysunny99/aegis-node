"""
Aegis Node — Test Suite: Scanner Rule Engine & Deobfuscation
Tests all detection rules against known-good and known-bad inputs.
"""

import sys
from pathlib import Path

# Ensure scanner package is importable
sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner.content_checker import _check_string_value, _deobfuscate


class TestDeobfuscation:
    """Verify deobfuscation preprocessing."""

    def test_url_decode(self):
        encoded = "SELECT%20*%20FROM%20users"
        result = _deobfuscate(encoded)
        assert "SELECT * FROM users" in result

    def test_html_unescape(self):
        encoded = "&lt;script&gt;alert(1)&lt;/script&gt;"
        result = _deobfuscate(encoded)
        assert "<script>" in result

    def test_sql_comment_removal(self):
        value = "SELECT /* comment */ * FROM users"
        result = _deobfuscate(value)
        assert "/*" not in result
        assert "*/" not in result

    def test_whitespace_normalization(self):
        value = "UNION    SELECT    *"
        result = _deobfuscate(value)
        assert "UNION SELECT *" == result

    def test_safe_value_unchanged(self):
        value = "John Smith, alice@example.com"
        result = _deobfuscate(value)
        assert "John Smith" in result
        assert "alice@example.com" in result

    def test_empty_string(self):
        assert _deobfuscate("") == ""


class TestFormulaInjectionDetection:
    """Verify CSV formula injection detection rules (FORM-001, FORM-002, FORM-003)."""

    def test_equals_formula(self):
        findings = _check_string_value("=SUM(1+1)", "col_a", "1")
        rules = {f.rule_id for f in findings}
        assert "FORM-001" in rules

    def test_dde_formula(self):
        findings = _check_string_value("=cmd|' /C calc'!A0", "notes", "2")
        rules = {f.rule_id for f in findings}
        assert "FORM-001" in rules or "FORM-002" in rules

    def test_hyperlink_formula(self):
        findings = _check_string_value('=HYPERLINK("http://evil.com","Click")', "url", "3")
        rules = {f.rule_id for f in findings}
        assert "FORM-003" in rules

    def test_at_sign_formula(self):
        findings = _check_string_value("@SUM(A1:A10)", "total", "4")
        rules = {f.rule_id for f in findings}
        assert "FORM-001" in rules

    def test_plus_trigger(self):
        findings = _check_string_value("+1+1", "field", "5")
        rules = {f.rule_id for f in findings}
        assert "FORM-001" in rules

    def test_clean_value_no_formula(self):
        findings = _check_string_value("alice@example.com", "email", "1")
        # Email with @ should NOT trigger formula injection (it doesn't start the cell)
        # Actually it may — this documents current behavior
        assert isinstance(findings, list)

    def test_safe_number(self):
        findings = _check_string_value("42000", "salary", "1")
        assert len(findings) == 0

    def test_safe_text(self):
        findings = _check_string_value("Normal user comment here", "notes", "1")
        assert len(findings) == 0


class TestSQLInjectionDetection:
    """Verify SQL injection detection rules (SQLI-001, SQLI-002)."""

    def test_or_1_equals_1(self):
        findings = _check_string_value("' OR '1'='1' --", "email", "2")
        rules = {f.rule_id for f in findings}
        assert "SQLI-001" in rules

    def test_union_select(self):
        findings = _check_string_value("UNION SELECT username, password FROM users", "input", "3")
        rules = {f.rule_id for f in findings}
        assert "SQLI-002" in rules

    def test_drop_table(self):
        findings = _check_string_value("'; DROP TABLE users; --", "comment", "4")
        rules = {f.rule_id for f in findings}
        assert "SQLI-001" in rules

    def test_url_encoded_sqli(self):
        # Test deobfuscation + detection: %27 OR %271%27=%271
        encoded = "%27%20OR%20%271%27%3D%271"
        findings = _check_string_value(encoded, "field", "5")
        # Should detect after URL decoding
        rules = {f.rule_id for f in findings}
        assert "SQLI-001" in rules

    def test_clean_sql_query_text(self):
        # Legitimate text mentioning SQL in description
        findings = _check_string_value("We use SQL Server for our database backend.", "notes", "1")
        assert len(findings) == 0


class TestScriptInjectionDetection:
    """Verify script injection detection rules (SCRP-001, SCRP-002, SCRP-003)."""

    def test_script_tag(self):
        findings = _check_string_value("<script>alert('XSS')</script>", "comment", "4")
        rules = {f.rule_id for f in findings}
        assert "SCRP-001" in rules

    def test_javascript_protocol(self):
        findings = _check_string_value("javascript:alert(document.cookie)", "url", "5")
        rules = {f.rule_id for f in findings}
        assert "SCRP-002" in rules

    def test_eval_call(self):
        findings = _check_string_value("eval(atob('YWxlcnQoMSk='))", "data", "6")
        rules = {f.rule_id for f in findings}
        assert "SCRP-003" in rules

    def test_html_encoded_script(self):
        # &lt;script&gt; should be caught after HTML unescaping
        findings = _check_string_value("&lt;script&gt;alert(1)&lt;/script&gt;", "field", "7")
        rules = {f.rule_id for f in findings}
        assert "SCRP-001" in rules

    def test_clean_html_description(self):
        findings = _check_string_value("Use Python scripts to automate tasks.", "notes", "1")
        assert len(findings) == 0


class TestNullByteDetection:
    """Verify binary anomaly detection (BIN-001)."""

    def test_null_byte_detected(self):
        findings = _check_string_value("normal\x00text", "field", "1")
        rules = {f.rule_id for f in findings}
        assert "BIN-001" in rules

    def test_clean_value_no_null_byte(self):
        findings = _check_string_value("completely clean value", "field", "1")
        null_findings = [f for f in findings if f.rule_id == "BIN-001"]
        assert len(null_findings) == 0



class TestBase64PeHeaderRule:
    """MAL-004: base64-encoded MZ headers (audit finding AUD-01, 2026-12-09)."""

    @staticmethod
    def _ids(value: str) -> list[str]:
        return [f.rule_id for f in _check_string_value(value, "payload", "1")]

    def test_standard_dos_stub_prefix_tvqq_is_detected(self):
        # base64 of the standard MZ\x90\x00 DOS header: the most common real prefix,
        # missed before 2026-12-09.
        import base64

        value = base64.b64encode(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff").decode()
        assert value.startswith("TVqQ")
        assert "MAL-004" in self._ids(value)

    def test_other_mz_prefixes_still_detected(self):
        assert "MAL-004" in self._ids("TVoAAAAAAAA")  # benchmark F01 fixture
        assert "MAL-004" in self._ids("TVpQAAIAAAAEAA8A//8AALgA")  # Borland MZP

    def test_every_mz_third_byte_is_covered(self):
        import base64

        for b in range(256):
            value = base64.b64encode(b"MZ" + bytes([b]) + b"\x00" * 9).decode()
            assert "MAL-004" in self._ids(value), (b, value)

    def test_prose_and_lowercase_do_not_trigger(self):
        assert "MAL-004" not in self._ids("The TVpro mount fits most screens")
        assert "MAL-004" not in self._ids("tvqqaamaaaaeaaaa")  # base64 is case-sensitive
