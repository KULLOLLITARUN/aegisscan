"""CWE tags: parsed from what each tool reports, never guessed, and kept through merging."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from scanner.intelligence.deduplicator import deduplicate
from scanner.models.cwe import MAX_CWES, parse_cwe
from scanner.models.finding import Finding, Severity
from scanner.reporting.html_report import _finding_row
from scanner.reporting.sarif_report import _extract_rules, _result_from_finding
from scanner.static_analysis import bandit_runner, gitleaks_runner, semgrep_runner

RULES = Path(__file__).resolve().parent.parent / "scanner" / "static_analysis" / "rules"


@pytest.mark.parametrize("value, expected", [
    (78, ["CWE-78"]),
    ("78", ["CWE-78"]),
    ("CWE-89: Improper Neutralization of Special Elements", ["CWE-89"]),
    (["CWE-78", "cwe_88", "CWE-78"], ["CWE-78", "CWE-88"]),
    ({"id": 22, "link": "https://cwe.mitre.org/data/definitions/22.html"}, ["CWE-22"]),
    ([], []), (None, []), (0, []), (True, []), ("not a weakness", []), ({"link": "x"}, []),
])
def test_parse_cwe_accepts_what_tools_report(value, expected):
    assert parse_cwe(value) == expected


def test_parse_cwe_caps_the_list():
    assert len(parse_cwe(list(range(1, 50)))) == MAX_CWES


def test_bandit_reads_issue_cwe():
    item = {"filename": "a.py", "test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
            "issue_severity": "HIGH", "issue_confidence": "HIGH", "issue_cwe": {"id": 78, "link": "x"},
            "line_number": 3, "code": "x", "issue_text": "t"}
    assert bandit_runner._normalize(item, Path(".")).cwe == ["CWE-78"]
    item.pop("issue_cwe")
    assert bandit_runner._normalize(item, Path(".")).cwe == []


def test_semgrep_reads_rule_metadata_string_or_list():
    base = {"path": "a.py", "check_id": "r", "start": {"line": 1}, "end": {"line": 1},
            "extra": {"message": "m", "severity": "ERROR", "lines": "x"}}
    for cwe in ("CWE-89: SQL Injection", ["CWE-89: SQL Injection", "CWE-564"]):
        item = {**base, "extra": {**base["extra"], "metadata": {"cwe": cwe}}}
        assert semgrep_runner._normalize(item).cwe[0] == "CWE-89"
    assert semgrep_runner._normalize(base).cwe == []


def test_gitleaks_findings_are_hardcoded_credentials():
    item = {"File": "a.py", "Description": "Key", "StartLine": 1, "Secret": "s", "Match": "k = s", "RuleID": "r"}
    assert gitleaks_runner._normalize(item).cwe == ["CWE-798"]


def test_every_custom_rule_names_a_cwe():
    text = "".join(p.read_text(encoding="utf-8") for p in RULES.glob("*.yml"))
    rules = text.count("  - id: aegis-")
    assert rules > 0
    assert len(re.findall(r'metadata: \{[^}]*cwe: "CWE-\d+"\}', text)) == rules


def _f(source: str, line: int = 5, cwe: list[str] | None = None, severity: Severity = Severity.HIGH) -> Finding:
    return Finding(file_path=Path("a.py"), issue_type="SQL injection", category="injection", severity=severity,
                   confidence=0.8, line_start=line, line_end=line, evidence="q", explanation="e",
                   rule_source=source, cwe=cwe or [])


def test_merging_keeps_a_cwe_from_the_finding_that_lost():
    merged, _ = deduplicate([_f("semgrep", cwe=["CWE-89"]), _f("llm", severity=Severity.HIGH)])
    assert len(merged) == 1 and merged[0].cwe == ["CWE-89"]


def test_sarif_and_html_carry_the_tag():
    f = _f("semgrep", cwe=["CWE-89", "CWE-564"])
    assert _result_from_finding(f, Path("."))["properties"]["cwe"] == ["CWE-89", "CWE-564"]
    tags = _extract_rules([f])[0]["properties"]["tags"]
    assert tags == ["external/cwe/cwe-89", "external/cwe/cwe-564"]
    assert "definitions/89.html" in _finding_row(f, 0)
    plain = _f("llm")
    assert "tags" not in _extract_rules([plain])[0]["properties"]
    assert "cwe" not in _result_from_finding(plain, Path("."))["properties"]


# ------------------------------------------------------------------ OWASP Top 10:2021 (derived from CWE)
from scanner.models.owasp import _CWES, owasp_for  # noqa: E402


@pytest.mark.parametrize("cwes, category, expected", [
    (["CWE-89"], "injection", ["A03:2021 Injection"]),
    (["CWE-22"], "injection", ["A01:2021 Broken Access Control"]),
    (["CWE-798"], "secrets", ["A07:2021 Identification and Authentication Failures"]),
    (["CWE-327", "CWE-916"], "crypto", ["A02:2021 Cryptographic Failures"]),
    (["CWE-78", "CWE-22"], "injection", ["A03:2021 Injection", "A01:2021 Broken Access Control"]),
    ([], "dependencies", ["A06:2021 Vulnerable and Outdated Components"]),
    ([], "injection", []),                       # no CWE, no tag: nothing is guessed
    (["CWE-99999"], "other", []),                # a CWE outside the table gets none
    (["not-a-cwe"], "other", []),
])
def test_owasp_is_derived_from_the_cwe(cwes, category, expected):
    assert owasp_for(cwes, category) == expected


def test_every_cwe_belongs_to_one_owasp_category():
    ids = [n for group in _CWES.values() for n in group]
    assert len(ids) == len(set(ids))


def test_every_cwe_the_custom_rules_use_has_an_owasp_category_or_is_known_to_have_none():
    text = "".join(p.read_text(encoding="utf-8") for p in RULES.glob("*.yml"))
    used = {int(n) for n in re.findall(r'cwe: "CWE-(\d+)"', text)}
    # 621 and 943 are not on OWASP's 2021 lists, so they stay untagged rather than guessed.
    known_unmapped = {621, 943}
    assert {n for n in used if not owasp_for([f"CWE-{n}"])} == known_unmapped


def test_finding_exposes_owasp_in_json_and_survives_a_round_trip():
    f = _f("semgrep", cwe=["CWE-89"])
    dumped = f.model_dump(mode="json")
    assert dumped["owasp"] == ["A03:2021 Injection"]
    assert Finding.model_validate(dumped).owasp == ["A03:2021 Injection"]
    assert _f("llm").owasp == []


def test_owasp_reaches_sarif_and_html():
    f = _f("semgrep", cwe=["CWE-89"])
    assert _result_from_finding(f, Path("."))["properties"]["owasp"] == ["A03:2021 Injection"]
    assert "A03:2021 Injection" in _finding_row(f, 0)
