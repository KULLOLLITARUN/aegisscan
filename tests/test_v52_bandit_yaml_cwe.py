"""Bandit's B506 (yaml.load without a safe loader) is reported as CWE-502, not Bandit's CWE-20."""
from pathlib import Path

from scanner.intelligence.deduplicator import deduplicate
from scanner.models.finding import Finding, Severity
from scanner.static_analysis import bandit_runner


def _item(test_id: str, cwe_id: int) -> dict:
    return {
        "filename": "a.py", "test_id": test_id, "test_name": "yaml_load", "line_number": 4,
        "issue_severity": "MEDIUM", "issue_confidence": "HIGH", "code": "4 yaml.load(s)",
        "issue_text": "Use of unsafe yaml load.", "issue_cwe": {"id": cwe_id},
    }


def test_b506_is_reported_as_cwe_502_only():
    f = bandit_runner._normalize(_item("B506", 20), Path("."))
    assert f.cwe == ["CWE-502"]


def test_b506_override_ignores_case_of_the_test_id():
    f = bandit_runner._normalize(_item("b506", 20), Path("."))
    assert f.cwe == ["CWE-502"]


def test_other_checks_keep_the_cwe_bandit_reports():
    assert bandit_runner._normalize(_item("B602", 78), Path(".")).cwe == ["CWE-78"]
    assert bandit_runner._normalize(_item("B301", 502), Path(".")).cwe == ["CWE-502"]


def test_b506_is_filed_as_deserialization_like_semgreps_yaml_load():
    assert bandit_runner._infer_category("B506") == "deserialization"
    assert bandit_runner._infer_category("b506") == "deserialization"
    assert bandit_runner._normalize(_item("B506", 20), Path(".")).category == "deserialization"


def test_other_b5_checks_keep_their_family_category():
    assert bandit_runner._infer_category("B501") == "best_practices"


def test_b506_and_a_semgrep_yaml_load_report_on_one_line_merge_into_one_finding():
    bandit = bandit_runner._normalize(_item("B506", 20), Path("a.py"))
    semgrep = Finding(file_path=bandit.file_path, issue_type="yaml load", category="deserialization",
                      severity=Severity.HIGH, confidence=0.8, line_start=4, line_end=4, evidence="yaml.load(s)",
                      explanation="unsafe yaml", rule_source="semgrep", cwe=["CWE-502"])
    kept, _ = deduplicate([bandit, semgrep])
    assert len(kept) == 1
    assert kept[0].cwe == ["CWE-502"]


def test_b506_is_still_an_audit_note():
    f = bandit_runner._normalize(_item("B506", 20), Path("."))
    assert f.audit
