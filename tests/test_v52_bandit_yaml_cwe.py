"""Bandit's B506 (yaml.load without a safe loader) is reported as CWE-502, not Bandit's CWE-20."""
from pathlib import Path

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


def test_b506_is_still_an_audit_note():
    f = bandit_runner._normalize(_item("B506", 20), Path("."))
    assert f.audit
