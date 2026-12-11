"""Audit notes: rules that flag a dangerous API by its presence keep their severity and confidence,
are never hidden, never win over a finding that claims a vulnerability, and never count in the OWASP scorecard."""
from pathlib import Path

import pytest

from scanner.evaluation.owasp_python import Case, rows_for, score
from scanner.intelligence.deduplicator import deduplicate
from scanner.models.finding import Finding, Severity
from scanner.static_analysis import bandit_runner, semgrep_runner
from scanner.static_analysis.audit import (
    AUDIT_NOTE,
    as_audit,
    is_bandit_audit,
    is_semgrep_audit,
)


@pytest.mark.parametrize("test_id", ["B102", "B301", "B307", "B314", "B404", "B403", "B506", "B602", "B603", "B608"])
def test_bandit_checks_that_depend_on_the_input_are_audit(test_id):
    assert is_bandit_audit(test_id)
    assert is_bandit_audit(test_id.lower())


@pytest.mark.parametrize("test_id", ["B105", "B201", "B303", "B311", "B324", "B501", "B701", "B000"])
def test_bandit_checks_where_presence_is_the_problem_are_not_audit(test_id):
    assert not is_bandit_audit(test_id)


@pytest.mark.parametrize("meta, expected", [
    ({"subcategory": ["audit"]}, True),
    ({"subcategory": ["secure default"]}, True),
    ({"subcategory": "audit"}, True),
    ({"subcategory": ["vuln"]}, False),
    ({"aegis_category": "xss"}, False),        # bundled rules carry no subcategory
    (None, False),
    ({"subcategory": [3]}, False),
])
def test_semgrep_uses_the_rules_own_subcategory(meta, expected):
    assert is_semgrep_audit(meta) is expected


def _f(**kw) -> Finding:
    base = dict(file_path=Path("app.py"), issue_type="t", category="injection", severity=Severity.HIGH,
                confidence=0.8, line_start=10, line_end=10, evidence="x", explanation="why", rule_source="bandit")
    base.update(kw)
    return Finding(**base)


def test_as_audit_keeps_severity_and_confidence_and_adds_the_note_once():
    a = as_audit(_f())
    assert (a.audit, a.severity) == (True, Severity.HIGH)      # a real bug flagged only by an audit rule still fails CI
    assert a.confidence == pytest.approx(0.8)                  # lowering it broke the calibration gate
    assert a.explanation == AUDIT_NOTE + "why"
    assert as_audit(a) == a                                      # idempotent: the note is added once


def test_bandit_runner_marks_audit_checks_only():
    item = {"filename": "app.py", "test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
            "issue_severity": "HIGH", "issue_confidence": "HIGH", "line_number": 3, "line_range": [3],
            "code": "3 subprocess.run(cmd, shell=True)", "issue_text": "shell=True", "issue_cwe": {"id": 78}}
    f = bandit_runner._normalize(item, Path("."))
    assert f.audit and f.severity == Severity.HIGH and f.cwe == ["CWE-78"]
    item.update(test_id="B324", test_name="hashlib", issue_cwe={"id": 327})
    g = bandit_runner._normalize(item, Path("."))
    assert not g.audit and g.severity == Severity.HIGH


def test_semgrep_runner_marks_audit_rules_only():
    def item(sub):
        return {"check_id": "python.lang.security.audit.eval-detected", "path": "app.py",
                "start": {"line": 4}, "end": {"line": 4},
                "extra": {"severity": "WARNING", "message": "eval", "lines": "eval(x)",
                          "metadata": {"cwe": ["CWE-95: Eval Injection"], "subcategory": sub}}}
    assert semgrep_runner._normalize(item(["audit"])).audit
    assert not semgrep_runner._normalize(item(["vuln"])).audit


def test_dedup_keeps_the_vulnerability_over_an_audit_note_and_does_not_borrow_its_cwe():
    note = as_audit(_f(rule_source="bandit", confidence=0.9, cwe=["CWE-78"], issue_type="shell"))
    vuln = _f(rule_source="semgrep", confidence=0.6, cwe=["CWE-89"], issue_type="sqli", severity=Severity.HIGH)
    kept, _ = deduplicate([note, vuln])
    assert len(kept) == 1
    assert not kept[0].audit and kept[0].rule_source == "semgrep"
    assert kept[0].cwe == ["CWE-89"]                 # the audit note's CWE-78 is not carried over
    assert kept[0].corroborated_by == ["bandit"]


def test_dedup_of_audit_notes_only_stays_an_audit_note():
    a = as_audit(_f(rule_source="bandit", cwe=["CWE-78"]))
    b = as_audit(_f(rule_source="semgrep", cwe=["CWE-77"]))
    kept, _ = deduplicate([a, b])
    assert len(kept) == 1 and kept[0].audit and set(kept[0].cwe) == {"CWE-78", "CWE-77"}


def test_same_spot_collapse_prefers_the_finding_even_over_a_more_severe_audit_note():
    note = as_audit(_f(rule_source="semgrep", issue_type="audit", confidence=0.9, severity=Severity.HIGH))
    vuln = _f(rule_source="semgrep", issue_type="vuln", confidence=0.5, severity=Severity.MEDIUM)
    kept, _ = deduplicate([note, vuln])
    assert [k.issue_type for k in kept] == ["vuln"]


def test_same_spot_collapse_prefers_the_finding_at_equal_severity():
    note = as_audit(_f(rule_source="semgrep", issue_type="audit", confidence=0.9, severity=Severity.LOW))
    vuln = _f(rule_source="semgrep", issue_type="vuln", confidence=0.5, severity=Severity.LOW)
    kept, _ = deduplicate([note, vuln])
    assert [k.issue_type for k in kept] == ["vuln"]


def test_owasp_scorecard_ignores_audit_notes_and_old_runs_still_count():
    cases = [Case("T1", "cmdi", True, "CWE-78"), Case("T2", "cmdi", False, "CWE-78")]
    rec = {"raw": [{"file": "testcode/T1.py", "cwe": ["CWE-78"], "tool": "bandit", "audit": True},
                   {"file": "testcode/T2.py", "cwe": ["CWE-78"], "tool": "bandit", "audit": True}],
           "combined": [{"file": "testcode/T1.py", "cwe": ["CWE-78"], "tool": "semgrep", "audit": False},
                        {"file": "testcode/T2.py", "cwe": ["CWE-78"], "tool": "bandit"}]}   # no key: old run
    assert rows_for(rec, "bandit") == []
    c = score(cases, rows_for(rec, "combined"), "strict")["categories"]["cmdi"]
    assert (c["tp"], c["fp"]) == (1, 1)


def test_bandit_b404_import_note_is_dropped_but_the_call_is_kept(tmp_path, monkeypatch):
    import json
    import subprocess

    src = tmp_path / "a.py"
    src.write_text("import subprocess\nsubprocess.run(['git', 'status'])\n", encoding="utf-8")
    report = {"results": [
        {"filename": str(src), "test_id": "B404", "test_name": "blacklist", "line_number": 1,
         "issue_severity": "LOW", "issue_confidence": "HIGH", "issue_text": "import", "code": "import subprocess"},
        {"filename": str(src), "test_id": "B603", "test_name": "subprocess_without_shell_equals_true",
         "line_number": 2, "issue_severity": "LOW", "issue_confidence": "HIGH", "issue_text": "call",
         "code": "subprocess.run(['git'])"},
    ]}
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, json.dumps(report), ""))
    found = bandit_runner._run_once(["bandit"], tmp_path)
    assert [f.line_start for f in found] == [2]
