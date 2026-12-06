"""Semgrep's own rule fix and reference links are kept on the finding, and reports show them.

The fix may quote scanned code (Semgrep fills metavariables), so it is capped; references are only
bare http(s) links from the rule metadata.
"""
from pathlib import Path

from scanner.models.finding import Finding, Severity
from scanner.reporting.html_report import _finding_row
from scanner.reporting.sarif_report import _extract_rules
from scanner.static_analysis.semgrep_runner import _normalize


def _item(path: Path, extra: dict) -> dict:
    return {
        "check_id": "python.flask.security.audit.debug-enabled",
        "path": str(path),
        "start": {"line": 1, "col": 1},
        "end": {"line": 1, "col": 20},
        "extra": {"severity": "WARNING", "message": "debug on", "lines": "app.run(debug=True)",
                  "metadata": {}, **extra},
    }


def test_rule_fix_and_references_are_kept(tmp_path: Path) -> None:
    f = _normalize(_item(tmp_path / "a.py", {
        "fix": "app.run(debug=False)",
        "metadata": {"references": ["https://flask.palletsprojects.com/en/latest/debugging/",
                                    "https://flask.palletsprojects.com/en/latest/debugging/"]},
    }))
    assert f.suggested_fix == "app.run(debug=False)"
    assert f.references == ["https://flask.palletsprojects.com/en/latest/debugging/"]


def test_no_fix_and_no_references_stay_empty(tmp_path: Path) -> None:
    f = _normalize(_item(tmp_path / "a.py", {}))
    assert f.suggested_fix is None
    assert f.references == []
    assert _normalize(_item(tmp_path / "a.py", {"fix": "   "})).suggested_fix is None


def test_only_bare_http_links_are_kept_and_capped(tmp_path: Path) -> None:
    refs = ["javascript:alert(1)", "https://ok.example/a b", "not a url", 42,
            *[f"https://ok.example/{i}" for i in range(9)]]
    f = _normalize(_item(tmp_path / "a.py", {"metadata": {"references": refs}}))
    assert f.references == [f"https://ok.example/{i}" for i in range(5)]
    single = _normalize(_item(tmp_path / "a.py", {"metadata": {"references": "https://one.example/x"}}))
    assert single.references == ["https://one.example/x"]


def test_a_long_fix_is_capped(tmp_path: Path) -> None:
    f = _normalize(_item(tmp_path / "a.py", {"fix": "x" * 2000}))
    assert f.suggested_fix is not None and len(f.suggested_fix) < 510 and f.suggested_fix.endswith("…")


def test_sarif_rule_gets_help_uri(tmp_path: Path) -> None:
    def finding(refs: list[str]) -> Finding:
        return Finding(file_path=tmp_path / "a.py", issue_type="t", category="injection",
                       severity=Severity.HIGH, confidence=0.9, line_start=1, line_end=1, evidence="e",
                       explanation="x", rule_source="semgrep", references=refs)
    assert _extract_rules([finding(["https://ok.example/doc"])])[0]["helpUri"] == "https://ok.example/doc"
    assert "helpUri" not in _extract_rules([finding([])])[0]


def test_html_report_lists_references() -> None:
    f = Finding(file_path=Path("a.py"), issue_type="t", category="injection", severity=Severity.HIGH,
                confidence=0.9, line_start=1, line_end=1, evidence="e", explanation="x",
                rule_source="semgrep", references=["https://ok.example/doc"])
    html = _finding_row(f, 0)
    assert 'href="https://ok.example/doc"' in html
