"""GitHub Actions annotations: inline findings on a pull request, with no way to inject commands."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

from scanner.models.finding import Finding, Severity
from scanner.models.scan import ScanResult
from scanner.reporting.github_annotations import PER_LEVEL_LIMIT, format_annotations


def _f(root: Path, name: str = "app.py", line: int = 3, severity: Severity = Severity.HIGH,
       issue: str = "SQL injection", explanation: str = "bad", fix: str | None = None,
       cwe: list[str] | None = None) -> Finding:
    return Finding(file_path=root / name, issue_type=issue, category="injection", severity=severity,
                   confidence=0.9, line_start=line, line_end=line + 1, evidence="e", explanation=explanation,
                   suggested_fix=fix, rule_source="semgrep", cwe=cwe or [])


def _result(findings: list[Finding], root: Path) -> ScanResult:
    return ScanResult(target_path=root, findings=findings, scan_duration_seconds=0.1)


def test_one_finding_becomes_one_inline_annotation(tmp_path):
    f = _f(tmp_path, "src/db.py", 7, Severity.CRITICAL, "SQL injection", "User input in query.",
           "Use parameters.", ["CWE-89"])
    [line] = format_annotations(_result([f], tmp_path), tmp_path)
    assert line.startswith("::error file=src/db.py,line=7,endLine=8,title=AegisScan%3A SQL injection::")
    assert "User input in query." in line and "CWE-89" in line and "A03:2021 Injection" in line
    assert "Fix: Use parameters." in line


@pytest.mark.parametrize("severity, level", [
    (Severity.CRITICAL, "error"), (Severity.HIGH, "error"), (Severity.MEDIUM, "warning"),
    (Severity.LOW, "notice"), (Severity.INFO, "notice"),
])
def test_severity_maps_to_annotation_level(tmp_path, severity, level):
    [line] = format_annotations(_result([_f(tmp_path, severity=severity)], tmp_path), tmp_path)
    assert line.startswith(f"::{level} ")


def test_a_finding_cannot_start_another_workflow_command(tmp_path):
    hostile = "ok\n::set-env name=PATH::/evil\r\n::error file=x::forged %0A"
    out = format_annotations(_result([_f(tmp_path, issue="x:,y\n::warning::z", explanation=hostile)], tmp_path), tmp_path)
    assert len(out) == 1 and "\n" not in out[0] and "\r" not in out[0]
    assert not any(line.startswith("::set-env") for line in out)
    # The message is one line (a forged command ends up mid-line, where GitHub ignores it) and a literal
    # "%0A" in the text is escaped so it cannot turn into a newline either.
    assert "%250A" in out[0] and out[0].startswith("::error file=")
    props = out[0].split("::", 2)[1]
    assert "title=AegisScan%3A x%3A%2Cy%0A%3A%3Awarning%3A%3Az" in props     # newline in a property is escaped


def test_a_hostile_file_name_cannot_break_out_of_the_properties(tmp_path):
    f = _f(tmp_path, "a,line=99::b.py")
    [line] = format_annotations(_result([f], tmp_path), tmp_path)
    assert "file=a%2Cline=99%3A%3Ab.py,line=3" in line


def test_worst_findings_come_first_and_each_level_is_capped(tmp_path):
    findings = [_f(tmp_path, f"m{i}.py", severity=Severity.MEDIUM) for i in range(15)]
    findings.append(_f(tmp_path, "crit.py", severity=Severity.CRITICAL))
    out = format_annotations(_result(findings, tmp_path), tmp_path)
    assert out[0].startswith("::error ") and "crit.py" in out[0]
    assert sum(line.startswith("::warning ") for line in out) == PER_LEVEL_LIMIT
    assert out[-1].startswith("::notice title=AegisScan::5 more finding(s)")


def test_nothing_to_annotate_prints_nothing(tmp_path):
    assert format_annotations(_result([], tmp_path), tmp_path) == []


def test_every_line_is_a_well_formed_command(tmp_path):
    findings = [_f(tmp_path, f"f{i}.py", severity=s) for i, s in enumerate(Severity)]
    for line in format_annotations(_result(findings, tmp_path), tmp_path):
        assert re.fullmatch(r"::(error|warning|notice) [^:\n]*::[^\n]*", line), line


def test_the_cli_prints_annotations_and_keeps_json_clean(tmp_path):
    import subprocess

    (tmp_path / "bad.py").write_text("import pickle\npickle.loads(b'')\n", encoding="utf-8")
    root = Path(__file__).resolve().parent.parent
    base = [sys.executable, str(root / "main.py"), str(tmp_path), "--static-only", "--privacy", "strict",
            "--github-annotations"]
    plain = subprocess.run(base, capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=root)
    assert re.search(r"^::(error|warning|notice) file=bad\.py,line=2", plain.stdout, re.M)
    as_json = subprocess.run([*base, "--json"], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=root)
    data, _ = json.JSONDecoder().raw_decode(as_json.stdout[as_json.stdout.index("{"):])
    assert data["findings"] and "::" not in as_json.stdout.split("{", 1)[0]
    assert re.search(r"^::(error|warning|notice) ", as_json.stderr, re.M)


def test_the_pre_commit_hook_is_defined():
    text = (Path(__file__).resolve().parent.parent / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert "id: aegisscan" in text and "--privacy strict" in text and "--fail-on security:high" in text
    assert "pass_filenames: false" in text
