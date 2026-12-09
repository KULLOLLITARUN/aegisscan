"""Cross-file taint, phase 2: the aegis-taint tool in the scanner and in the benchmark (on by default)."""
from __future__ import annotations

from pathlib import Path

from scanner.evaluation.v2_baseline import pair_analysis
from scanner.models.finding import Severity
from scanner.static_analysis import runner, status
from scanner.taint import runner as taint_runner
from scanner.taint.runner import ENV_SWITCH, enabled, run_aegis_taint
from tests.test_benchmark_v2_baseline import _rec, _row, _src, _write
from tests.test_v38_parallel_tools import _stub_all

VIEWS = "from flask import request\nfrom . import helper\n\n\ndef edit():\n    data = request.form.to_dict()\n    helper.fetch(data['url'])\n"
HELPER = "import requests\n\n\ndef fetch(url):\n    return requests.get(url, timeout=5)\n"


def _app(root: Path) -> Path:
    for rel, text in {"app/__init__.py": "", "app/views.py": VIEWS, "app/helper.py": HELPER}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return root


def _comparable(findings):
    return [f.model_dump(exclude={"id"}) for f in findings]


def test_on_by_default_and_switched_off_by_the_environment(monkeypatch):
    monkeypatch.delenv(ENV_SWITCH, raising=False)
    assert enabled()
    for off in ("0", "false", "No", " off "):
        monkeypatch.setenv(ENV_SWITCH, off)
        assert not enabled(), off
    for on in ("1", "true", "", "yes"):
        monkeypatch.setenv(ENV_SWITCH, on)
        assert enabled(), on


def test_the_scanner_runs_it_unless_switched_off(tmp_path, monkeypatch):
    _app(tmp_path)
    _stub_all(monkeypatch)
    monkeypatch.delenv(ENV_SWITCH, raising=False)
    found, tools_run = runner.run_all_tools(tmp_path)
    assert "aegis-taint" in tools_run
    assert [f.rule_source for f in found] == ["aegis-taint"]
    monkeypatch.setenv(ENV_SWITCH, "0")
    found, tools_run = runner.run_all_tools(tmp_path)
    assert "aegis-taint" not in tools_run
    assert not any(f.rule_source == "aegis-taint" for f in found)


def test_finding_carries_the_path_as_evidence(tmp_path):
    (f,) = run_aegis_taint(_app(tmp_path))
    assert f.rule_source == "aegis-taint" and f.cwe == ["CWE-918"] and f.category == "injection"
    assert f.severity == Severity.MEDIUM and not f.audit
    assert f.file_path == tmp_path.resolve() / "app" / "helper.py" and f.line_start == f.line_end == 5
    assert "requests.get(url, timeout=5)" in f.evidence
    assert "app/views.py:6" in f.explanation and "app/views.py:7" in f.explanation


def test_scoped_scan_keeps_findings_whose_sink_is_in_scope(tmp_path):
    root = _app(tmp_path)
    assert len(run_aegis_taint(root, files=[root / "app" / "helper.py"])) == 1
    assert run_aegis_taint(root, files=[root / "app" / "views.py"]) == []


def test_no_python_means_no_run_and_no_problem(tmp_path):
    (tmp_path / "a.js").write_text("x = 1\n", encoding="utf-8")
    with status.collect() as issues:
        assert run_aegis_taint(tmp_path) == []
    assert issues == {}


def test_running_out_of_time_is_incomplete_not_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(taint_runner, "budget_s", lambda: 0.0)
    with status.collect() as issues:
        assert run_aegis_taint(_app(tmp_path)) == []
    assert "ran out of time" in issues["aegis-taint"]


def test_repeated_runs_give_identical_output(tmp_path):
    root = _app(tmp_path)
    runs = [_comparable(run_aegis_taint(root)) for _ in range(3)]
    assert runs[0] == runs[1] == runs[2] and len(runs[0]) == 1


def test_every_entry_module_imports_on_its_own():
    # the benchmark imported scanner.taint.runner first and hit a circular import (static_analysis -> runner -> taint)
    import subprocess
    import sys

    for module in ("scanner.taint.runner", "scanner.static_analysis.runner", "scanner.evaluation.v2_baseline"):
        proc = subprocess.run([sys.executable, "-c", f"import {module}"], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", cwd=Path(__file__).resolve().parents[1], timeout=120)
        assert proc.returncode == 0, (module, proc.stderr[-500:])


def test_benchmark_marks_an_opt_in_tool_that_did_not_run_as_off(tmp_path):
    cache = tmp_path
    for side in ("p-vuln", "p-fix"):
        _write(cache, side, "app.py", "a\nb\nc\n" if side == "p-vuln" else "a\nB\nc\n")
    sources = [_src("p-vuln", ("app.py",)), _src("p-fix", ("app.py",))]
    off = {"p-vuln": {**_rec([_row("semgrep", "app.py", 2)]), "tools_run": ["bandit", "semgrep"]},
           "p-fix": {**_rec([]), "tools_run": ["bandit", "semgrep"]}}
    on = {"p-vuln": {**_rec([_row("aegis-taint", "app.py", 2)]), "tools_run": ["aegis-taint"]},
          "p-fix": {**_rec([]), "tools_run": ["aegis-taint"]}}
    assert pair_analysis(cache, sources, off)["pairs"][0]["tools"]["aegis-taint"] == {"state": "not_run"}
    assert pair_analysis(cache, sources, on)["pairs"][0]["tools"]["aegis-taint"]["hit"] is True
    # records without a tools_run list (older runs) are scored as before
    legacy = {"p-vuln": _rec([_row("aegis-taint", "app.py", 2)]), "p-fix": _rec([])}
    assert pair_analysis(cache, sources, legacy)["pairs"][0]["tools"]["aegis-taint"]["state"] == "scored"
