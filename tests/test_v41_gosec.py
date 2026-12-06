"""gosec runner: normalisation, audit classification, the locked-down Go environment, and a real run."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from scanner.models.finding import Severity
from scanner.static_analysis import gosec_runner, status
from scanner.static_analysis.audit import AUDIT_NOTE
from scanner.static_analysis.gosec_runner import (
    EXCLUDED_RULES,
    GOSEC_AUDIT_RULES,
    is_gosec_audit,
    locked_env,
    run_gosec,
)

_HAVE_GOSEC = bool(shutil.which("gosec") and shutil.which("go"))


def _item(rule: str, **kw) -> dict:
    base = {"severity": "HIGH", "confidence": "HIGH", "cwe": {"id": "89"}, "rule_id": rule,
            "details": "SQL injection via taint analysis: (*database/sql.DB).Query", "file": "/x/main.go",
            "code": "17: db.Query(q)", "line": "17", "column": "2"}
    return base | kw


def test_taint_rule_is_a_finding_and_keeps_severity():
    f = gosec_runner._normalize(_item("G701"))
    assert (f.rule_source, f.severity, f.confidence, f.cwe, f.category) == ("gosec", Severity.HIGH, 0.85, ["CWE-89"], "injection")
    assert not f.audit and f.explanation.startswith("G701: ")


def test_pattern_rules_are_audit_notes_with_their_severity():
    f = gosec_runner._normalize(_item("G202", severity="MEDIUM", details="SQL string concatenation"))
    assert f.audit and f.severity == Severity.MEDIUM and f.explanation.startswith(AUDIT_NOTE)


def test_audit_classification_is_fixed():
    # taint rules and rules where presence is the weakness are never audit notes
    for rule in ("G701", "G702", "G703", "G704", "G705", "G709", "G101", "G401", "G402", "G305"):
        assert not is_gosec_audit(rule), rule
    for rule in ("G201", "G202", "G204", "G304", "G107", "G501", "G505"):
        assert is_gosec_audit(rule), rule
    assert "G104" in EXCLUDED_RULES and "G104" not in GOSEC_AUDIT_RULES


def test_line_ranges_are_parsed():
    f = gosec_runner._normalize(_item("G101", line="12-14", cwe={"id": "798"}))
    assert (f.line_start, f.line_end, f.category) == (12, 14, "secrets")


def test_locked_env_forbids_downloads_cgo_and_ai_autofix():
    env = locked_env({"PATH": "p", "GOSEC_AI_API_KEY": "k", "GOPROXY": "https://proxy.golang.org"})
    assert env["GOTOOLCHAIN"] == "local" and env["GOPROXY"] == "off" and env["GOSUMDB"] == "off"
    assert env["CGO_ENABLED"] == "0" and "GOSEC_AI_API_KEY" not in env and env["PATH"] == "p"


def test_no_go_code_means_no_run_and_no_problem(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with status.collect() as issues:
        assert run_gosec(tmp_path) == []
    assert issues == {}


def test_missing_toolchain_is_reported_not_silent(tmp_path, monkeypatch):
    (tmp_path / "main.go").write_text("package main\n", encoding="utf-8")
    monkeypatch.setattr(gosec_runner.shutil, "which", lambda name: "gosec" if name == "gosec" else None)
    with status.collect() as issues:
        assert run_gosec(tmp_path) == []
    assert "Go toolchain" in issues["gosec"]


_HANDLER = """package main

import (
\t"database/sql"
\t"net/http"
\t"os"
)

func handler(w http.ResponseWriter, r *http.Request) {
\tname := r.URL.Query().Get("f")
\tdata, _ := os.ReadFile("/srv/" + name)
\tw.Write(data)
\tvar db *sql.DB
\tdb.Query("SELECT * FROM t WHERE id = " + r.FormValue("id"))
}

func main() { http.HandleFunc("/", handler) }
"""


@pytest.mark.skipif(not _HAVE_GOSEC, reason="gosec and the Go toolchain are not installed")
def test_real_run_finds_taint_bugs_without_network(tmp_path: Path):
    (tmp_path / "go.mod").write_text("module smoke\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "main.go").write_text(_HANDLER, encoding="utf-8")
    with status.collect() as issues:
        found = run_gosec(tmp_path)
    assert issues == {}
    rules = {f.explanation.split(":")[0] for f in found}
    assert {"G701", "G703"} <= rules and "G104" not in rules
    assert all(f.rule_source == "gosec" for f in found)
    assert any(f.audit for f in found) and any(not f.audit for f in found)


@pytest.mark.skipif(not _HAVE_GOSEC, reason="gosec and the Go toolchain are not installed")
def test_real_run_with_nothing_to_report_is_not_a_failure(tmp_path: Path):
    # gosec -quiet prints nothing at all when there are no issues; that must not read as a broken report
    (tmp_path / "go.mod").write_text("module clean\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "main.go").write_text("package main\n\nfunc main() {}\n", encoding="utf-8")
    with status.collect() as issues:
        assert run_gosec(tmp_path) == []
    assert issues == {}
