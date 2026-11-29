"""Tool comparison harness: same labels, same scorer, plain baselines."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanner.evaluation import compare as cmp
from scanner.evaluation.benchmark import load_manifest
from scanner.models.finding import Finding, Severity
from scanner.static_analysis import semgrep_runner


def _manifest(tmp_path: Path):
    path = tmp_path / "labels.json"
    path.write_text(json.dumps({"version": 1, "line_tolerance": 1, "files": [
        {"path": "d/vuln.py", "labels": [
            {"lines": [3, 3], "category": "injection", "expected_by": ["bandit", "semgrep"]},
            {"lines": [9, 9], "category": "secrets", "expected_by": ["gitleaks"]},
        ]},
        {"path": "d/clean.py", "labels": []},
    ]}), encoding="utf-8")
    return load_manifest(path)


def _f(base: Path, rel: str, line: int, source: str) -> Finding:
    return Finding(file_path=base / rel, issue_type="x", category="injection", severity=Severity.HIGH,
                   confidence=0.8, line_start=line, line_end=line, evidence="e", explanation="e",
                   rule_source=source)


@pytest.fixture
def fake_scanners(tmp_path, monkeypatch):
    examples = tmp_path / "examples"
    (examples / "d").mkdir(parents=True)

    def aegis(_d):                       # finds both labels, plus one false positive in the clean file
        return [_f(examples, "d/vuln.py", 3, "bandit"), _f(examples, "d/vuln.py", 9, "gitleaks"),
                _f(examples, "d/clean.py", 1, "aegis-opt")], False

    def semgrep(_d):                     # finds the first label only
        return [_f(examples, "d/vuln.py", 3, "semgrep")], False

    def bandit(_d):                      # finds nothing
        return [], False

    monkeypatch.setitem(cmp._SCANNERS, "aegisscan", aegis)
    monkeypatch.setitem(cmp._SCANNERS, "semgrep", semgrep)
    monkeypatch.setitem(cmp._SCANNERS, "bandit", bandit)
    return examples


def test_every_tool_is_scored_against_the_same_labels(tmp_path, fake_scanners):
    out = cmp.compare(examples_dir=fake_scanners, manifest=_manifest(tmp_path))
    by_tool = {r.tool: r for r in out.results}
    assert out.labels_total == 2 and out.files == 2 and out.clean_files == 1
    assert by_tool["aegisscan"].metrics_all.recall_all == 1.0
    assert by_tool["aegisscan"].metrics_all.false_positives == 1
    assert by_tool["aegisscan"].metrics_all.clean_files_flagged == 1
    assert by_tool["semgrep"].metrics_all.recall_all == 0.5
    assert by_tool["semgrep"].metrics_all.precision == 1.0
    assert by_tool["bandit"].metrics_all.recall_all == 0.0


def test_a_tool_that_finds_nothing_is_called_out(tmp_path, fake_scanners):
    out = cmp.compare(("bandit",), examples_dir=fake_scanners, manifest=_manifest(tmp_path))
    assert "may be missing or have failed" in out.results[0].note
    assert "may be missing or have failed" in cmp.render_markdown(out)


def test_in_scope_recall_only_counts_what_the_tool_can_catch(tmp_path, fake_scanners):
    out = cmp.compare(("semgrep",), examples_dir=fake_scanners, manifest=_manifest(tmp_path))
    m = out.results[0].metrics_in_scope
    assert (m.labels_in_scope, m.labels_matched, m.recall) == (1, 1, 1.0)   # the secret is Gitleaks' job


def test_markdown_and_json_carry_every_tool(tmp_path, fake_scanners):
    out = cmp.compare(examples_dir=fake_scanners, manifest=_manifest(tmp_path))
    table = cmp.render_markdown(out)
    assert "| | aegisscan | semgrep | bandit |" in table and "Precision" in table
    assert "Recall by category" in table
    assert [t["tool"] for t in out.to_dict()["tools"]] == ["aegisscan", "semgrep", "bandit"]
    json.dumps(out.to_dict())


def test_plain_semgrep_leaves_out_the_custom_rules(monkeypatch, tmp_path):
    seen: list[list[str]] = []
    monkeypatch.setattr(semgrep_runner, "_find_tool", lambda _n: "semgrep")
    monkeypatch.setattr(semgrep_runner, "_run_semgrep_once", lambda cmd: seen.append(cmd) or [])
    semgrep_runner.run_semgrep(tmp_path, use_local_rules=False)
    semgrep_runner.run_semgrep(tmp_path)
    plain, full = seen
    assert not any("rules" in a and a.endswith(".yml") for a in plain)
    assert any(a.endswith(".yml") for a in full)
