"""Per-tool scoring, on synthetic labels only (no real labels exist yet)."""
import json
from pathlib import Path

from scanner.evaluation.v2 import Hit
from scanner.evaluation.v2_pertool import render_per_tool, score_per_tool

SHA = "a" * 40


def _labels(tmp_path: Path) -> Path:
    d = tmp_path / "labels"
    d.mkdir()

    def lab(i, line, verdict):
        return {"id": i, "lines": [line, line], "cwe": "CWE-89", "category": "injection", "verdict": verdict}

    (d / "s.json").write_text(json.dumps({
        "source": "s", "commit": SHA, "labeller": "me", "workflow": "single-labeller",
        "labeller_authored_scanner": True,
        "files": [
            {"path": "a.py", "scope": "full", "labels": [lab("p1", 10, "vulnerable"), lab("p2", 20, "vulnerable"),
                                                           lab("pc", 30, "not_vulnerable")]},
            {"path": "b.js", "scope": "full", "labels": [lab("j1", 5, "vulnerable"), lab("jc", 15, "not_vulnerable")]},
            {"path": "u.py", "scope": "full", "labels": [{**lab("u1", 7, "unsure"), "verdict": "unsure"}]},
        ]}), encoding="utf-8")
    return d


def _hit(f, line, tool):
    return Hit(f"s/{f}", line, line, cwe=("CWE-89",), category="injection", rule_source=tool)


def test_each_tool_scored_only_from_its_own_findings(tmp_path):
    hits = [_hit("a.py", 10, "semgrep"), _hit("a.py", 20, "bandit"), _hit("a.py", 30, "bandit")]
    r = score_per_tool(hits, [_labels(tmp_path)], scanned_sources={"s"})
    assert (r["semgrep"].tp, r["semgrep"].fn) == (1, 2)            # js label j1 is in scope for semgrep
    assert (r["bandit"].tp, r["bandit"].fp_locations) == (1, 1)
    assert r["combined"].tp == 2


def test_unsupported_language_is_not_a_miss_for_bandit(tmp_path):
    r = score_per_tool([], [_labels(tmp_path)], scanned_sources={"s"})
    assert r["bandit"].tp + r["bandit"].fn == 2                    # only the two python vulnerable labels
    assert r["bandit"].fn == 2
    assert r["semgrep"].tp + r["semgrep"].fn == 3                  # python and javascript
    assert r["gitleaks"].tp + r["gitleaks"].fn == 3                # any text file, incl. the js label


def test_unsure_labels_are_excluded_not_scored(tmp_path):
    r = score_per_tool([_hit("u.py", 7, "bandit")], [_labels(tmp_path)], scanned_sources={"s"})
    assert r["bandit"].excluded_unsure == 1
    assert r["bandit"].fp_locations == 0 and r["bandit"].tp == 0


def test_unscanned_source_for_a_tool_is_left_out_not_failed(tmp_path):
    r = score_per_tool([], [_labels(tmp_path)], scanned_sources={"semgrep": {"s"}, "bandit": set(), "gitleaks": {"s"}})
    assert r["bandit"].tp + r["bandit"].fn == 0                    # failed scan: no misses
    assert r["bandit"].tpr.value is None
    assert r["semgrep"].fn == 3


def test_report_lists_tools_separately_with_disclosure(tmp_path):
    text = render_per_tool(score_per_tool([], [_labels(tmp_path)], scanned_sources={"s"}))
    for row in ("| bandit |", "| semgrep |", "| gitleaks |", "| combined |"):
        assert row in text
    assert "single-labeller" in text


def test_a_tool_that_reports_in_an_unsupported_file_is_scored_there(tmp_path):
    # bandit normally cannot read .js; if it reports a finding on the clean js label, that false positive counts
    r = score_per_tool([_hit("b.js", 15, "bandit")], [_labels(tmp_path)], scanned_sources={"s"})
    assert r["bandit"].fp_locations == 1
