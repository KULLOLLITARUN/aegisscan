"""OWASP BenchmarkPython scorecard: answer-key parsing, CWE matching rules and OWASP-style scoring."""
from pathlib import Path

import pytest

from scanner.evaluation.owasp_python import (
    CWE_FAMILY,
    Case,
    accepted,
    load_answer_key,
    render_markdown,
    rows_for,
    score,
    scorecard,
)


def _key(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "expectedresults-0.1.csv"
    p.write_text(body, encoding="utf-8")
    return p


def test_answer_key_skips_comment_header_and_parses_rows(tmp_path):
    p = _key(tmp_path, "# test name, category, real vulnerability, cwe, Benchmark version: 0.1, 2026-01-9\n"
                       "BenchmarkTest00001,pathtraver,true,22\n"
                       "BenchmarkTest00004,pathtraver,false,22\n\n")
    cases = load_answer_key(p)
    assert cases == [Case("BenchmarkTest00001", "pathtraver", True, "CWE-22"),
                     Case("BenchmarkTest00004", "pathtraver", False, "CWE-22")]
    assert cases[0].file == "testcode/BenchmarkTest00001.py"


@pytest.mark.parametrize("bad", ["BenchmarkTest00001,sqli,maybe,89\n", "BenchmarkTest00001,sqli,true\n",
                                 "BenchmarkTest00001,sqli,true,none\n"])
def test_answer_key_rejects_malformed_rows(tmp_path, bad):
    with pytest.raises(ValueError):
        load_answer_key(_key(tmp_path, bad))


def test_answer_key_rejects_duplicates(tmp_path):
    with pytest.raises(ValueError, match="duplicate"):
        load_answer_key(_key(tmp_path, "T1,sqli,true,89\nT1,sqli,false,89\n"))


def test_strict_rule_is_exact_and_family_adds_relatives():
    assert accepted("CWE-328", "strict") == {"CWE-328"}
    assert "CWE-327" in accepted("CWE-328", "family")
    assert accepted("CWE-999", "family") == {"CWE-999"}       # unknown CWE: itself only
    assert all(k in v for k, v in CWE_FAMILY.items())          # every family contains its own id
    with pytest.raises(ValueError):
        accepted("CWE-89", "loose")


CASES = [
    Case("T1", "hash", True, "CWE-328"),
    Case("T2", "hash", True, "CWE-328"),
    Case("T3", "hash", False, "CWE-328"),
    Case("T4", "hash", False, "CWE-328"),
    Case("T5", "sqli", True, "CWE-89"),
    Case("T6", "sqli", False, "CWE-89"),
]


def test_score_counts_per_category_and_averages_like_owasp():
    rows = [
        {"file": "testcode/T1.py", "cwe": ["CWE-327"], "tool": "bandit"},   # relative: family only
        {"file": "testcode/T2.py", "cwe": ["CWE-328"], "tool": "bandit"},
        {"file": "testcode/T3.py", "cwe": ["CWE-328"], "tool": "bandit"},   # flagged safe case
        {"file": "testcode/T5.py", "cwe": ["CWE-78"], "tool": "semgrep"},   # wrong CWE: a miss
        {"file": "helpers/utils.py", "cwe": ["CWE-89"], "tool": "semgrep"},  # not a test file: ignored
    ]
    strict = score(CASES, rows, "strict")
    h = strict["categories"]["hash"]
    assert (h["tp"], h["fn"], h["fp"], h["tn"]) == (1, 1, 1, 1)
    s = strict["categories"]["sqli"]
    assert (s["tp"], s["fn"], s["fp"], s["tn"]) == (0, 1, 0, 1)
    # overall = mean of category rates: TPR (0.5 + 0) / 2, FPR (0.5 + 0) / 2
    assert strict["overall"] == {"tpr": 0.25, "fpr": 0.25, "score": 0.0}

    fam = score(CASES, rows, "family")["categories"]["hash"]
    assert (fam["tp"], fam["fp"]) == (2, 1)
    assert fam["score"] == pytest.approx(0.5)


def test_findings_without_cwe_never_count():
    rows = [{"file": "testcode/T5.py", "cwe": [], "tool": "semgrep"}]
    assert score(CASES, rows, "family")["categories"]["sqli"]["tp"] == 0


def test_rows_for_splits_raw_by_tool_and_uses_merged_for_combined():
    rec = {"raw": [{"file": "a", "tool": "bandit"}, {"file": "b", "tool": "semgrep"}],
           "combined": [{"file": "c", "tool": "correlated"}]}
    assert [r["file"] for r in rows_for(rec, "bandit")] == ["a"]
    assert [r["file"] for r in rows_for(rec, "semgrep")] == ["b"]
    assert [r["file"] for r in rows_for(rec, "combined")] == ["c"]


def test_report_states_limits_and_lists_every_category():
    rec = {"status": "ok", "seconds": 1.0, "raw": [], "combined": [], "tool_issues": {}}
    env = {"recorded": "2026-12-05T00:00:00+00:00", "branch": "b", "commit": "c", "tools": {"python": "3"}}
    md = render_markdown(CASES, rec, scorecard(CASES, rec), env)
    assert "not** detection quality on real projects" in md
    assert "| hash | CWE-328 |" in md and "| sqli | CWE-89 |" in md
    assert "GPL-3.0" in md
