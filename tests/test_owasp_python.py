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


# --------------------------------------------------------------------------- tune / held-out split
from scanner.evaluation.owasp_python import (  # noqa: E402
    load_split,
    log_heldout,
    make_split,
    select,
    write_split,
)


def _many():
    out = []
    for cat, real_n, safe_n in (("hash", 7, 8), ("sqli", 3, 2), ("xss", 1, 0)):
        out += [Case(f"{cat}R{i}", cat, True, "CWE-79") for i in range(real_n)]
        out += [Case(f"{cat}S{i}", cat, False, "CWE-79") for i in range(safe_n)]
    return out


def test_split_is_stratified_disjoint_complete_and_deterministic():
    cases = _many()
    s = make_split(cases)
    assert set(s["tune"]).isdisjoint(s["heldout"])
    assert set(s["tune"]) | set(s["heldout"]) == {c.name for c in cases}
    for cat, real in {(c.category, c.real) for c in cases}:
        group = [c.name for c in cases if (c.category, c.real) == (cat, real)]
        in_tune = sum(n in s["tune"] for n in group)
        assert in_tune == (len(group) + 1) // 2          # each stratum split in half, odd extra to tune
    assert make_split(list(reversed(cases))) == s       # input order does not matter
    assert make_split(cases, seed=1) != s                # the seed does


def test_split_file_is_made_once_and_tied_to_the_answer_key(tmp_path):
    key = _key(tmp_path, "T1,sqli,true,89\nT2,sqli,false,89\nT3,sqli,true,89\n")
    cases = load_answer_key(key)
    split_path = tmp_path / "split.json"
    write_split(key, cases, split_path)
    with pytest.raises(FileExistsError):
        write_split(key, cases, split_path)
    loaded = load_split(key, split_path)
    assert loaded["tune"] | loaded["heldout"] == {"T1", "T2", "T3"}
    key.write_text("T1,sqli,false,89\nT2,sqli,false,89\nT3,sqli,true,89\n", encoding="utf-8")
    with pytest.raises(ValueError, match="answer key changed"):
        load_split(key, split_path)


def test_missing_split_file_says_how_to_create_it(tmp_path):
    with pytest.raises(FileNotFoundError, match="--make-split"):
        load_split(_key(tmp_path, "T1,sqli,true,89\n"), tmp_path / "none.json")


def test_select_returns_one_half_and_all_needs_no_split():
    cases = _many()
    s = {k: frozenset(v) for k, v in make_split(cases).items()}
    assert {c.name for c in select(cases, s, "tune")} == s["tune"]
    assert {c.name for c in select(cases, s, "heldout")} == s["heldout"]
    assert select(cases, None, "all") == cases
    with pytest.raises(ValueError):
        select(cases, None, "tune")
    with pytest.raises(ValueError, match="not in the answer key"):
        select(cases[:-1], {"tune": s["tune"] | {cases[-1].name}, "heldout": s["heldout"]}, "tune")


def test_every_heldout_scoring_is_appended_to_the_log(tmp_path):
    log = tmp_path / "log.md"
    env = {"recorded": "2026-12-05T00:00:00+00:00", "branch": "b", "commit": "c", "tools": {}}
    card = scorecard(CASES, {"raw": [], "combined": []})
    log_heldout(card, env, len(CASES), log)
    log_heldout(card, env, len(CASES), log)
    rows = [line for line in log.read_text(encoding="utf-8").splitlines() if line.startswith("| 20") and "| 2026-12-05T00:00:00+00:00 |" in line]
    assert len(rows) == 2
    assert "never used to choose a rule change" in log.read_text(encoding="utf-8")


def test_report_names_the_half_it_scored():
    rec = {"status": "ok", "seconds": 1.0, "raw": [], "combined": [], "tool_issues": {}}
    env = {"recorded": "r", "branch": "b", "commit": "c", "tools": {}}
    md = render_markdown(CASES, rec, scorecard(CASES, rec), env, "tune")
    assert md.startswith("# OWASP BenchmarkPython scorecard (static mode) - tune half")
    assert "judged on this half only" in md
