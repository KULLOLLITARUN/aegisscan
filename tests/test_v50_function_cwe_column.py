"""Benchmark v2, second scoring column: a finding in the function around a fix, with a CWE in the advisory's family.

The first column (+/-3 lines, any security finding) is unchanged; these tests only cover the column next to it.
"""
from __future__ import annotations

from pathlib import Path

from scanner.evaluation.v2_baseline import cwe_family, enclosing_span, pair_analysis, render_markdown, summarise
from scanner.evaluation.v2_tools import Source
from tests.test_benchmark_v2_baseline import _rec, _write

VULN = (
    "import os\n"
    "\n"
    "\n"
    "def handler(req):\n"
    "    path = req.args['p']\n"
    "    a = 1\n"
    "    b = 2\n"
    "    c = 3\n"
    "    d = 4\n"
    "    return open(path)\n"
)
# The fix adds a check right after the input is read: the sink (line 10) is 5 lines from the change.
FIXED = VULN.replace("    path = req.args['p']\n", "    path = req.args['p']\n    path = os.path.basename(path)\n")
REL = "app/views.py"


def _sources(cwes: tuple[str, ...] = ("CWE-22",)) -> list[Source]:
    common = {"url": "https://example.invalid/x", "commit": "0" * 40, "license": "MIT", "split": "dev", "files": (REL,)}
    return [Source(id="p-vuln", cwes=cwes, **common), Source(id="p-fix", **common)]


def _row(line: int, cwe: list[str], tool: str = "semgrep") -> dict:
    return {"file": REL, "line_start": line, "line_end": line, "tool": tool, "category": "path_traversal",
            "severity": "high", "confidence": 0.8, "cwe": cwe, "issue": "x", "audit": False}


def _cache(tmp_path: Path) -> Path:
    _write(tmp_path, "p-vuln", REL, VULN)
    _write(tmp_path, "p-fix", REL, FIXED)
    return tmp_path


def _combined(tmp_path: Path, vuln_rows: list[dict], fix_rows: list[dict], cwes=("CWE-22",)) -> dict:
    pa = pair_analysis(_cache(tmp_path), _sources(cwes), {"p-vuln": _rec(vuln_rows), "p-fix": _rec(fix_rows)})
    (pair,) = pa["pairs"]
    return pair["tools"]["combined"]


def test_family_groups_mitre_children_and_keeps_unknown_ids_alone():
    assert {"CWE-22", "CWE-23", "CWE-36", "CWE-73"} <= cwe_family(["CWE-22"])
    assert cwe_family(["CWE-918"]) == {"CWE-918"}
    assert cwe_family(["CWE-77"]) == cwe_family(["CWE-78"]) == {"CWE-77", "CWE-78", "CWE-88"}
    assert "CWE-78" not in cwe_family(["CWE-94"])   # code injection is not command injection
    assert cwe_family(["CWE-862", "CWE-918"]) == {"CWE-862", "CWE-918"}
    assert cwe_family([]) == frozenset()


def test_enclosing_span_takes_the_innermost_function_and_falls_back_to_the_window():
    spans = [(1, 20), (5, 9), (12, 18)]
    assert enclosing_span(spans, (6, 6), 3) == (5, 9)
    assert enclosing_span(spans, (8, 13), 3) == (5, 18)      # a hunk across two functions covers both
    assert enclosing_span(spans, (30, 31), 3) == (27, 34)     # outside every function: the +/-3 window
    assert enclosing_span([], (4, 4), 3) == (1, 7)


def test_sink_in_the_same_function_counts_in_the_second_column_only(tmp_path):
    t = _combined(tmp_path, [_row(10, ["CWE-22"])], [])
    assert t["hit"] is False                       # 5 lines from the change: outside the first column's window
    assert t["func_cwe_hit"] is True and t["func_cwe_silenced"] is True


def test_still_reported_in_the_fixed_function_is_a_hit_but_not_gone(tmp_path):
    t = _combined(tmp_path, [_row(10, ["CWE-22"])], [_row(11, ["CWE-23"])])
    assert t["func_cwe_hit"] is True and t["func_cwe_silenced"] is False


def test_unrelated_cwe_next_to_the_change_counts_only_in_the_first_column(tmp_path):
    t = _combined(tmp_path, [_row(6, ["CWE-327"])], [])
    assert t["hit"] is True
    assert t["func_cwe_hit"] is False


def test_finding_without_a_cwe_never_counts_in_the_second_column(tmp_path):
    t = _combined(tmp_path, [_row(10, [])], [])
    assert t["func_cwe_hit"] is False


def test_pair_without_advisory_cwe_is_left_out_of_the_second_column(tmp_path):
    cache = _cache(tmp_path)
    srcs = _sources(cwes=())
    recs = {"p-vuln": _rec([_row(10, ["CWE-22"])]), "p-fix": _rec([])}
    pa = pair_analysis(cache, srcs, recs)
    assert pa["pairs"][0]["tools"]["combined"]["func_cwe_hit"] is None
    d = summarise(srcs, recs, pa)["pair_detection"]["combined"]
    assert d["func_cwe_pairs"] == 0 and d["pairs"] == 1


def test_report_shows_both_columns_side_by_side(tmp_path):
    cache = _cache(tmp_path)
    srcs = _sources()
    recs = {"p-vuln": _rec([_row(10, ["CWE-22"])]), "p-fix": _rec([])}
    pa = pair_analysis(cache, srcs, recs)
    summ = summarise(srcs, recs, pa)
    assert summ["pair_detection"]["combined"]["func_cwe_hit"] == 1
    env = {"date_utc": "2026-12-09T00:00:00+00:00", "aegisscan_branch": "b", "aegisscan_commit": "0" * 40, "mode": "m",
           "os": "x", "machine": "y", "tools": {}, "manifest_sha256": "0", "local_semgrep_rules": {},
           "semgrep_registry_packs": {}, "working_tree_changes": []}
    md = render_markdown(env, srcs, recs, pa, summ)
    assert "Same function, CWE family (95% Wilson)" in md
    assert "| p | CWE-22 |" in md
    assert "Region hit (+/-3 lines)" in md          # the first column is still there
