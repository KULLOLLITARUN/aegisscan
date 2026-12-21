"""ReDoS checks (scanner/static_analysis/redos.py)."""
from __future__ import annotations

import pytest

from scanner.static_analysis.redos import analyze_regex, run_redos


@pytest.mark.parametrize("pattern,rule", [
    (r"(a+)+$", "RDS001"),
    (r"(\w+\.?)+$", "RDS001"),
    (r"(.*)*x", "RDS001"),
    (r"^([a-z0-9]+[._-]?)*@example", "RDS001"),
    (r"(a|aa)+c", "RDS002"),
    (r"(.|\n)*;", "RDS002"),
    (r"(x|xx|y)*z", "RDS002"),
    (r"\d+\d+x", "RDS003"),
    (r".*.*;", "RDS003"),
])
def test_vulnerable_patterns_are_flagged(pattern, rule):
    risk = analyze_regex(pattern)
    assert risk is not None and risk.rule == rule


@pytest.mark.parametrize("pattern", [
    r"(\w+\s)+",            # separator the repeat cannot match
    r"(foo|bar)+",
    r"(foo|fo)+",           # shared prefix but the rest cannot start a new iteration
    r"(.*)=(.*)",
    r"^\s+|\s+$",
    r"\s*,\s*",
    r"[a-z]+@[a-z]+\.com",
    r"^(\d+)(\.\d+)?$",
    r"^[\w.]+$",
    r"(?>a+)+",             # atomic group: no backtracking into it
    r"(a++)+",              # possessive quantifier
    r"(a+)+",               # a repeat that ends the pattern can never fail, so it cannot backtrack badly
    r"(.*)*",
    r"\s*(.+?)\s*=",        # quadratic in theory, but the repeats cover different characters
    r"\d+\d+",
    r"^[a-z]+(-[a-z]+)*$",  # the group must start with "-", so it cannot compete with the repeat before it
    r"\w+(\.\w+)*$",
    r"(unclosed",           # not a valid pattern: no result, no crash
    r"",
])
def test_safe_or_unparseable_patterns_are_quiet(pattern):
    assert analyze_regex(pattern) is None


def test_fullmatch_makes_a_trailing_repeat_able_to_fail():
    assert analyze_regex(r"(a+)+") is None
    assert analyze_regex(r"(a+)+", full=True) is not None


def test_exponential_is_medium_polynomial_is_low(tmp_path):
    (tmp_path / "a.py").write_text('import re\nre.compile(r"(a+)+$")\nre.search(r"\\d+\\d+x", s)\n', encoding="utf-8")
    found = {f.line_start: f for f in run_redos(tmp_path)}
    assert found[2].severity.value == "medium" and found[3].severity.value == "low"
    assert found[2].cwe == ["CWE-1333"] and found[2].rule_source == "aegis-redos"
    assert "RDS001" in found[2].explanation and "(a+)+$" in found[2].explanation


def test_python_only_reads_literal_patterns_from_re_calls(tmp_path):
    (tmp_path / "a.py").write_text(
        'import re\nre.compile(pattern)\nother.compile(r"(a+)+$")\nre.match(r"^[a-z]+$", s)\n', encoding="utf-8")
    assert run_redos(tmp_path) == []


def test_javascript_regex_literal(tmp_path):
    (tmp_path / "v.js").write_text(
        'const ok = /^[a-z]+$/;\nconst bad = /^(\\w+\\s?)*$/;\nconst named = /(?<y>\\d{4})-(?<m>\\d\\d)/;\n', encoding="utf-8")
    found = run_redos(tmp_path)
    assert [f.line_start for f in found] == [2]


def test_skips_vendored_dirs_and_respects_file_list(tmp_path):
    for d in ("node_modules", "src"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "x.py").write_text('import re\nre.compile(r"(a+)+$")\n', encoding="utf-8")
    assert {f.file_path.parent.name for f in run_redos(tmp_path)} == {"src"}
    assert run_redos(tmp_path, files=[]) == []


def test_syntax_error_file_is_skipped(tmp_path):
    (tmp_path / "bad.py").write_text("def (:\n", encoding="utf-8")
    assert run_redos(tmp_path) == []
