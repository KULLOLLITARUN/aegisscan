"""The HTML report: plain verdict, fix-first list, filters, no network calls, safe escaping."""
from __future__ import annotations

import re
from pathlib import Path

from scanner.models.finding import Finding, Severity
from scanner.models.scan import ScanResult
from scanner.reporting.html_report import _display_title, _finding_row, generate_html


def _f(severity=Severity.HIGH, category="injection", title="SQL injection", path="src/app.py", line=10, **kw) -> Finding:
    base = dict(
        file_path=Path(path), issue_type=title, category=category, severity=severity, confidence=0.8,
        line_start=line, line_end=line, evidence="code()", explanation="why", rule_source="semgrep",
    )
    base.update(kw)
    return Finding(**base)


def _render(tmp_path: Path, findings: list[Finding], **kw) -> str:
    out = tmp_path / "r.html"
    result = ScanResult(target_path=tmp_path, files_discovered=4, files_analyzed=3, findings=findings,
                        security_score=80.0, optimization_score=100.0, **kw)
    generate_html(result, out)
    return out.read_text(encoding="utf-8")


def test_the_report_makes_no_network_calls(tmp_path):
    page = _render(tmp_path, [_f()])
    assert "googleapis" not in page and "@import" not in page
    assert not re.search(r'<(?:script|link|img)[^>]+(?:src|href)="https?://', page)


def test_verdict_names_what_needs_attention(tmp_path):
    assert "2 Critical or High findings need attention first" in _render(
        tmp_path, [_f(Severity.HIGH), _f(Severity.CRITICAL, line=20)])
    assert "No Critical or High findings. 1 Medium finding to review" in _render(tmp_path, [_f(Severity.MEDIUM)])
    assert "No findings." in _render(tmp_path, [])


def test_an_unfinished_tool_is_stated_in_the_verdict(tmp_path):
    page = _render(tmp_path, [], static_tool_issues={"osv": "timed out"})
    assert "does not prove the code is clean" in page and "Incomplete:" in page


def test_fix_first_lists_security_findings_before_performance(tmp_path):
    perf = _f(Severity.HIGH, category="performance", title="N plus one", line=1)
    sec = _f(Severity.MEDIUM, title="Weak hash", line=2)
    page = _render(tmp_path, [perf, sec])
    first = page.split('<ol class="first">')[1].split("</ol>")[0]
    assert "Weak hash" in first and "N plus one" not in first


def test_findings_can_be_filtered(tmp_path):
    page = _render(tmp_path, [_f(), _f(Severity.LOW, category="performance", title="Loop", line=3)])
    for needle in ('id="q"', 'id="kind"', 'id="source"', 'data-sevchip="high"', 'data-sevchip="low"'):
        assert needle in page
    assert 'data-kind="performance"' in page and 'data-kind="security"' in page


def test_paths_are_shown_relative_to_the_scanned_folder(tmp_path):
    f = _f(path=str(tmp_path / "pkg" / "main.py"))
    assert "pkg/main.py:10" in _finding_row(f, 0, tmp_path)


def test_everything_from_the_scan_is_escaped(tmp_path):
    evil = '<script>alert(1)</script>"><img src=x onerror=alert(2)>'
    f = _f(title=evil, explanation=evil, evidence=evil, suggested_fix=evil, path="a<b>.py")
    page = _render(tmp_path, [f])
    body = page.split("<body>")[1].split("<script>")[0]   # the report's own script comes after the content
    assert "<img src=x" not in body and "alert(1)</script>" not in body
    assert "&lt;script&gt;alert(1)" in body


def test_only_a_plain_web_address_becomes_a_link(tmp_path):
    ok = _finding_row(_f(suggested_fix="https://bandit.readthedocs.io/en/1.9.4/x.html"), 0)
    assert 'href="https://bandit.readthedocs.io/en/1.9.4/x.html"' in ok and 'rel="noopener noreferrer"' in ok
    bad = _finding_row(_f(suggested_fix='javascript:alert(1)" onmouseover="x'), 0)
    assert "<a href=" not in bad.split('class="lbl">Suggested fix')[1]


def test_a_documentation_link_is_not_called_a_fix():
    ok = _finding_row(_f(suggested_fix="https://bandit.readthedocs.io/en/1.9.4/x.html"), 0)
    assert "Reference (documentation, not a fix)" in ok and "Suggested fix" not in ok


def test_a_generic_tool_title_is_replaced_by_its_message():
    f = _f(title="Blacklist", explanation="Standard pseudo-random generators are not suitable. More text here.")
    assert _display_title(f) == "Standard pseudo-random generators are not suitable."
    assert _display_title(_f(title="Hashlib", explanation="Use of weak MD5 hash for security. Consider x.")) == "Use of weak MD5 hash for security."
    assert _display_title(_f(title="SQL injection")) == "SQL injection"


def test_the_explanation_is_not_repeated_when_it_equals_the_title():
    card = _finding_row(_f(title="Same text", explanation="Same text"), 0)
    assert "Why it matters" not in card


def test_light_and_dark_and_print_are_supported(tmp_path):
    page = _render(tmp_path, [_f()])
    assert "prefers-color-scheme: dark" in page and "@media print" in page and 'id="theme"' in page
    assert "@media (max-width: 640px)" in page
