"""The HTML report shows each finding's fingerprint with a copy button and a ready [[suppress]] entry."""
import re
import tomllib
from html import unescape
from pathlib import Path

from scanner.models.finding import Finding, Severity
from scanner.models.scan import ScanResult
from scanner.reporting.html_report import generate_html


def _finding(fp: str | None) -> Finding:
    return Finding(file_path=Path("main.py"), issue_type="Command Injection", category="injection",
                   severity=Severity.HIGH, confidence=0.9, line_start=3, line_end=3,
                   evidence="os.system(x)", explanation="bad", rule_source="bandit", fingerprint=fp)


def _html(tmp_path: Path, *findings: Finding) -> str:
    out = tmp_path / "r.html"
    generate_html(ScanResult(target_path=tmp_path, findings=list(findings)), out)
    return out.read_text(encoding="utf-8")


def test_a_finding_shows_its_fingerprint_and_a_copyable_suppress_entry(tmp_path: Path) -> None:
    page = _html(tmp_path, _finding("3f9a1c07d2b84e55"))
    assert "3f9a1c07d2b84e55" in page
    m = re.search(r'<pre id="(suppress-\d+)">(.*?)</pre>', page, re.S)
    assert m, "the suppress entry is a <pre> a copy button can point at"
    assert f'data-copy="{m.group(1)}"' in page
    entry = unescape(m.group(2))
    assert entry.startswith("[[suppress]]\nfingerprint = \"3f9a1c07d2b84e55\"\nreason = \"\"")
    parsed = tomllib.loads(entry)["suppress"][0]
    assert parsed["fingerprint"] == "3f9a1c07d2b84e55" and parsed["reason"] == ""   # empty: hides nothing until filled in


def test_a_finding_without_a_fingerprint_shows_no_suppress_entry(tmp_path: Path) -> None:
    page = _html(tmp_path, _finding(None))
    assert "[[suppress]]" not in page
