"""Honest patch labels: who wrote the patch, and does git accept it against the real file."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from scanner.llm import patcher
from scanner.llm.patcher import check_patch_applies, generate_patch_for_finding, patch_label
from scanner.models.finding import Finding, Severity
from scanner.providers.base import LLMResponse

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

GOOD = "--- a/app.py\n+++ b/app.py\n@@ -2,1 +2,1 @@\n-result = eval(user)\n+result = int(user)"
WRONG_LINE = "--- a/app.py\n+++ b/app.py\n@@ -2,1 +2,1 @@\n-result = something_else(user)\n+result = int(user)"


class FakeManager:
    def __init__(self, content: str = "", exc: Exception | None = None) -> None:
        self.is_available, self._content, self._exc = True, content, exc

    def complete(self, messages, **_kw):
        if self._exc:
            raise self._exc
        return LLMResponse(content=self._content, model="m", provider="groq")


@pytest.fixture
def finding(tmp_path: Path) -> Finding:
    src = tmp_path / "app.py"
    src.write_text("import os\nresult = eval(user)\nprint(result)\n", encoding="utf-8")
    return Finding(file_path=src, issue_type="eval", category="injection", severity=Severity.HIGH,
                   confidence=0.9, line_start=2, line_end=2, evidence="result = eval(user)",
                   explanation="e", rule_source="bandit")


@needs_git
def test_a_patch_that_matches_the_file_applies(finding):
    assert check_patch_applies(finding, GOOD) is True


@needs_git
def test_a_patch_for_lines_that_are_not_there_does_not_apply(finding):
    assert check_patch_applies(finding, WRONG_LINE) is False
    assert check_patch_applies(finding, "here is how to fix it: use int()") is False


@needs_git
def test_the_check_never_touches_the_real_file(finding):
    before = finding.file_path.read_text(encoding="utf-8")
    check_patch_applies(finding, GOOD)
    assert finding.file_path.read_text(encoding="utf-8") == before


def test_unknown_when_it_cannot_be_checked(finding, tmp_path, monkeypatch):
    finding.file_path = tmp_path / "gone.py"
    assert check_patch_applies(finding, GOOD) is None
    finding.file_path = tmp_path / "app.py"
    (tmp_path / "app.py").write_text("x\n", encoding="utf-8")
    monkeypatch.setattr(patcher.shutil, "which", lambda _name: None)
    assert check_patch_applies(finding, GOOD) is None


@needs_git
def test_llm_patch_is_labelled_llm_and_checked(finding):
    assert generate_patch_for_finding(finding, FakeManager(GOOD)) == GOOD
    assert (finding.patch_source, finding.patch_applies) == ("llm", True)


@needs_git
def test_llm_patch_that_does_not_apply_is_flagged(finding):
    generate_patch_for_finding(finding, FakeManager(WRONG_LINE))
    assert (finding.patch_source, finding.patch_applies) == ("llm", False)


def test_template_patch_is_labelled_template_when_there_is_no_provider(finding):
    generate_patch_for_finding(finding, None)
    assert finding.patch_source == "template"


def test_template_patch_is_labelled_template_when_the_provider_fails(finding):
    out = generate_patch_for_finding(finding, FakeManager(exc=RuntimeError("429")))
    assert out and finding.patch_source == "template"


def test_no_evidence_means_no_patch_and_no_label(finding):
    finding.evidence = "  "
    assert generate_patch_for_finding(finding, FakeManager(GOOD)) is None
    assert finding.patch_source is None


def test_label_text_says_what_it_is():
    assert patch_label("llm", True) == "Written by the AI model for this code; applies cleanly to the file"
    assert "Generic template" in patch_label("template", False)
    assert "does not apply cleanly" in patch_label("template", False)
    assert patch_label(None, None) == "Patch of unknown origin; not checked against the file"


def test_labels_reach_html_and_sarif(finding):
    from scanner.reporting.html_report import _finding_row
    from scanner.reporting.sarif_report import _result_from_finding

    finding.fix_patch, finding.patch_source, finding.patch_applies = GOOD, "template", False
    assert "Generic template" in _finding_row(finding, 0)
    props = _result_from_finding(finding, finding.file_path.parent)
    assert props["properties"]["patch_source"] == "template" and props["properties"]["patch_applies"] is False
    assert "Generic template" in props["fixes"][0]["description"]["text"]
    assert Finding.model_validate(finding.model_dump(mode="json")).patch_source == "template"


# ------------------------------------------------------------------ bare "@@" hunk headers
BARE = "--- a/app.py\n+++ b/app.py\n@@\n-result = eval(user)\n+result = int(user)\n+print('ok')"


def test_bare_hunk_header_gets_real_numbers(finding):
    out = patcher.fill_hunk_numbers(finding, BARE)
    assert "@@ -2,1 +2,2 @@" in out
    assert out.splitlines()[-2:] == ["+result = int(user)", "+print('ok')"]


@needs_git
def test_a_bare_header_patch_is_checked_after_the_numbers_are_filled(finding):
    assert check_patch_applies(finding, BARE) is False                       # git rejects a bare @@
    assert check_patch_applies(finding, patcher.fill_hunk_numbers(finding, BARE)) is True
    generate_patch_for_finding(finding, FakeManager(BARE))
    assert finding.patch_applies is True


def test_numbers_are_not_forced_when_the_lines_do_not_match_or_are_ambiguous(finding):
    wrong = BARE.replace("eval(user)", "nothing(user)")
    assert patcher.fill_hunk_numbers(finding, wrong) == wrong
    finding.file_path.write_text("a = 1\na = 1\n", encoding="utf-8")
    twice = "--- a/app.py\n+++ b/app.py\n@@\n-a = 1\n+a = 2"
    assert patcher.fill_hunk_numbers(finding, twice) == twice


def test_a_header_that_already_has_numbers_is_left_alone(finding):
    assert patcher.fill_hunk_numbers(finding, GOOD) == GOOD


@needs_git
@pytest.mark.parametrize("eol", [b"\n", b"\r\n"])
def test_patch_check_matches_the_files_own_line_endings(finding, eol):
    finding.file_path.write_bytes(eol.join([b"import os", b"result = eval(user)", b"print(result)", b""]))
    assert check_patch_applies(finding, GOOD) is True
    assert check_patch_applies(finding, WRONG_LINE) is False
