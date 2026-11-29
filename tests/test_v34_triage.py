"""Advisory LLM triage: labels only, privacy-safe, and never fatal."""
from __future__ import annotations

import json
from pathlib import Path

from scanner.llm import triage
from scanner.llm.triage import build_triage_prompt, parse_verdicts, triage_findings
from scanner.models.finding import Finding, Severity
from scanner.providers.base import LLMResponse


class FakeManager:
    def __init__(self, content: str = "", available: bool = True, exc: Exception | None = None) -> None:
        self.is_available = available
        self._content, self._exc = content, exc
        self.calls: list[list[dict]] = []

    def complete(self, messages, **_kw):
        self.calls.append(messages)
        if self._exc:
            raise self._exc
        return LLMResponse(content=self._content, model="m", provider="groq")


def _finding(path: Path, line: int = 2, severity: Severity = Severity.HIGH, source: str = "bandit",
             explanation: str = "uses eval") -> Finding:
    return Finding(
        file_path=path, issue_type="eval use", category="injection", severity=severity,
        confidence=0.9, line_start=line, line_end=line, evidence="eval(x)",
        explanation=explanation, rule_source=source,
    )


def _src(tmp_path: Path) -> Path:
    p = tmp_path / "app.py"
    p.write_text("import os\nresult = eval(user)\nprint(result)\n", encoding="utf-8")
    return p


def _reply(*verdicts: tuple[int, str, str]) -> str:
    return json.dumps({"verdicts": [{"id": i, "verdict": v, "reason": r} for i, v, r in verdicts]})


def test_verdict_is_attached_and_finding_kept(tmp_path):
    f = _finding(_src(tmp_path))
    mgr = FakeManager(_reply((1, "likely_false_positive", "input is a constant")))
    assert triage_findings([f], mgr) == 1
    assert f.triage_verdict == "likely_false_positive"
    assert f.triage_reason == "input is a constant"
    assert f.severity == Severity.HIGH and f.confidence == 0.9   # advisory: nothing else changes


def test_no_provider_means_no_call_and_no_label(tmp_path):
    f = _finding(_src(tmp_path))
    assert triage_findings([f], None) == 0
    mgr = FakeManager(available=False)
    assert triage_findings([f], mgr) == 0
    assert mgr.calls == [] and f.triage_verdict is None


def test_provider_error_never_fails_the_scan(tmp_path):
    f = _finding(_src(tmp_path))
    assert triage_findings([f], FakeManager(exc=RuntimeError("rate limited"))) == 0
    assert f.triage_verdict is None


def test_llm_and_info_findings_are_not_sent(tmp_path):
    p = _src(tmp_path)
    mgr = FakeManager(_reply((1, "likely_real", "x")))
    llm = _finding(p, source="llm")
    info = _finding(p, severity=Severity.INFO)
    assert triage_findings([llm, info], mgr) == 0
    assert mgr.calls == []


def test_parse_drops_malformed_entries():
    content = json.dumps({"verdicts": [
        {"id": 1, "verdict": "likely_real", "reason": "ok"},
        {"id": 1, "verdict": "unsure", "reason": "duplicate id loses"},
        {"id": 9, "verdict": "likely_real", "reason": "out of range"},
        {"id": 2, "verdict": "definitely", "reason": "bad verdict"},
        {"id": True, "verdict": "likely_real"},
        "junk",
    ]})
    assert parse_verdicts(content, 2) == {1: ("likely_real", "ok")}
    assert parse_verdicts("not json", 2) == {}
    assert parse_verdicts('{"verdicts": 5}', 2) == {}


def test_parse_accepts_code_fences_and_truncates_reason():
    body = "```json\n" + _reply((1, "unsure", "a" * 500)) + "\n```"
    verdict, reason = parse_verdicts(body, 1)[1]
    assert verdict == "unsure" and len(reason) == triage.MAX_REASON


def test_prompt_redacts_secrets_and_hides_local_folders(tmp_path):
    secret_line = 'password = "hunter2hunter2hunter2"'
    p = tmp_path / "cfg.py"
    p.write_text(f"x = 1\n{secret_line}\ny = 2\n", encoding="utf-8")
    f = _finding(p, line=2, explanation=f"hardcoded {secret_line}")
    prompt = build_triage_prompt(p.name, [f], p.read_text().splitlines(), "standard")
    assert "hunter2hunter2hunter2" not in prompt
    assert str(tmp_path) not in prompt
    assert "cfg.py" in prompt


def test_prompt_marks_code_as_untrusted_with_random_fence(tmp_path):
    p = _src(tmp_path)
    lines = p.read_text().splitlines()
    a = build_triage_prompt(p.name, [_finding(p)], lines, "standard")
    b = build_triage_prompt(p.name, [_finding(p)], lines, "standard")
    fence = [ln for ln in a.splitlines() if ln.startswith("<<<CODE-")][0]
    assert fence not in b


def test_request_budget_and_worst_first(tmp_path, monkeypatch):
    monkeypatch.setattr(triage, "MAX_REQUESTS", 1)
    low_file, high_file = tmp_path / "low.py", tmp_path / "high.py"
    for p in (low_file, high_file):
        p.write_text("a\nb\nc\n", encoding="utf-8")
    low = _finding(low_file, severity=Severity.LOW)
    high = _finding(high_file, severity=Severity.CRITICAL)
    mgr = FakeManager(_reply((1, "likely_real", "x")))
    assert triage_findings([low, high], mgr) == 1
    assert high.triage_verdict == "likely_real" and low.triage_verdict is None
    assert len(mgr.calls) == 1


def test_missing_file_is_skipped(tmp_path):
    f = _finding(tmp_path / "gone.py")
    mgr = FakeManager(_reply((1, "likely_real", "x")))
    assert triage_findings([f], mgr) == 0 and mgr.calls == []


def test_label_appears_in_html_and_sarif(tmp_path):
    from scanner.reporting.html_report import _finding_row
    from scanner.reporting.sarif_report import _result_from_finding  # noqa: PLC0415

    f = _finding(_src(tmp_path))
    f.triage_verdict, f.triage_reason = "likely_false_positive", "constant input <b>"
    row = _finding_row(f, 0)
    assert "Likely false positive" in row and "&lt;b&gt;" in row
    props = _result_from_finding(f, f.file_path.parent)["properties"]
    assert props["triage_verdict"] == "likely_false_positive"
