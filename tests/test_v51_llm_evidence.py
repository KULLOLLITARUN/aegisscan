"""Evidence-backed LLM findings (docs/LLM_EVIDENCE_DESIGN.md): quotes are checked against the code that was sent,
the model can ask for functions once, and Groq is asked for strict JSON. No real model is called."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanner.llm.auditor import ContextIndex, LLMAuditor
from scanner.llm.evidence import Shown, locate, verify
from scanner.llm.schemas import RESPONSE_FORMAT, LLMFindingDraft, LLMResponseSchema
from scanner.models.chunk import CodeChunk
from scanner.providers.base import LLMProvider, LLMResponse
from scanner.providers.groq_provider import GroqProvider
from scanner.providers.manager import ProviderManager

VIEW = (
    "from flask import request\n"
    "\n"
    "def download():\n"
    "    name = request.args['file']\n"
    "    target = build(name)\n"
    "    return open(target).read()\n"
)
HELPER = (
    "def fetch(url):\n"
    "    token = 'sk-abcdefghijklmnopqrstuvwxyz0123'\n"
    "    return requests.get(url, headers={'t': token})\n"
)


@pytest.fixture(autouse=True)
def _no_pacing(monkeypatch):
    monkeypatch.setenv("AEGISSCAN_LLM_RPM", "6000")    # fake providers: no need to wait between requests


def _chunk(code: str = VIEW, path: str = "app/views.py", start: int = 1, name: str = "download") -> CodeChunk:
    return CodeChunk(file_path=Path(path), language="python", symbol_name=name, symbol_type="function",
                     line_start=start, line_end=start + code.count("\n"), code=code)


def _shown(code: str = VIEW, path: str = "app/views.py", start: int = 1) -> list[Shown]:
    return [Shown(Path(path), start, code, code)]


def _draft(**kw) -> LLMFindingDraft:
    base = {"kind": "path", "issue_type": "Path traversal", "severity": "high", "confidence": 0.9,
            "source_code": "name = request.args['file']", "path_code": ["target = build(name)"],
            "sink_code": "return open(target).read()", "why_unsafe": "no check on name"}
    return LLMFindingDraft(**{**base, **kw})


# ------------------------------------------------------------------ locate
def test_locate_ignores_whitespace_and_returns_the_real_line():
    loc = locate("name   =  request.args['file']", _shown(start=10))
    assert loc is not None and loc.line == 13 and loc.text == "name = request.args['file']"


def test_short_or_missing_quotes_never_match():
    assert locate("name", _shown()) is None
    assert locate("os.system(cmd)", _shown()) is None
    assert locate(None, _shown()) is None


def test_redacted_quote_is_placed_only_when_line_numbers_still_agree():
    original = "key = 'sk-abcdefghijklmnopqrstuvwxyz0123'\nrun(key)\n"
    sent = "key = '[REDACTED_API_KEY]'\nrun(key)\n"
    assert locate("key = '[REDACTED_API_KEY]'", [Shown(Path("a.py"), 5, sent, original)]).line == 5
    collapsed_orig = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\nx = load_key(k)\n"
    collapsed_sent = "[REDACTED_PRIVATE_KEY]\nx = load_key(k)\n"
    # found in the original first: still placed correctly
    assert locate("x = load_key(k)", [Shown(Path("a.py"), 1, collapsed_sent, collapsed_orig)]).line == 4
    assert locate("[REDACTED_PRIVATE_KEY]", [Shown(Path("a.py"), 1, collapsed_sent, collapsed_orig)]) is None


# ------------------------------------------------------------------ verify
def test_a_matching_trace_becomes_flow_steps_with_a_cwe():
    v = verify(_draft(), _shown(), root=Path("."))
    assert v.ok and v.sink.line == 6 and v.category == "path_traversal" and v.cwe == ("CWE-22",)
    assert [(s.role, s.line) for s in v.flow] == [("source", 4), ("call", 5), ("sink", 6)]
    assert v.flow[0].file == "app/views.py"


def test_invented_sink_or_step_is_rejected():
    assert verify(_draft(sink_code="os.remove(target_path)"), _shown()).reason == "sink not found in the code shown"
    assert not verify(_draft(path_code=["safe = sanitize(name)"]), _shown()).ok


def test_flow_kinds_need_a_source():
    assert verify(_draft(source_code=None), _shown()).reason == "no source quoted"
    assert verify(_draft(source_code="user = session.get('u')"), _shown()).reason == "source not found in the code shown"


def test_access_control_needs_the_missing_check_but_no_source():
    assert verify(_draft(kind="access_control", source_code=None, why_unsafe=""), _shown()).reason == "no missing check named"
    v = verify(_draft(kind="access_control", source_code=None, path_code=[], why_unsafe="no login check"), _shown())
    assert v.ok and v.cwe == ("CWE-862",) and [s.role for s in v.flow] == ["sink"]


def test_cwe_is_left_empty_when_the_sink_line_does_not_look_like_that_kind():
    v = verify(_draft(kind="sql"), _shown())       # open(...) is not a SQL call
    assert v.ok and v.cwe == () and v.category == "injection"


def test_unknown_kind_is_rejected():
    assert not verify(_draft(kind="crypto"), _shown()).ok   # not a kind: normalised to None


# ------------------------------------------------------------------ schema
def test_need_context_keeps_plain_identifiers_only():
    r = LLMResponseSchema.model_validate({"findings": None, "need_context": ["build", "os.path.join", "x; rm -rf /", 7, "a", "b", "c"]})
    assert r.findings == [] and r.need_context == ["build", "join", "a"]


def test_strict_schema_requires_every_property():
    item = RESPONSE_FORMAT["json_schema"]["schema"]["properties"]["findings"]["items"]
    assert set(item["required"]) == set(item["properties"]) and item["additionalProperties"] is False
    assert RESPONSE_FORMAT["json_schema"]["strict"] is True


# ------------------------------------------------------------------ auditor end to end
class _Scripted(LLMProvider):
    """Returns the scripted answers in order and records every request."""

    name = property(lambda self: "fake")
    is_available = property(lambda self: True)
    default_model = "fake-1"

    def __init__(self, *answers: dict) -> None:
        self.answers = [json.dumps(a) for a in answers]
        self.requests: list[dict] = []

    def complete(self, messages, model=None, max_tokens=2048, temperature=0.0, response_format=None):
        self.requests.append({"messages": messages, "response_format": response_format})
        return LLMResponse(content=self.answers.pop(0) if self.answers else '{"findings": []}', model="fake-1", provider="fake")


def _finding(**kw) -> dict:
    base = {"kind": "path", "issue_type": "Path traversal", "severity": "high", "confidence": 0.9,
            "source_code": "name = request.args['file']", "path_code": [], "sink_code": "return open(target).read()",
            "why_unsafe": "no check", "explanation": "x", "suggested_fix": None}
    return {**base, **kw}


def test_invented_evidence_is_dropped_and_counted():
    fake = _Scripted({"findings": [_finding(sink_code="os.remove(user_file)")], "need_context": []})
    aud = LLMAuditor(ProviderManager(providers=[fake]))
    assert aud.analyze_chunks([_chunk()], [], deep=True) == []
    assert aud.dropped == {"sink not found in the code shown": 1}
    assert fake.requests[0]["response_format"] == RESPONSE_FORMAT


def test_crypto_and_secret_remarks_from_the_llm_are_not_reported():
    old_style = {"issue_type": "Weak hash", "category": "crypto", "severity": "medium", "confidence": 0.9,
                 "evidence": "return open(target).read()", "explanation": "md5"}
    aud = LLMAuditor(ProviderManager(providers=[_Scripted({"findings": [old_style]})]))
    assert aud.analyze_chunks([_chunk()], [], deep=True) == []
    assert aud.dropped == {"no recognised kind": 1}


def test_a_performance_remark_still_needs_only_its_line():
    perf = _finding(kind="performance", issue_type="Query in a loop", source_code=None, why_unsafe="",
                    sink_code="target = build(name)")
    aud = LLMAuditor(ProviderManager(providers=[_Scripted({"findings": [perf], "need_context": []})]))
    (f,) = aud.analyze_chunks([_chunk()], [], deep=True)
    assert f.category == "performance" and f.line_start == 5 and f.cwe == [] and f.flow == []


def test_requested_function_is_sent_once_redacted_and_the_flow_can_cross_files(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISSCAN_LLM_WORKERS", "1")   # one worker: the view chunk gets the scripted answers
    helper = _chunk(HELPER, path=str(tmp_path / "app" / "net.py"), start=20, name="fetch")
    view = _chunk(VIEW.replace("open(target).read()", "fetch(target)"), path=str(tmp_path / "app" / "views.py"))
    second = _finding(kind="ssrf", issue_type="SSRF", path_code=["return fetch(target)"],
                      sink_code="return requests.get(url, headers={'t': token})")
    fake = _Scripted({"findings": [], "need_context": ["fetch", "unknown_fn"]}, {"findings": [second], "need_context": ["more"]})
    aud = LLMAuditor(ProviderManager(providers=[fake]), root=tmp_path)
    (f,) = aud.analyze_chunks([view, helper], [], deep=True)
    assert aud.context_rounds == 1                       # the second answer's need_context is ignored
    assert fake.requests[1]["messages"][-2]["role"] == "assistant"
    follow = fake.requests[1]["messages"][-1]["content"]
    assert "def fetch(url):" in follow and "sk-abcdefghijklmnopqrstuvwxyz0123" not in follow   # redacted
    assert "Not found in this repository: unknown_fn" in follow
    assert f.file_path == helper.file_path and f.line_start == 22 and f.cwe == ["CWE-918"]
    assert [(s.file, s.role) for s in f.flow] == [("app/views.py", "source"), ("app/views.py", "call"), ("app/net.py", "sink")]


def test_context_index_finds_definitions_and_callers_but_not_the_asker():
    a = _chunk("def build(n):\n    return n\n", name="build")
    b = _chunk("def other():\n    return build(1)\n", name="other")
    asking = _chunk(VIEW)
    found = ContextIndex([a, b, asking]).lookup("build", asking)
    assert found == [a, b]


# ------------------------------------------------------------------ Groq response format
class _FakeCompletions:
    def __init__(self, reject_format: bool) -> None:
        self.reject_format = reject_format
        self.calls: list[dict] = []

    def create(self, **kw):
        self.calls.append(kw)
        if "response_format" in kw and self.reject_format:
            raise RuntimeError("400 response_format json_schema is not supported for this model")
        msg = SimpleNamespace(content='{"findings": [], "need_context": []}')
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)], model=kw["model"], usage=None)


def _groq(monkeypatch, reject_format: bool) -> tuple[GroqProvider, _FakeCompletions]:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test")
    monkeypatch.setenv("AEGISSCAN_GROQ_MODELS", "m1")
    g = GroqProvider()
    comp = _FakeCompletions(reject_format)
    client = SimpleNamespace(api_key="gsk_test", chat=SimpleNamespace(completions=comp),
                             models=SimpleNamespace(list=lambda: SimpleNamespace(data=[SimpleNamespace(id="m1")])))
    monkeypatch.setattr(g, "_get_client", lambda: client)
    return g, comp


def test_groq_sends_the_response_format(monkeypatch):
    g, comp = _groq(monkeypatch, reject_format=False)
    assert g.complete([{"role": "user", "content": "x"}], response_format=RESPONSE_FORMAT).content
    assert comp.calls[0]["response_format"] == RESPONSE_FORMAT


def test_groq_retries_plain_once_and_remembers_a_model_that_rejects_the_format(monkeypatch):
    g, comp = _groq(monkeypatch, reject_format=True)
    assert g.complete([{"role": "user", "content": "x"}], response_format=RESPONSE_FORMAT).content
    assert ["response_format" in c for c in comp.calls] == [True, False]
    g.complete([{"role": "user", "content": "x"}], response_format=RESPONSE_FORMAT)
    assert ["response_format" in c for c in comp.calls] == [True, False, False]
