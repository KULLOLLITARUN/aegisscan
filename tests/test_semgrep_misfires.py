"""Known mis-matches of two registry rules are dropped; real hits and doubtful cases are kept.

Also: when Semgrep hides the code behind "requires login", the finding's evidence is the real
source lines, not that placeholder.
"""
from pathlib import Path

from scanner.static_analysis.semgrep_runner import _is_known_misfire, _normalize

LOGGER_RULE = "python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure"
REDOS_RULE = "ajinabraham.njsscan.dos.regex_dos.regex_dos"


def _item(path: Path, rule: str, line: int = 1, message: str = "msg", lines: str = "requires login") -> dict:
    return {
        "check_id": rule,
        "path": str(path),
        "start": {"line": line, "col": 1},
        "end": {"line": line, "col": 10},
        "extra": {"severity": "WARNING", "message": message, "lines": lines, "metadata": {}},
    }


def _logger_msg(literal: str) -> str:
    return f'Detected a python logger call with a potential hardcoded secret "{literal}" being logged. Fix it.'


def _file(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


# ---- logger credential rule ------------------------------------------------------------------

def test_a_log_message_template_is_not_a_hardcoded_secret(tmp_path: Path) -> None:
    path = _file(tmp_path, "a.py", "log.info('x')\n")
    for literal in ("Gitleaks: %d secrets found in %s", "token {} refreshed", "key {name} rotated", "%-5.2f secrets"):
        assert _is_known_misfire(_item(path, LOGGER_RULE, message=_logger_msg(literal))), literal


def test_a_literal_without_a_placeholder_is_still_reported(tmp_path: Path) -> None:
    path = _file(tmp_path, "a.py", "log.info('x')\n")
    for literal in ("password=hunter2hunter2", "api_key: AKIAIOSFODNN7EXAMPLE", "token abc123"):
        assert not _is_known_misfire(_item(path, LOGGER_RULE, message=_logger_msg(literal))), literal


def test_a_logger_message_in_an_unexpected_shape_is_kept(tmp_path: Path) -> None:
    path = _file(tmp_path, "a.py", "x\n")
    assert not _is_known_misfire(_item(path, LOGGER_RULE, message="something else entirely"))


# ---- regex DoS rule --------------------------------------------------------------------------

def test_redos_match_on_a_line_with_no_regex_is_dropped(tmp_path: Path) -> None:
    path = _file(tmp_path, "api.js", "const res = await fetch(`/api/x?f=${encodeURIComponent(f)}`)\n")
    assert _is_known_misfire(_item(path, REDOS_RULE))


def test_redos_match_on_real_regex_use_is_kept(tmp_path: Path) -> None:
    for code in (
        "const re = new RegExp(req.query.q)\n",
        "if (/^(a+)+$/.test(userInput)) {}\n",
        "const m = value.match(pattern)\n",
        "const r = text.replace(userRegex, '')\n",
    ):
        path = _file(tmp_path, "r.js", code)
        assert not _is_known_misfire(_item(path, REDOS_RULE)), code


def test_redos_match_is_kept_when_the_code_cannot_be_read(tmp_path: Path) -> None:
    assert not _is_known_misfire(_item(tmp_path / "missing.js", REDOS_RULE))


def test_other_rules_are_never_dropped(tmp_path: Path) -> None:
    path = _file(tmp_path, "a.py", "eval(x)\n")
    assert not _is_known_misfire(_item(path, "python.lang.security.audit.eval-detected.eval-detected"))


# ---- evidence --------------------------------------------------------------------------------

def test_hidden_evidence_is_replaced_by_the_real_source_line(tmp_path: Path) -> None:
    path = _file(tmp_path, "a.py", "import os\nos.system(cmd)\nprint('done')\n")
    finding = _normalize(_item(path, "python.lang.security.audit.dangerous-system-call", line=2))
    assert finding.evidence == "os.system(cmd)"


def test_multi_line_matches_show_a_few_lines_only(tmp_path: Path) -> None:
    path = _file(tmp_path, "a.py", "".join(f"line{i}\n" for i in range(1, 30)))
    item = _item(path, "some.rule", line=2)
    item["end"] = {"line": 25, "col": 1}
    evidence = _normalize(item).evidence
    assert evidence.splitlines() == ["line2", "line3", "line4", "line5", "line6"]


def test_evidence_that_semgrep_does_show_is_kept(tmp_path: Path) -> None:
    path = _file(tmp_path, "a.py", "actual file text\n")
    assert _normalize(_item(path, "some.rule", lines="  shown by semgrep  ")).evidence == "shown by semgrep"


def test_unreadable_source_leaves_empty_evidence_not_the_placeholder(tmp_path: Path) -> None:
    assert _normalize(_item(tmp_path / "gone.py", "some.rule")).evidence == ""
