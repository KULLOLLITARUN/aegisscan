"""ReDoS tie-in for the cross-file taint tracker: a request value reaching an exponential regex."""
from __future__ import annotations

from pathlib import Path

from scanner.taint.python_tracker import REDOS, analyse_repo
from scanner.taint.runner import run_aegis_taint

BAD = r"^(\w+\s?)*$"


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for name, body in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return tmp_path


def _hits(tmp_path: Path):
    return [f for f in analyse_repo(tmp_path) if f.cls == REDOS]


def test_request_value_into_vulnerable_re_call(tmp_path):
    _repo(tmp_path, {"app.py": f'import re\nfrom flask import request\n\ndef h():\n    name = request.args["n"]\n    return re.match(r"{BAD}", name)\n'})
    (hit,) = _hits(tmp_path)
    assert (hit.sink_file, hit.sink_line, hit.source_line, hit.cwe) == ("app.py", 6, 5, "CWE-1333")
    assert "RDS001" in hit.detail


def test_module_level_compiled_pattern(tmp_path):
    _repo(tmp_path, {"app.py": f'import re\nfrom flask import request\nPAT = re.compile(r"{BAD}")\n\ndef h():\n    return PAT.match(request.form["x"])\n'})
    (hit,) = _hits(tmp_path)
    assert hit.sink_line == 6 and "app.py:3" in hit.detail


def test_pattern_defined_in_another_file(tmp_path):
    _repo(tmp_path, {
        "patterns.py": f'import re\nNAME = re.compile(r"{BAD}")\n',
        "app.py": "from flask import request\nfrom patterns import NAME\n\ndef h():\n    return NAME.search(request.args['n'])\n",
        "app2.py": "import patterns\nfrom flask import request\n\ndef h():\n    return patterns.NAME.fullmatch(request.args['n'])\n",
    })
    hits = _hits(tmp_path)
    assert {h.sink_file for h in hits} == {"app.py", "app2.py"}
    assert all("patterns.py:2" in h.detail for h in hits)


def test_value_passed_through_a_helper_function(tmp_path):
    _repo(tmp_path, {"app.py": (
        f'import re\nfrom flask import request\n\ndef check(s):\n    return re.search(r"{BAD}", s)\n\n'
        "def h():\n    return check(request.args['q'])\n")})
    (hit,) = _hits(tmp_path)
    assert hit.sink_line == 5 and len(hit.path) == 1


def test_local_compile_and_sub_subject_index(tmp_path):
    _repo(tmp_path, {"app.py": (
        f'import re\nfrom flask import request\n\ndef h():\n    p = re.compile(r"{BAD}")\n    p.sub("-", request.args["a"])\n'
        f'    return re.sub(r"{BAD}", "-", request.args["b"])\n')})
    assert sorted(h.sink_line for h in _hits(tmp_path)) == [6, 7]


def test_safe_pattern_constant_input_and_sanitizer_are_quiet(tmp_path):
    _repo(tmp_path, {"app.py": (
        f'import re\nfrom flask import request\n\ndef safe():\n    return re.match(r"^[a-z]+$", request.args["x"])\n\n'
        f'def const():\n    return re.match(r"{BAD}", "fixed text")\n\n'
        f'def pattern_from_user():\n    return re.match(request.args["p"], "text")\n\n'
        f'def cast():\n    return re.match(r"{BAD}", str(int(request.args["n"])))\n\n'
        f'def verbose():\n    return re.compile(r"^ (\\w+ \\s?)* $", re.VERBOSE).match(request.args["x"])\n')})
    assert _hits(tmp_path) == []


def test_verbose_flag_changes_the_pattern_so_it_is_not_judged(tmp_path):
    _repo(tmp_path, {"app.py": (
        'import re\nfrom flask import request\nPAT = re.compile(r"^ (\\w+ \\s?)* $", re.VERBOSE)\n\n'
        'def h():\n    return PAT.match(request.args["x"])\n')})
    assert _hits(tmp_path) == []


def test_runner_reports_high_severity_with_flow(tmp_path):
    _repo(tmp_path, {"app.py": f'import re\nfrom flask import request\n\ndef h():\n    return re.match(r"{BAD}", request.args["n"])\n'})
    (f,) = [x for x in run_aegis_taint(tmp_path) if x.cwe == ["CWE-1333"]]
    assert f.severity.value == "high" and f.category == "other" and f.rule_source == "aegis-taint"
    assert [s.role for s in f.flow] == ["source", "sink"]
    assert "backtracks exponentially" in f.explanation
