"""Bundled Python (Flask) taint rules: a request value reaches a sink through a variable (needs semgrep).

Each case is a small Flask file; the rules run once over all of them and a case passes when the
`aegis-py-taint-*` rules do (or do not) report it. Safe cases use the standard fix. The rules were
measured on the OWASP BenchmarkPython tune half (benchmarks/v2/OWASP_PYTHON.md); these cases pin
their behaviour on ordinary Flask code.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from scanner.static_analysis import semgrep_runner

_RULES = Path(semgrep_runner.__file__).parent / "rules" / "python_security.yml"
_SEMGREP = semgrep_runner._find_tool("semgrep")

_HEAD = "import flask\nfrom flask import Flask, request, redirect, make_response\napp = Flask(__name__)\n\n"


def _view(body: str) -> str:
    lines = "\n".join("    " + line for line in body.splitlines())
    return _HEAD + "@app.route('/x', methods=['GET', 'POST'])\ndef view():\n" + lines + "\n"


CASES = [
    # (marker, source, expected rule suffix or None)
    ("xss_return", _view("n = request.args.get('name')\nreturn 'Hello ' + n"), "py-taint-flask-reflected-xss"),
    ("xss_buffer", _view("out = ''\nn = request.form['name']\nout += f'<p>{n}</p>'\nreturn out"),
     "py-taint-flask-reflected-xss"),
    ("xss_make_response", _view("n = request.cookies.get('c')\nreturn make_response('Hi ' + n)"),
     "py-taint-flask-reflected-xss"),
    ("xss_escaped", _view("import markupsafe\nn = markupsafe.escape(request.args.get('name'))\nreturn 'Hello ' + n"),
     None),
    ("xss_int", _view("n = int(request.args.get('id'))\nreturn f'id {n}'"), None),
    ("xss_not_request", _view("n = lookup()\nreturn 'Hello ' + n"), None),
    ("xss_helper_not_a_view", _HEAD + "def helper():\n    return request.args.get('n')\n", None),
    ("path_open", _view("f = request.args.get('file')\nreturn open('/srv/' + f).read()"),
     "py-taint-flask-path-traversal"),
    ("path_pathlib", _view("import pathlib\nf = request.form.get('f')\np = pathlib.Path('/srv') / f\n"
                           "return p.read_text()"), "py-taint-flask-path-traversal"),
    ("path_basename", _view("import os\nf = os.path.basename(request.args.get('file'))\n"
                            "return open('/srv/' + f).read()"), None),
    ("path_literal", _view("return open('/srv/index.html').read()"), None),
    ("xpath_lxml", _view("import lxml.etree\nq = request.args.get('q')\nroot = lxml.etree.parse('d.xml')\n"
                         "return str(root.xpath(\"//user[name='\" + q + \"']\"))"), "py-taint-xpath-injection"),
    ("xpath_int", _view("import lxml.etree\nq = int(request.args.get('q'))\nroot = lxml.etree.parse('d.xml')\n"
                        "return str(len(root.xpath(f'//user[{q}]')))"), None),
    ("ldap_search", _view("import ldap3\nu = request.args.get('u')\nconn = ldap3.Connection('s')\n"
                          "conn.search('dc=x', '(uid=' + u + ')')\nreturn 'ok'"), "py-taint-ldap-injection"),
    ("ldap_escaped", _view("import ldap3\nfrom ldap3.utils.conv import escape_filter_chars\n"
                           "u = escape_filter_chars(request.args.get('u'))\nconn = ldap3.Connection('s')\n"
                           "conn.search('dc=x', '(uid=' + u + ')')\nreturn 'ok'"), None),
    ("re_search_is_not_ldap", _view("import re\nu = request.args.get('u')\nm = re.search('a+', u)\n"
                                    "return 'yes' if m else 'no'"), None),
    ("redirect_var", _view("nxt = request.args.get('next')\nreturn redirect(nxt)"), "py-taint-flask-open-redirect"),
    ("redirect_url_for", _view("return redirect(flask.url_for('index'))"), None),
    ("cmd_shell", _view("import subprocess\nh = request.args.get('host')\nsubprocess.run('ping ' + h, shell=True)\n"
                        "return 'ok'"), "py-taint-flask-command-injection"),
    ("cmd_os_system", _view("import os\nh = request.form['h']\nos.system(f'ping {h}')\nreturn 'ok'"),
     "py-taint-flask-command-injection"),
    ("cmd_quoted", _view("import os, shlex\nh = shlex.quote(request.form['h'])\nos.system('ping ' + h)\n"
                         "return 'ok'"), None),
    ("cmd_constant", _view("import subprocess\nsubprocess.run('uptime', shell=True)\nreturn 'ok'"), None),
    ("code_eval", _view("x = request.args.get('x')\nr = eval(x)\nreturn 'ok'"), "py-taint-flask-code-injection"),
    ("code_eval_constant", _view("r = eval('1 + 1')\nreturn 'ok'"), None),
    ("sql_fstring", _view("u = request.args.get('u')\ncur = db.cursor()\n"
                          "cur.execute(f\"SELECT * FROM t WHERE u = '{u}'\")\nreturn 'ok'"),
     "py-taint-flask-sql-injection"),
    ("sql_parameter", _view("u = request.args.get('u')\ncur = db.cursor()\n"
                            "cur.execute('SELECT * FROM t WHERE u = ?', (u,))\nreturn 'ok'"), None),
    ("deser_pickle", _view("import pickle\nd = pickle.loads(request.get_data())\nreturn 'ok'"),
     "py-taint-flask-unsafe-deserialization"),
    ("deser_yaml_loader", _view("import yaml\nd = yaml.load(request.form['y'], Loader=yaml.Loader)\nreturn 'ok'"),
     "py-taint-flask-unsafe-deserialization"),
    ("deser_yaml_safe", _view("import yaml\nd = yaml.load(request.form['y'], Loader=yaml.SafeLoader)\n"
                              "e = yaml.safe_load(request.form['z'])\nreturn 'ok'"), None),
    ("cookie_insecure", _view("r = make_response('x')\nr.set_cookie('k', 'v', secure=False, httponly=True)\n"
                              "return r"), "py-flask-cookie-without-secure"),
    ("cookie_missing_secure", _view("r = make_response('x')\nr.set_cookie('k', 'v')\nreturn r"),
     "py-flask-cookie-without-secure"),
    ("cookie_secure", _view("r = make_response('x')\nr.set_cookie('k', 'v', secure=True, httponly=True)\nreturn r"),
     None),
]


@pytest.fixture(scope="module")
def scan(tmp_path_factory) -> dict[str, set[str]]:
    """{case marker (file stem): ids of the bundled Python taint rules that fired on it}."""
    if _SEMGREP is None:
        pytest.skip("semgrep not installed")
    root = tmp_path_factory.mktemp("pytaint")
    for marker, src, _ in CASES:
        (root / f"{marker}.py").write_text(src, encoding="utf-8")
    proc = subprocess.run(
        # --project-root as the runner does: else Semgrep finds an enclosing git repo (a home folder
        # under %TEMP%) and walks all of it, minutes per run.
        [_SEMGREP, "--config", str(_RULES), "--json", "--quiet", "--metrics=off",
         "--project-root", str(root), str(root)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600,
    )
    data = json.loads(proc.stdout)
    assert not data["errors"], data["errors"][:1]
    out: dict[str, set[str]] = {}
    for r in data["results"]:
        out.setdefault(Path(r["path"]).stem, set()).add(r["check_id"].split(".")[-1].removeprefix("aegis-"))
    return out


@pytest.mark.parametrize("marker, expected", [(m, e) for m, _, e in CASES if e])
def test_request_value_reaching_a_sink_is_flagged(scan, marker, expected):
    assert scan.get(marker) == {expected}


@pytest.mark.parametrize("marker", [m for m, _, e in CASES if e is None])
def test_standard_fixes_and_non_request_values_are_not_flagged(scan, marker):
    assert scan.get(marker, set()) == set()


def test_every_rule_carries_a_cwe_confidence_and_no_audit_label():
    import yaml

    rules = yaml.safe_load(_RULES.read_text(encoding="utf-8"))["rules"]
    taint = {r["id"] for r in rules if r.get("mode") == "taint"}
    assert taint == {
        "aegis-py-taint-flask-reflected-xss", "aegis-py-taint-flask-path-traversal", "aegis-py-taint-xpath-injection",
        "aegis-py-taint-ldap-injection", "aegis-py-taint-flask-open-redirect", "aegis-py-taint-flask-command-injection",
        "aegis-py-taint-flask-code-injection", "aegis-py-taint-flask-sql-injection",
        "aegis-py-taint-flask-unsafe-deserialization"}
    for r in rules:
        assert r["metadata"]["cwe"].startswith("CWE-")
        assert r["metadata"]["aegis_confidence"] == ("0.75" if r["id"] in taint else "0.80")
        assert "subcategory" not in r["metadata"]      # bundled rules claim a vulnerability, never an audit note
