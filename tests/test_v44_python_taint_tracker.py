"""Cross-file taint tracker, phase 1 (Python): hand-written fixture repos only.

These check that the code does what docs/CROSS_FILE_TAINT_DESIGN.md says. They are not detection results
and are never reported as quality.
"""
from __future__ import annotations

from pathlib import Path

from scanner.taint.python_tracker import analyse_repo


def _repo(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def _found(root: Path, **kw) -> set[tuple[str, str, int]]:
    """{(class, sink file, sink line)}"""
    return {(f.cls, f.sink_file, f.sink_line) for f in analyse_repo(root, **kw)}


VIEWS = """from flask import request
from . import helper


def edit():
    data = request.form.to_dict()
    helper.fetch(data["url"])
"""
HELPER = """import requests


def fetch(url):
    return requests.get(url, timeout=5)
"""


def test_request_value_reaches_a_sink_in_another_file(tmp_path):
    root = _repo(tmp_path, {"app/__init__.py": "", "app/views.py": VIEWS, "app/helper.py": HELPER})
    (f,) = analyse_repo(root)
    assert (f.cls, f.cwe, f.sink_file, f.sink_line) == ("ssrf", "CWE-918", "app/helper.py", 5)
    assert (f.source_file, f.source_line) == ("app/views.py", 6)
    assert [(s.file, s.line) for s in f.path] == [("app/views.py", 7)]   # one call hop


def test_value_returned_from_another_file_reaches_a_sink(tmp_path):
    root = _repo(tmp_path, {
        "db/query.py": "def build(name):\n    return \"SELECT * FROM t WHERE n = '\" + name + \"'\"\n",
        "db/api.py": ("from flask import request\nfrom db.query import build\n\n\n"
                      "def search(cur):\n    q = build(request.args['n'])\n    cur.execute(q)\n"),
    })
    assert _found(root) == {("sql_injection", "db/api.py", 7)}


def test_parameterised_sql_and_list_arguments_are_safe(tmp_path):
    root = _repo(tmp_path, {"a.py": (
        "import subprocess\nfrom flask import request\n\n\ndef view(cur):\n"
        "    n = request.args['n']\n"
        "    cur.execute('SELECT * FROM t WHERE n = %s', (n,))\n"
        "    subprocess.run(['ls', n])\n"
        "    subprocess.run('ls ' + n, shell=True)\n")})
    assert _found(root) == {("command_injection", "a.py", 9)}


def test_sanitizers_work_per_class(tmp_path):
    root = _repo(tmp_path, {"a.py": (
        "import os\nfrom flask import request\n\n\ndef view(cur):\n"
        "    n = os.path.basename(request.args['f'])\n"
        "    open('/srv/' + n)\n"
        "    cur.execute('SELECT ' + n)\n"
        "    i = int(request.args['i'])\n"
        "    os.system('sleep ' + str(i))\n")})
    assert _found(root) == {("sql_injection", "a.py", 8)}       # basename is no SQL sanitizer; int() is


def test_unresolved_call_stops_the_path(tmp_path):
    root = _repo(tmp_path, {"a.py": (
        "import os\nimport mystery\nfrom flask import request\n\n\ndef view():\n"
        "    x = mystery.clean(request.args['a'])\n    os.system(x)\n")})
    assert _found(root) == set()


def test_reassignment_clears_and_branches_join(tmp_path):
    root = _repo(tmp_path, {"a.py": (
        "import os\nfrom flask import request\n\n\ndef one():\n"
        "    x = request.args['a']\n    x = 'safe'\n    os.system(x)\n\n\n"
        "def two(c):\n    if c:\n        y = request.args['a']\n    else:\n        y = 'safe'\n    os.system(y)\n")})
    assert _found(root) == {("command_injection", "a.py", 16)}


def test_import_alias_method_on_self_and_string_building(tmp_path):
    root = _repo(tmp_path, {"svc.py": (
        "import requests as r\nfrom flask import request\n\n\nclass Client:\n"
        "    def go(self):\n        self.get(f\"http://{request.headers['Host']}/x\")\n\n"
        "    def get(self, url):\n        return r.get(url)\n")})
    assert _found(root) == {("ssrf", "svc.py", 10)}


def test_recursion_terminates(tmp_path):
    root = _repo(tmp_path, {"a.py": (
        "import os\nfrom flask import request\n\n\ndef a(x, n):\n    if n:\n        return b(x, n - 1)\n    return x\n\n\n"
        "def b(x, n):\n    return a(x, n)\n\n\ndef view():\n    os.system(a(request.args['c'], 3))\n")})
    # the cycle is cut (an in-progress function is an unknown call), and a() still returns x on its other branch
    assert _found(root) == {("command_injection", "a.py", 16)}


def _chain(n: int) -> dict[str, str]:
    files = {f"m{i}.py": f"from m{i + 1} import f{i + 1}\n\n\ndef f{i}(x):\n    f{i + 1}(x)\n" for i in range(1, n)}
    files[f"m{n}.py"] = f"import os\n\n\ndef f{n}(x):\n    os.system(x)\n"
    files["view.py"] = "from flask import request\nfrom m1 import f1\n\n\ndef view():\n    f1(request.args['c'])\n"
    return files


def test_depth_limit_is_respected(tmp_path):
    root = _repo(tmp_path, _chain(5))          # view -> f1 -> ... -> f5: 5 call hops
    assert _found(root, max_depth=4) == set()
    assert _found(root, max_depth=6) == {("command_injection", "m5.py", 5)}


def test_ambiguous_import_is_not_resolved_and_tests_are_ignored(tmp_path):
    root = _repo(tmp_path, {
        "a/helper.py": HELPER, "b/helper.py": HELPER,
        "views.py": "from flask import request\nimport helper\n\n\ndef v():\n    helper.fetch(request.args['u'])\n",
        "tests/test_x.py": "import os\nfrom flask import request\n\n\ndef t():\n    os.system(request.args['a'])\n",
    })
    assert _found(root) == set()


def test_output_is_deterministic(tmp_path):
    files = {"app/__init__.py": "", "app/views.py": VIEWS, "app/helper.py": HELPER, **_chain(3)}
    first = analyse_repo(_repo(tmp_path / "a", files))
    second = analyse_repo(_repo(tmp_path / "b", files))
    assert first == second and len(first) == 2


def test_input_in_path_or_query_of_a_literal_host_is_not_ssrf(tmp_path):
    safe = _repo(tmp_path / "safe", {"v.py": (
        "import requests\nfrom flask import request\n\n\ndef go():\n    lang = request.args['l']\n"
        "    return requests.post('https://api.example.com/t?to={}'.format(lang), json=[])\n")})
    risky = _repo(tmp_path / "risky", {"v.py": (
        "import requests\nfrom flask import request\n\n\ndef go():\n    host = request.args['h']\n"
        "    return requests.post('https://{}/t'.format(host), json=[])\n")})
    assert _found(safe) == set()
    assert {c for c, _, _ in _found(risky)} == {"ssrf"}


def test_literal_that_does_not_end_the_host_is_still_ssrf(tmp_path):
    for i, url in enumerate(("'https://api.example.com' + h", "'https://api.example.com{}'.format(h)",
                             "'https://a.example/' if x else h")):
        root = _repo(tmp_path / str(i), {"v.py": (
            "import requests\nfrom flask import request\n\n\ndef go(x):\n    h = request.args['h']\n"
            f"    return requests.get({url})\n")})
        assert {c for c, _, _ in _found(root)} == {"ssrf"}, url


def test_adjacent_literals_are_read_as_one_url(tmp_path):
    root = _repo(tmp_path, {"v.py": (
        "import requests\nfrom flask import request\n\n\ndef go():\n    h = request.args['h']\n"
        "    return requests.get('https://api.example.com'\n                        '/t?to={}'.format(h))\n")})
    assert _found(root) == set()
