"""Cross-file taint step 0: the mechanical 'called from another file' proxy, on hand-written repos."""
from __future__ import annotations

from pathlib import Path

from scanner.evaluation.crossfile_proxy import analyse_pair, changed_regions, enclosing_functions


def _repo(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def _pair(tmp_path: Path, vuln: dict[str, str], fixed_file: str, fixed_text: str):
    v = _repo(tmp_path / "v", vuln)
    f = _repo(tmp_path / "f", {**vuln, fixed_file: fixed_text})
    return analyse_pair(v, f, [fixed_file], "p")


PY_HELPER = "import os\n\n\ndef run(cmd):\n    os.system('ls ' + cmd)\n\n\ndef other():\n    return 1\n"
PY_HELPER_FIXED = PY_HELPER.replace("os.system('ls ' + cmd)", "subprocess.run(['ls', cmd])")


def test_changed_regions_cover_changes_and_insertions():
    assert changed_regions(["a", "b", "c"], ["a", "B", "c"]) == [(2, 2)]
    assert changed_regions(["a", "b"], ["a", "x", "b"]) == [(1, 1)]
    assert changed_regions(["a", "b"], ["x", "a", "b"]) == [(1, 1)]
    assert changed_regions(["a", "b", "c"], ["a"]) == [(2, 3)]


def test_python_caller_in_another_file_is_yes(tmp_path):
    res = _pair(tmp_path, {"pkg/helper.py": PY_HELPER, "pkg/views.py": "from pkg.helper import run\n\nrun(x)\n"},
                "pkg/helper.py", PY_HELPER_FIXED)
    assert res.yes
    assert res.regions[0].functions == ["run"]
    assert res.regions[0].evidence == [{"function": "run", "file": "pkg/views.py", "line": 1}]


def test_relative_and_src_layout_imports_resolve(tmp_path):
    rel = _pair(tmp_path / "a", {"pkg/helper.py": PY_HELPER, "pkg/views.py": "from . import helper\nhelper.run(x)\n"},
                "pkg/helper.py", PY_HELPER_FIXED)
    src = _pair(tmp_path / "b", {"src/pkg/helper.py": PY_HELPER, "src/pkg/views.py": "import pkg.helper\npkg.helper.run(1)\n"},
                "src/pkg/helper.py", PY_HELPER_FIXED)
    assert rel.yes and src.yes


def test_name_without_import_test_callers_and_module_level_are_no(tmp_path):
    no_import = _pair(tmp_path / "a", {"pkg/helper.py": PY_HELPER, "pkg/other.py": "def run(x):\n    return x\n"},
                      "pkg/helper.py", PY_HELPER_FIXED)
    test_only = _pair(tmp_path / "b", {"pkg/helper.py": PY_HELPER, "tests/test_h.py": "from pkg.helper import run\n"},
                      "pkg/helper.py", PY_HELPER_FIXED)
    module_level = _pair(tmp_path / "c", {"pkg/conf.py": "DEBUG = True\n", "pkg/app.py": "from pkg.conf import DEBUG\n"},
                         "pkg/conf.py", "DEBUG = False\n")
    assert not no_import.yes and not test_only.yes and not module_level.yes
    assert module_level.regions[0].functions == []


def test_other_function_called_elsewhere_does_not_count(tmp_path):
    res = _pair(tmp_path, {"pkg/helper.py": PY_HELPER, "pkg/views.py": "from pkg.helper import other\nother()\n"},
                "pkg/helper.py", PY_HELPER_FIXED)
    assert not res.yes


def test_method_counts_by_class_name(tmp_path):
    vuln = "class Store:\n    def get(self, k):\n        return eval(k)\n"
    res = _pair(tmp_path, {"app/store.py": vuln, "app/api.py": "from app.store import Store\nStore().get(q)\n"},
                "app/store.py", vuln.replace("eval(k)", "k"))
    assert res.yes and res.regions[0].functions == ["Store.get"]


JS_LIB = ("const { execSync } = require('child_process');\n"
          "function lookup(host) {\n  return [1].map(function () {\n    return execSync('dig ' + host);\n  });\n}\n"
          "module.exports = { lookup };\n")


def test_js_anonymous_callback_takes_the_outer_name_and_relative_require_resolves(tmp_path):
    fixed = JS_LIB.replace("execSync('dig ' + host)", "execFileSync('dig', [host])")
    res = _pair(tmp_path, {"lib/dns.js": JS_LIB, "index.js": "const { lookup } = require('./lib/dns');\nlookup(h);\n"},
                "lib/dns.js", fixed)
    assert res.yes and res.regions[0].functions == ["lookup"]


def test_bare_package_import_does_not_resolve_but_tsconfig_alias_does(tmp_path):
    lib = "export function link(href: string) {\n  return '<a href=' + href + '>';\n}\n"
    fixed = lib.replace("'<a href=' + href + '>'", "escape(href)")
    bare = _pair(tmp_path / "a", {"src/utils/link.ts": lib, "src/app.ts": "import { link } from 'utils/link';\nlink(x);\n"},
                 "src/utils/link.ts", fixed)
    alias = _pair(tmp_path / "b", {
        "ui/tsconfig.json": '{\n  // comment\n  "compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}\n}\n',
        "ui/src/utils/link.ts": lib, "ui/src/app.ts": "import { link } from '@/utils/link';\nlink(x);\n"},
        "ui/src/utils/link.ts", fixed)
    assert not bare.yes and alias.yes


def test_enclosing_function_names_for_assigned_and_object_functions():
    src = ("exports.run = function (a) {\n  return a;\n};\n"
           "module.exports = {\n  resolve: function (h) {\n    return h;\n  }\n};\n"
           "const go = (x) => {\n  return x;\n};\n")
    assert enclosing_functions(src, "JavaScript", (2, 2)) == ["run"]
    assert enclosing_functions(src, "JavaScript", (6, 6)) == ["resolve"]
    assert enclosing_functions(src, "JavaScript", (10, 10)) == ["go"]


def test_insertion_after_a_blank_line_inside_a_function_finds_the_function():
    # a pure insertion is anchored on the line before it, which is often blank (bug found on agentscope)
    src = "def handler(name):\n    os.makedirs(d)\n\n    path = os.path.join(d, name)\n\n\nX = 1\n"
    assert enclosing_functions(src, "Python", (3, 3)) == ["handler"]
    assert enclosing_functions(src, "Python", (6, 6)) == []        # blank line between definitions


def test_the_proxy_is_deterministic(tmp_path):
    files = {"pkg/helper.py": PY_HELPER, "pkg/a.py": "from pkg.helper import run\n", "pkg/b.py": "from pkg import helper\n"}
    first = _pair(tmp_path / "a", files, "pkg/helper.py", PY_HELPER_FIXED)
    second = _pair(tmp_path / "b", files, "pkg/helper.py", PY_HELPER_FIXED)
    assert first == second
