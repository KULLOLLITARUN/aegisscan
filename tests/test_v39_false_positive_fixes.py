"""False-positive fixes found by labelling findings on two apps the scanner was never tuned on."""
from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from scanner.intelligence.context import soften_bandit_false_alarms
from scanner.models.finding import Finding, Severity
from scanner.static_analysis import semgrep_runner
from scanner.static_analysis.minified import looks_minified
from scanner.static_analysis.optimization_runner import analyze_file


# ------------------------------------------------------------------ minified files
def test_minified_detection():
    assert looks_minified("var a=1;" * 600)                                   # one long line
    assert looks_minified("\n".join("x" * 300 for _ in range(20)))            # long lines throughout
    assert not looks_minified("def f():\n    return 1\n" * 200)               # ordinary code
    assert not looks_minified("a" * 500)                                      # too short to judge


def test_the_js_optimizer_skips_a_minified_bundle(tmp_path):
    pytest.importorskip("tree_sitter")
    from scanner.static_analysis.optimization_js import analyze_js_file

    loop = "for(var i=0;i<n;i++){s+=x[i];}"
    plain = tmp_path / "app.js"
    plain.write_text("function f(x,n){\n  var s='';\n  " + loop + "\n  return s;\n}\n", encoding="utf-8")
    assert [f.issue_type for f in analyze_js_file(plain)] == ["String concatenation in loop"]   # same loop, normal file
    bundle = tmp_path / "loader.js"
    bundle.write_text("function f(x,n){var s='';" + loop + "return s;}" + ("var z=1;" * 400), encoding="utf-8")
    assert analyze_js_file(bundle) == []


# ------------------------------------------------------------------ N+1 over a small literal
def _n_plus_one(tmp_path: Path, source: str) -> list[str]:
    path = tmp_path / "m.py"
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    return [f.issue_type for f in analyze_file(path) if "N+1" in f.issue_type]


def test_a_loop_over_a_small_literal_list_is_not_an_n_plus_one(tmp_path):
    assert _n_plus_one(tmp_path, """
        users = [("a", "1"), ("b", "2")]
        def seed(c):
            for u, p in users:
                c.execute("INSERT INTO t VALUES (?, ?)", (u, p))
    """) == []
    assert _n_plus_one(tmp_path, """
        def seed(c):
            for i in range(5):
                c.execute("INSERT INTO t VALUES (?)", (i,))
    """) == []
    assert _n_plus_one(tmp_path, """
        def seed(c):
            for u in ("a", "b"):
                c.execute("SELECT 1")
    """) == []


def test_loops_of_unknown_or_large_size_are_still_flagged(tmp_path):
    assert _n_plus_one(tmp_path, """
        def load(c, rows):
            for r in rows:
                c.execute("SELECT 1")
    """)
    assert _n_plus_one(tmp_path, """
        def load(c):
            for i in range(100000):
                c.execute("SELECT 1")
    """)
    assert _n_plus_one(tmp_path, """
        def load(c, groups):
            for g in groups:
                for i in range(3):
                    c.execute("SELECT 1")
    """)


def test_a_name_that_is_rebound_to_something_unknown_stops_counting_as_small(tmp_path):
    assert _n_plus_one(tmp_path, """
        users = [("a", "1")]
        users = load_all_users()
        def seed(c):
            for u in users:
                c.execute("SELECT 1")
    """)


# ------------------------------------------------------------------ public key paths in /tmp
def _tmp_finding(line: str) -> Finding:
    return Finding(file_path=Path("k.py"), issue_type="Hardcoded Tmp Directory", category="best_practices",
                   severity=Severity.MEDIUM, confidence=0.5, line_start=12, line_end=12,
                   evidence=f"12 {line}", explanation="Probable insecure usage of temp file/directory.",
                   rule_source="bandit")


@pytest.mark.parametrize("line", [
    'with open("/tmp/acme.pub", "rb") as f:', "with open('/tmp/ca.cert', 'wb') as out:",
    'with open("/tmp/acme.csr", "rb") as f:', 'open("/tmp/server.crt")',
])
def test_public_files_in_tmp_are_capped_at_low(line):
    out, n = soften_bandit_false_alarms([_tmp_finding(line)])
    assert n == 1 and out[0].severity == Severity.LOW


@pytest.mark.parametrize("line", [
    'with open("/tmp/acme.key", "rb") as f:', "keyfile = '/tmp/supersecret.txt'",
    'open("/tmp/ca.key", "wb")', 'open("/tmp/pubkey.txt")',
])
def test_private_or_unknown_files_in_tmp_keep_their_severity(line):
    out, n = soften_bandit_false_alarms([_tmp_finding(line)])
    assert n == 0 and out[0].severity == Severity.MEDIUM


# ------------------------------------------------------------------ Semgrep: localhost http and app.run
HTTP_RULE = semgrep_runner._HTTP_RULE


def _item(rule: str, path: Path) -> dict:
    return {"check_id": rule, "path": str(path), "start": {"line": 1}, "end": {"line": 1},
            "extra": {"message": "m", "lines": "x", "severity": "WARNING"}}


def test_http_to_this_machine_is_not_flagged(tmp_path):
    f = tmp_path / "c.py"
    f.write_text("URL = 'http://127.0.1.1:5000/api'\nrequests.get(URL)\nrequests.get('http://localhost/x')\n", encoding="utf-8")
    assert semgrep_runner._is_known_misfire(_item(HTTP_RULE, f))


def test_http_to_anywhere_else_is_still_flagged(tmp_path):
    f = tmp_path / "c.py"
    f.write_text("requests.get('http://localhost/x')\nrequests.get('http://example.com/y')\n", encoding="utf-8")
    assert not semgrep_runner._is_known_misfire(_item(HTTP_RULE, f))
    g = tmp_path / "d.py"
    g.write_text("requests.get('http://localhost.evil.com/x')\n", encoding="utf-8")
    assert not semgrep_runner._is_known_misfire(_item(HTTP_RULE, g))
    assert not semgrep_runner._is_known_misfire(_item(HTTP_RULE, tmp_path / "missing.py"))


def test_the_app_run_hint_is_dropped_but_debug_mode_is_not(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("app.run(debug=True)\n", encoding="utf-8")
    assert semgrep_runner._is_known_misfire(_item(semgrep_runner._APP_RUN_RULE, f))
    assert not semgrep_runner._is_known_misfire(
        _item("python.flask.security.audit.debug-enabled.debug-enabled", f))


# ------------------------------------------------------------------ strings reset inside the loop
def _concat_py(tmp_path: Path, source: str) -> list[str]:
    path = tmp_path / "s.py"
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    return [f.issue_type for f in analyze_file(path) if f.issue_type == "String concatenation in loop"]


def test_a_string_that_is_reset_every_pass_is_not_a_growth_risk_in_python(tmp_path):
    assert _concat_py(tmp_path, """
        def split(text):
            parts, current = [], ""
            for ch in text:
                if ch == ",":
                    parts.append(current)
                    current = ""
                else:
                    current += ch
            return parts
    """) == []


def test_a_string_that_only_grows_is_still_flagged_in_python(tmp_path):
    assert _concat_py(tmp_path, """
        def join(items):
            out = ""
            for item in items:
                out += str(item)
            return out
    """)


def test_the_reset_must_be_in_the_same_loop_in_python(tmp_path):
    assert _concat_py(tmp_path, """
        def build(items):
            out = ""
            for item in items:
                out += str(item)
            out = ""
    """)


def _concat_js(tmp_path: Path, source: str) -> list[str]:
    pytest.importorskip("tree_sitter")
    from scanner.static_analysis.optimization_js import analyze_js_file

    path = tmp_path / "s.js"
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    return [f.issue_type for f in analyze_js_file(path) if f.issue_type == "String concatenation in loop"]


def test_a_buffer_that_is_reassigned_each_pass_is_not_flagged_in_js(tmp_path):
    assert _concat_js(tmp_path, """
        export async function* readNdjson(reader, decoder) {
          let buffer = '';
          for (;;) {
            const { value, done } = await reader.read();
            buffer += decoder.decode(value, { stream: !done });
            const lines = buffer.split('\n');
            buffer = lines.pop();
            if (done) return;
          }
        }
    """) == []
    assert _concat_js(tmp_path, """
        function split(text) {
          const parts = []; let current = '';
          for (const ch of text) {
            if (ch === ',') { parts.push(current); current = ''; } else { current += ch; }
          }
          return parts;
        }
    """) == []


def test_a_string_that_only_grows_is_still_flagged_in_js(tmp_path):
    assert _concat_js(tmp_path, """
        function join(items) {
          let out = '';
          for (const item of items) { out += item; }
          return out;
        }
    """)


def test_bandit_eval_is_filed_as_injection_so_it_merges_with_semgreps_report():
    from scanner.static_analysis.bandit_runner import _infer_category

    assert _infer_category("B307") == "injection"
    assert _infer_category("B303") == "crypto"      # other B3xx checks keep the family category


def test_pickle_is_one_category_across_bandit_and_semgrep_so_the_two_reports_merge():
    from scanner.intelligence.deduplicator import deduplicate
    from scanner.static_analysis.bandit_runner import _infer_category as bandit_category
    from scanner.static_analysis.semgrep_runner import _infer_category as semgrep_category

    assert bandit_category("B301") == "deserialization" and bandit_category("B302") == "deserialization"
    assert bandit_category("B403") == "best_practices"      # an import is still only a note
    meta = {"cwe": ["CWE-502: Deserialization of Untrusted Data"]}
    assert semgrep_category("python.lang.security.deserialization.pickle", meta) == "deserialization"
    assert semgrep_category("anything", {"cwe": ["CWE-89: SQL Injection"]}) == "injection"   # others unchanged

    def make(source, title, conf):
        return Finding(file_path=Path("ingest.py"), issue_type=title, category="deserialization",
                       severity=Severity.MEDIUM, confidence=conf, line_start=10, line_end=10,
                       evidence="pickle.loads(raw)", explanation="x", rule_source=source, cwe=["CWE-502"])

    merged = deduplicate([make("bandit", "Blacklist", 0.85), make("semgrep", "Avoid using `pickle`", 0.8)])
    result = merged[0] if isinstance(merged, tuple) else merged
    assert len(result) == 1
