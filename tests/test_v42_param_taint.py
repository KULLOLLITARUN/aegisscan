"""Library/CLI taint rule: a function's own parameter is built into a shell command (needs semgrep).

In library and CLI code there is no request object: the caller's argument is the untrusted input
(logkitty GHSA-v8v8-6859-qxm4, node-dns-sync GHSA-wh69-wc6q-7888). The rule must only fire on the real
child_process/shelljs exec, never on RegExp.prototype.exec or a local function named exec, and not on
a wrapper that runs exactly the command it was handed.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from scanner.static_analysis import semgrep_runner

_RULES = Path(semgrep_runner.__file__).parent / "rules" / "js_security.yml"
_SEMGREP = semgrep_runner._find_tool("semgrep")
RULE = "aegis-js-taint-param-command-injection"

CASES = [
    # (marker, extension, body, flagged?)
    ("es_named_template", "ts",
     "import { execSync } from 'child_process';\n"
     "export function clear(adbPath: string) {\n  execSync(`${adbPath} logcat -c`);\n}", True),
    ("es_namespace_concat", "ts",
     "import * as cp from 'child_process';\nexport function list(dir: string) {\n  cp.exec('ls ' + dir);\n}", True),
    ("es_default_node_prefix", "ts",
     "import cp from 'node:child_process';\nexport const pid = (app: string) => cp.execSync(`pidof ${app}`);", True),
    ("cjs_destructured", "js",
     "const { execSync } = require('child_process');\nfunction ping(host) {\n  execSync('ping ' + host);\n}", True),
    ("cjs_member_alias", "js",
     "const exec = require('child_process').exec;\nfunction ping(host, cb) {\n  exec('ping -c 1 ' + host, cb);\n}", True),
    ("cjs_module_alias", "js",
     "const child = require('child_process');\nconst exec = child.exec;\n"
     "function convert(file) {\n  var command = 'convert ' + file;\n  exec(command, function () {});\n}", True),
    ("shelljs_format", "js",
     "var shell = require('shelljs');\nvar util = require('util');\nmodule.exports = {\n"
     "  resolve: function resolve(hostname, type) {\n"
     "    var cmd = util.format('\"%s\" %s %s', 'lookup', hostname, type || '');\n"
     "    return shell.exec(cmd, {silent: true});\n  }\n};", True),
    # not flagged
    ("regexp_exec", "js",
     "function firstWord(text) {\n  const re = /\\w+/;\n  return re.exec('x' + text);\n}", False),
    ("local_exec_function", "js",
     "function exec(a, b) { return a + b; }\nfunction run(p) {\n  return exec(p + 1, 2);\n}", False),
    ("not_imported_exec", "js", "function ping(host) {\n  exec('ping ' + host);\n}", False),
    ("plain_wrapper", "js",
     "const cp = require('child_process');\nfunction run(cmd) {\n  return cp.execSync(cmd);\n}", False),
    ("execfile_array", "ts",
     "import { execFileSync } from 'child_process';\n"
     "export function clear(adbPath: string) {\n  execFileSync(adbPath, ['logcat', '-c']);\n}", False),
    ("numeric_conversion", "js",
     "const { execSync } = require('child_process');\nfunction wait(n) {\n  execSync('sleep ' + Number(n));\n}", False),
    ("constant_command", "js",
     "const { execSync } = require('child_process');\nfunction status(dir) {\n  return execSync('git status');\n}", False),
]


@pytest.fixture(scope="module")
def flagged(tmp_path_factory) -> set[str]:
    """Markers of the cases the parameter taint rule reported."""
    if _SEMGREP is None:
        pytest.skip("semgrep not installed")
    root = tmp_path_factory.mktemp("param_taint")
    for marker, ext, body, _ in CASES:
        (root / f"{marker}.{ext}").write_text(body + "\n", encoding="utf8")
    proc = subprocess.run(
        [_SEMGREP, "--config", str(_RULES), "--json", "--quiet", "--metrics=off",
         "--project-root", str(root), str(root)],
        capture_output=True, text=True, encoding="utf-8", timeout=600,
    )
    data = json.loads(proc.stdout)
    assert not data["errors"], data["errors"][:1]
    return {Path(r["path"]).stem for r in data["results"] if r["check_id"].split(".")[-1] == RULE}


@pytest.mark.parametrize("marker", [m for m, _, _, hit in CASES if hit])
def test_parameter_built_into_a_shell_command_is_flagged(flagged, marker):
    assert marker in flagged


@pytest.mark.parametrize("marker", [m for m, _, _, hit in CASES if not hit])
def test_regexp_exec_wrappers_and_safe_calls_are_not_flagged(flagged, marker):
    assert marker not in flagged
