"""Prototype pollution checks (scanner/static_analysis/prototype_pollution.py)."""
from __future__ import annotations

import pytest

from scanner.static_analysis.prototype_pollution import run_prototype_pollution


def _scan(tmp_path, code, name="a.js"):
    (tmp_path / name).write_text(code, encoding="utf-8")
    return run_prototype_pollution(tmp_path)


def _rules(found):
    return sorted(f.explanation.split("]")[0].lstrip("[") for f in found)


@pytest.mark.parametrize("code,rule", [
    ("function set(obj, a, b, v) {\n  for (const k in obj) { obj[k][k] = v; }\n}\n", "PP001"),
    ("function setPath(obj, path, value) {\n  const keys = path.split('.');\n  let cur = obj;\n"
     "  for (const key of keys.slice(0, -1)) { cur = cur[key] = cur[key] || {}; }\n  cur[keys[keys.length - 1]] = value;\n}\n", "PP001"),
    ("function merge(target, source) {\n  for (const key in source) {\n    if (typeof source[key] === 'object') {\n"
     "      target[key] = merge(target[key] || {}, source[key]);\n    } else { target[key] = source[key]; }\n  }\n  return target;\n}\n", "PP002"),
    ("const _ = require('lodash');\napp.post('/x', (req, res) => { _.merge(config, req.body); });\n", "PP003"),
    ("app.post('/x', (req, res) => { $.extend(true, {}, req.body); });\n", "PP003"),
    ("app.post('/x', (req, res) => { _.set(obj, req.body.path, 1); _.defaultsDeep(cfg, req.query); });\n", "PP003"),
])
def test_vulnerable_code_is_flagged(tmp_path, code, rule):
    found = _scan(tmp_path, code)
    assert rule in _rules(found)
    assert all(f.rule_source == "aegis-proto" and f.cwe == ["CWE-1321"] for f in found)


@pytest.mark.parametrize("code", [
    "function f(grid, n) { for (let i = 0; i < n; i++) for (let j = 0; j < n; j++) grid[i][j] = 0; }\n",
    "function f(m, r, c, v) { m[r][c] = v; }\n",
    # guarded versions
    "function merge(t, s) {\n for (const key in s) {\n  if (key === '__proto__') continue;\n"
    "  t[key] = typeof s[key] === 'object' ? merge(t[key] || {}, s[key]) : s[key];\n }\n return t;\n}\n",
    "function merge(t, s) {\n for (const key in s) {\n  if (!Object.prototype.hasOwnProperty.call(s, key)) continue;\n"
    "  t[key] = typeof s[key] === 'object' ? merge(t[key] || {}, s[key]) : s[key];\n }\n return t;\n}\n",
    # copying only, no recursion
    "function copy(t, s) { for (const key in s) { t[key] = s[key]; } return t; }\n",
    # static keys and non-request arguments
    "_.merge(defaults, { a: 1 });\n_.merge(a, b);\n$.extend({}, req.body);\n",
    "const o = {}; o['a']['b'] = 1; o.x[y] = 2;\n",
])
def test_safe_code_is_quiet(tmp_path, code):
    assert _scan(tmp_path, code) == []


def test_ts_and_skips(tmp_path):
    code = "export function merge(t: any, s: any) {\n for (const key in s) { t[key] = merge(t[key], s[key]); }\n return t;\n}\n"
    assert _rules(_scan(tmp_path, code, "m.ts")) == ["PP002"]
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(code, encoding="utf-8")
    assert len(run_prototype_pollution(tmp_path)) == 1


def test_changed_only_empty_list_scans_nothing(tmp_path):
    (tmp_path / "a.js").write_text("_.merge(c, req.body);\n", encoding="utf-8")
    assert run_prototype_pollution(tmp_path, files=[]) == []


def test_bad_file_does_not_raise(tmp_path):
    (tmp_path / "bad.js").write_bytes(b"\xff\xfe(((")
    assert run_prototype_pollution(tmp_path) == []


def test_generated_bundles_are_skipped(tmp_path):
    code = "function merge(a, b) {\n  for (const k in b) {\n    if (typeof b[k] === 'object') merge(a[k], b[k]);\n    else a[k] = b[k];\n  }\n}\n"
    assert _scan(tmp_path, code, "lib.browser-global.js") == []
    assert _rules(_scan(tmp_path, code, "own.js")) != []
