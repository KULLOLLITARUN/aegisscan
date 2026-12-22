"""JavaScript / TypeScript taint tracker (scanner/taint/js_tracker.py)."""
from __future__ import annotations

import pytest

from scanner.taint.js_tracker import analyse_js_repo


def _scan(tmp_path, code, name="app.js"):
    (tmp_path / name).write_text(code, encoding="utf-8")
    return analyse_js_repo(tmp_path)


def _classes(found):
    return sorted(f.cls for f in found)


@pytest.mark.parametrize("code,cls", [
    ("const cp = require('child_process');\napp.get('/p', (req, res) => {\n  cp.exec('ping ' + req.query.host);\n});\n", "command_injection"),
    ("const { exec } = require('child_process');\napp.post('/x', (req, res) => {\n  const { cmd } = req.body;\n  exec(`ls ${cmd}`);\n});\n", "command_injection"),
    ("app.get('/u', async (req, res) => {\n  const rows = await db.query(\"SELECT * FROM u WHERE id = \" + req.params.id);\n});\n", "sql_injection"),
    ("app.get('/u', (req, res) => {\n  const id = req.query.id;\n  const sql = `SELECT * FROM t WHERE a = '${id}'`;\n  connection.query(sql, cb);\n});\n", "sql_injection"),
    ("app.get('/f', (req, res) => {\n  fs.readFile('/data/' + req.query.name, (e, d) => res.send(d));\n});\n", "path_traversal"),
    ("app.get('/f', (req, res) => {\n  res.sendFile(path.join(__dirname, req.params.file));\n});\n", "path_traversal"),
    ("app.get('/p', async (req, res) => {\n  const r = await axios.get(req.query.url);\n});\n", "ssrf"),
    ("app.get('/p', async (req, res) => {\n  const r = await fetch(`${req.body.base}/x`);\n});\n", "ssrf"),
    ("app.post('/e', (req, res) => {\n  res.send(eval(req.body.expr));\n});\n", "code_injection"),
    ("app.post('/e', (req, res) => {\n  const f = new Function('a', req.body.code);\n});\n", "code_injection"),
    # through a helper function in the same file
    ("const cp = require('child_process');\nfunction run(c) {\n  return cp.execSync('git ' + c);\n}\n"
     "app.get('/g', (req, res) => {\n  res.send(run(req.query.arg));\n});\n", "command_injection"),
    # returned through a helper and used later
    ("const build = (x) => 'SELECT * FROM t WHERE n = ' + x;\napp.get('/g', (req, res) => {\n  db.query(build(req.query.n));\n});\n", "sql_injection"),
    # koa / lambda
    ("router.get('/x', async (ctx) => {\n  fs.readFileSync(ctx.query.f);\n});\n", "path_traversal"),
    ("exports.handler = async (event) => {\n  await db.query('DELETE FROM t WHERE id=' + event.pathParameters.id);\n};\n", "sql_injection"),
])
def test_flows_are_found(tmp_path, code, cls):
    found = _scan(tmp_path, code)
    assert cls in _classes(found)
    f = next(x for x in found if x.cls == cls)
    assert f.source_line >= 1 and f.sink_line >= 1 and f.sink_file == "app.js"


@pytest.mark.parametrize("code", [
    # sanitisers
    "app.get('/u', (req, res) => {\n  db.query('SELECT * FROM t WHERE id = ' + parseInt(req.params.id, 10));\n});\n",
    "app.get('/f', (req, res) => {\n  fs.readFile(path.join('/data', path.basename(req.query.name)), cb);\n});\n",
    "app.get('/u', (req, res) => {\n  db.query('SELECT * FROM t WHERE id = ' + mysql.escape(req.params.id));\n});\n",
    # parameterised queries and tagged templates
    "app.get('/u', (req, res) => {\n  db.query('SELECT * FROM t WHERE id = ?', [req.params.id]);\n});\n",
    "app.get('/u', async (req, res) => {\n  await prisma.$queryRaw`SELECT * FROM t WHERE id = ${req.params.id}`;\n});\n",
    # not request data
    "const cp = require('child_process');\ncp.exec('ls ' + process.argv[2]);\nfs.readFile(__dirname + '/a.txt', cb);\n",
    "app.get('/x', (req, res) => {\n  const n = 'ls';\n  cp.exec(n);\n  db.query('SELECT 1');\n});\n",
    # request value only in the path of a fixed-host URL
    "app.get('/p', async (req, res) => {\n  await axios.get(`https://api.example.com/items/${req.params.id}`);\n});\n",
    # sendFile with a root option
    "app.get('/f', (req, res) => {\n  res.sendFile(req.params.file, { root: '/srv/public' });\n});\n",
    # re-assignment clears taint
    "app.get('/f', (req, res) => {\n  let p = req.query.p;\n  p = 'fixed.txt';\n  fs.readFile(p, cb);\n});\n",
    # .length is a number
    "app.get('/f', (req, res) => {\n  fs.readFile('/d/' + req.query.p.length, cb);\n});\n",
])
def test_safe_code_is_quiet(tmp_path, code):
    assert _scan(tmp_path, code) == []


def test_flow_through_helper_reports_call_hop(tmp_path):
    code = ("function run(c) {\n  return cp.exec('git ' + c);\n}\nconst cp = require('child_process');\n"
            "app.get('/g', (req, res) => {\n  run(req.query.arg);\n});\n")
    f = _scan(tmp_path, code)[0]
    assert f.sink_line == 2 and f.source_line == 6 and [s.line for s in f.path] == [6]


def test_typescript_and_recursion_and_bad_input(tmp_path):
    ts = ("function f(n: string): string { return g(n); }\nfunction g(n: string): string { return f(n); }\n"
          "export const h = (req: any, res: any) => { exec('x ' + req.body.a); f(req.body.b); };\n")
    assert _classes(_scan(tmp_path, "import { exec } from 'child_process';\n" + ts, "a.ts")) == ["command_injection"]
    (tmp_path / "bad.js").write_bytes(b"\xff\xfe(((")
    analyse_js_repo(tmp_path)          # must not raise
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("eval(req.body.x)", encoding="utf-8")
    assert len(analyse_js_repo(tmp_path)) == 1


def test_runner_reports_js_findings_as_aegis_taint(tmp_path):
    from scanner.taint.runner import run_aegis_taint

    (tmp_path / "app.js").write_text("app.post('/e', (req, res) => {\n  eval(req.body.x);\n  cp.exec('a ' + req.query.b);\n});\n"
                                     "const cp = require('child_process');\n", encoding="utf-8")
    found = run_aegis_taint(tmp_path)
    assert {f.issue_type for f in found} == {"Code injection", "OS command injection"}
    assert all(f.rule_source == "aegis-taint" and f.flow and f.flow[0].role == "source" for f in found)
    assert {f.cwe[0] for f in found} == {"CWE-94", "CWE-78"}
    assert run_aegis_taint(tmp_path, files=[]) == []


def _project(tmp_path, files):
    for name, code in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code, encoding="utf-8")
    return analyse_js_repo(tmp_path)


@pytest.mark.parametrize("files", [
    # destructured require, exports.f
    {"util/shell.js": "const cp = require('child_process');\nexports.run = (c) => cp.exec('git ' + c);\n",
     "routes/a.js": "const { run } = require('../util/shell');\napp.get('/g', (req, res) => {\n  run(req.query.arg);\n});\n"},
    # whole module require, module.exports = { fn }
    {"lib/db.js": "function find(q) {\n  return db.query('SELECT * FROM t WHERE n = ' + q);\n}\nmodule.exports = { find };\n",
     "routes/a.js": "const dao = require('../lib/db');\napp.get('/g', (req, res) => {\n  dao.find(req.params.n);\n});\n"},
    # module.exports = function, default import
    {"lib/read.js": "const fs = require('fs');\nmodule.exports = function read(p) { return fs.readFileSync('/d/' + p); };\n",
     "routes/a.js": "const read = require('../lib/read');\napp.get('/g', (req, res) => {\n  res.send(read(req.query.f));\n});\n"},
    # ES modules, named + aliased import, index file
    {"svc/index.ts": "import { exec } from 'child_process';\nexport function ping(host: string) {\n  exec('ping ' + host);\n}\n",
     "routes/a.ts": "import { ping as p } from '../svc';\nexport const h = (req: any, res: any) => {\n  p(req.body.host);\n};\n"},
    # the source is read in one file and returned to another
    {"lib/in.js": "exports.arg = (req) => req.query.x;\n",
     "routes/a.js": "const { arg } = require('../lib/in');\nconst cp = require('child_process');\napp.get('/g', (req, res) => {\n  cp.exec('a ' + arg(req));\n});\n"},
])
def test_flow_across_files(tmp_path, files):
    found = _project(tmp_path, files)
    assert len(found) == 1
    f = found[0]
    assert f.sink_file != f.source_file or len(f.path) >= 1 or "in.js" in str(files)
    assert f.path or f.sink_file != f.source_file


def test_cross_file_report_names_both_files(tmp_path):
    f = _project(tmp_path, {
        "util/shell.js": "const cp = require('child_process');\nexports.run = (c) => cp.exec('git ' + c);\n",
        "routes/a.js": "const { run } = require('../util/shell');\napp.get('/g', (req, res) => {\n  run(req.query.arg);\n});\n"})[0]
    assert f.sink_file == "util/shell.js" and f.sink_line == 2
    assert f.source_file == "routes/a.js" and f.source_line == 3
    assert [(s.file, s.line) for s in f.path] == [("routes/a.js", 3)]


@pytest.mark.parametrize("files", [
    # the helper sanitises
    {"util/shell.js": "const cp = require('child_process');\nexports.run = (c) => cp.exec('git ' + parseInt(c));\n",
     "routes/a.js": "const { run } = require('../util/shell');\napp.get('/g', (req, res) => { run(req.query.arg); });\n"},
    # constant argument
    {"util/shell.js": "const cp = require('child_process');\nexports.run = (c) => cp.exec('git ' + c);\n",
     "routes/a.js": "const { run } = require('../util/shell');\napp.get('/g', (req, res) => { run('status'); });\n"},
    # package import (not a repository file) and a missing file are unknown calls
    {"routes/a.js": "const { run } = require('some-package');\nconst { x } = require('./missing');\napp.get('/g', (req, res) => { run(req.query.a); x(req.query.b); });\n"},
    # a different export with the same name in another file
    {"util/a.js": "exports.run = (c) => cp.exec(c);\n", "util/b.js": "exports.run = (c) => c;\n",
     "routes/a.js": "const { run } = require('../util/b');\napp.get('/g', (req, res) => { run(req.query.arg); });\n"},
])
def test_cross_file_safe_cases_are_quiet(tmp_path, files):
    assert _project(tmp_path, files) == []


def test_import_cycle_terminates(tmp_path):
    found = _project(tmp_path, {
        "a.js": "const { g } = require('./b');\nexports.f = (x) => g(x);\n",
        "b.js": "const { f } = require('./a');\nconst cp = require('child_process');\nexports.g = (x) => { f(x); cp.exec(x); };\n",
        "r.js": "const { f } = require('./a');\napp.get('/', (req, res) => { f(req.query.q); });\n"})
    assert len(found) == 1 and found[0].sink_file == "b.js"


def test_url_built_in_a_variable_keeps_host_vs_path_distinction(tmp_path):
    safe = ("app.get('/g', async (req, res) => {\n  const s = req.query.q || 'x';\n"
            "  const url = `https://api.example.com/v1/search?q=${encodeURIComponent(s)}`;\n  await fetch(url);\n});\n")
    assert _scan(tmp_path, safe) == []
    bad = ("app.get('/g', async (req, res) => {\n  const url = `${req.query.base}/v1/search`;\n  await fetch(url);\n});\n")
    assert _classes(_scan(tmp_path, bad)) == ["ssrf"]
    bad2 = "app.get('/g', async (req, res) => {\n  const url = req.query.u;\n  await axios.get(url);\n});\n"
    assert _classes(_scan(tmp_path, bad2)) == ["ssrf"]


@pytest.mark.parametrize("code", [
    # a pattern test that throws guards the value (found on NodeBB)
    "const namePattern = /^theme-[\\w-]+$/;\napp.get('/t', (req, res) => {\n  if (!namePattern.test(req.params.theme)) {\n    throw new Error('bad');\n  }\n"
    "  fs.readFile(path.join(base, req.params.theme), cb);\n});\n",
    "app.get('/t', (req, res) => {\n  const f = req.query.file;\n  if (!ALLOWED.includes(f)) return res.sendStatus(400);\n  fs.readFile('/d/' + f, cb);\n});\n",
    "app.get('/t', (req, res) => {\n  const p = path.join(base, req.query.p);\n  if (!p.startsWith(base)) throw new Error('x');\n  fs.readFile(p, cb);\n});\n",
])
def test_rejecting_guard_marks_value_validated(tmp_path, code):
    assert _scan(tmp_path, code) == []


def test_guard_that_does_not_leave_is_not_a_validation(tmp_path):
    code = ("app.get('/t', (req, res) => {\n  if (!namePattern.test(req.params.theme)) {\n    console.log('odd');\n  }\n"
            "  fs.readFile(path.join(base, req.params.theme), cb);\n});\n")
    assert _classes(_scan(tmp_path, code)) == ["path_traversal"]


@pytest.mark.parametrize("code", [
    # a containment helper that rejects guards the value it was given and what it was built from
    "app.get('/u', async (req, res, next) => {\n  const dir = path.join(root, req.query.dir || '');\n"
    "  if (!file.isPathInside(root, dir)) return next(new Error('x'));\n  fs.readdir(dir, cb);\n});\n",
    # resolve + startsWith on the resolved copy guards the original
    "app.post('/e', async (req, res) => {\n  const local = path.join(base, req.body.name);\n  const resolved = path.resolve(local);\n"
    "  if (!resolved.startsWith(base + path.sep)) return null;\n  await fs.writeFile(local, buf);\n});\n",
])
def test_containment_helpers_and_resolved_copies_validate(tmp_path, code):
    assert _scan(tmp_path, code) == []


@pytest.mark.parametrize("body,cls", [
    # a new value after the check
    ("  let f = req.query.a;\n  if (!OK.includes(f)) return;\n  f = req.query.b;\n  fs.readFile(f, cb);\n", "path_traversal"),
    # the check only runs when a flag is on
    ("  const f = req.query.a;\n  if (strict && !OK.includes(f)) return;\n  fs.readFile(f, cb);\n", "path_traversal"),
    # the check sits inside a branch
    ("  const f = req.query.a;\n  if (x) { if (!OK.includes(f)) return; }\n  fs.readFile(f, cb);\n", "path_traversal"),
    # only a nested callback returns
    ("  const f = req.query.a;\n  if (!OK.includes(f)) { log(() => { return 1; }); }\n  fs.readFile(f, cb);\n", "path_traversal"),
    # the rejecting branch may fall through
    ("  const f = req.query.a;\n  if (!OK.includes(f)) { if (y) return; }\n  fs.readFile(f, cb);\n", "path_traversal"),
    # a throw that is swallowed
    ("  const f = req.query.a;\n  try { if (!OK.includes(f)) throw new Error('x'); } catch (e) { log(e); }\n  fs.readFile(f, cb);\n", "path_traversal"),
    # raw startsWith still allows ../
    ("  const f = req.query.a;\n  if (!f.startsWith('/srv/')) return;\n  fs.readFile(f, cb);\n", "path_traversal"),
    # a path check does not make a command safe
    ("  const p = path.join(b, req.query.a);\n  if (!p.startsWith(b)) return;\n  cp.exec('ls ' + p);\n", "command_injection"),
    # a checked join does not clear its raw part
    ("  const p = path.join(b, req.query.a);\n  if (!p.startsWith(b)) return;\n  fs.readFile(req.query.a, cb);\n", "path_traversal"),
    # unanchored pattern
    ("  const f = req.query.a;\n  if (!/[a-z]+/.test(f)) return;\n  cp.exec('ls ' + f);\n", "command_injection"),
    # half-anchored alternatives
    ("  const f = req.query.a;\n  if (!/^a|b$/.test(f)) return;\n  cp.exec('ls ' + f);\n", "command_injection"),
    # pattern that lets anything in
    ("  const f = req.query.a;\n  if (!/^.+$/.test(f)) return;\n  cp.exec('ls ' + f);\n", "command_injection"),
    # substring of a literal is not an allow-list
    ("  const f = req.query.a;\n  if (!'a/../b'.includes(f)) return;\n  fs.readFile(f, cb);\n", "path_traversal"),
])
def test_weak_or_bypassed_checks_are_still_reported(tmp_path, body, cls):
    assert _classes(_scan(tmp_path, "const cp = require('child_process');\napp.get('/t', (req, res) => {\n" + body + "});\n")) == [cls]


def test_strict_pattern_and_allow_list_clear_a_command(tmp_path):
    for check in ("/^[a-z0-9-]+$/.test(f)", "OK.has(f)"):
        code = f"const cp = require('child_process');\napp.get('/t', (req, res) => {{\n  const f = req.query.a;\n  if (!{check}) return;\n  cp.exec('ls ' + f);\n}});\n"
        assert _scan(tmp_path, code) == [], check


def _handler(body, head=""):
    return f"{head}\napp.get('/t', async (req, res) => {{\n  {body}\n}});\n"


@pytest.mark.parametrize("head,body,cls", [
    ("", "res.send('<h1>Hi ' + req.query.name + '</h1>');", "xss"),
    ("", "res.status(404).send(`No page ${req.params.id}`);", "xss"),
    ("", "res.write('<p>' + req.query.q + '</p>');", "xss"),
    ("const _ = require('lodash');", "res.send(_.trim(req.query.q));", "xss"),
    # an escape for another weakness does not make HTML safe
    ("const mysql = require('mysql');", "res.send('<b>' + mysql.escape(req.query.q) + '</b>');", "xss"),
    # packages: inline require, renamed import, promisified, pass-through, template engine
    ("", "require('child_process').exec('ls ' + req.query.a);", "command_injection"),
    ("const { exec: run } = require('child_process');", "run('ls ' + req.query.a);", "command_injection"),
    ("import { exec } from 'node:child_process';\nconst sh = promisify(exec);", "await sh('ls ' + req.query.a);", "command_injection"),
    ("const proc = require('child_process');", "proc.spawn('sh', ['-c', req.query.a]);", "command_injection"),
    ("const proc = require('child_process');", "proc.spawn('ls', [req.query.a], { shell: true });", "command_injection"),
    ("const qs = require('qs');\nconst cp = require('child_process');", "cp.exec('ls ' + qs.parse(req.url).a);", "command_injection"),
    ("const tpl = require('ejs');", "res.end(tpl.render(req.body.t));", "code_injection"),
    ("const web = require('axios');", "await web(req.query.u);", "ssrf"),
])
def test_xss_and_package_calls(tmp_path, head, body, cls):
    assert _classes(_scan(tmp_path, _handler(body, head))) == [cls]


@pytest.mark.parametrize("head,body", [
    ("", "res.send({ name: req.query.name });"),
    ("", "res.json(req.query.name);"),
    ("", "const out = {};\\n  out.name = req.query.name;\\n  res.send(out);"),
    ("", "res.send(req.body);"),
    ("", "res.type('text/plain');\n  res.send(req.query.name);"),
    ("", "res.setHeader('Content-Type', 'application/json');\n  res.end('<' + req.query.name);"),
    ("const esc = require('escape-html');", "res.send('<b>' + esc(req.query.q) + '</b>');"),
    ("", "res.send('<a href=\"/s?q=' + encodeURIComponent(req.query.q) + '\">x</a>');"),
    ("", "res.send('<b>' + parseInt(req.query.n, 10) + '</b>');"),
    ("const proc = require('child_process');", "proc.spawn('ls', ['-l', req.query.a]);"),
    ("const lib = require('some-package');", "res.send(lib.lookup(req.query.q));"),
    ("const ejs = require('ejs');", "ejs.render(TEMPLATE, { name: req.query.name });"),
])
def test_safe_responses_and_package_calls(tmp_path, head, body):
    assert _scan(tmp_path, _handler(body, head)) == []
