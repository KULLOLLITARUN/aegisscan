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
