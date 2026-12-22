"""PHP taint tracker (scanner/taint/php_tracker.py)."""
from __future__ import annotations

import time

import pytest

from scanner.taint.php_tracker import analyse_php_repo
from scanner.taint.runner import run_aegis_taint


def _scan(tmp_path, files):
    for rel, code in ({"a.php": files} if isinstance(files, str) else files).items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code if code.lstrip().startswith("<") else "<?php\n" + code, encoding="utf-8")
    return analyse_php_repo(tmp_path)


def _classes(found):
    return sorted(f.cls for f in found)


@pytest.mark.parametrize("code,cls", [
    ("echo 'Hi ' . $_GET['n'];", "xss"),
    ("<p><?= $_GET['n'] ?></p>", "xss"),
    ("print \"Hi {$_POST['n']}\";", "xss"),
    ("die($_GET['n']);", "xss"),
    ("$h = <<<X\n<b>$_GET[n]</b>\nX;\necho $h;", "xss"),
    ("$n = trim($_REQUEST['n'] ?? '');\nsystem('ping ' . $n);", "command_injection"),
    ("$o = `ls {$_GET['d']}`;", "command_injection"),
    ("$id = $_GET['id'];\n$q = \"SELECT * FROM t WHERE id = $id\";\nmysqli_query($link, $q);", "sql_injection"),
    ("$q = 'SELECT * FROM t WHERE 1';\n$q .= ' AND a=' . $_GET['a'];\n$pdo->query($q);", "sql_injection"),
    ("class C { function m() { return $this->db->query('SELECT ' . $_GET['a']); } }", "sql_injection"),
    ("DB::select('select * from t where a = ' . request('a'));", "sql_injection"),
    ("function h($request) { return User::whereRaw('a = ' . 1)->orderByRaw($request->input('s')); }", "sql_injection"),
    ("include 'pages/' . $_GET['p'] . '.php';", "path_traversal"),
    ("readfile('/srv/' . $_GET['f']);", "path_traversal"),
    ("move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);", "path_traversal"),
    ("$c = curl_init($_GET['u']);", "ssrf"),
    ("curl_setopt($c, CURLOPT_URL, 'http://' . $_GET['h'] . '/x');", "ssrf"),
    ("eval($_POST['c']);", "code_injection"),
    ("foreach ($_POST as $k => $v) { echo $v; }", "xss"),
    ("array_map(function ($x) { echo $x; }, $_GET['l']);", "xss"),
    ("$d = json_decode(file_get_contents('php://input'), true);\nexec($d['cmd']);", "command_injection"),
])
def test_flows_are_found(tmp_path, code, cls):
    assert _classes(_scan(tmp_path, code)) == [cls]


@pytest.mark.parametrize("code", [
    "echo htmlspecialchars($_GET['n'], ENT_QUOTES);",
    "echo (int) $_GET['n'];\necho count($_GET['n']);",
    "system('ping ' . escapeshellarg($_GET['h']));",
    "$s = $pdo->prepare('SELECT * FROM t WHERE id = ?');\n$s->execute([$_GET['id']]);",
    "$id = intval($_GET['id']);\nmysqli_query($l, \"SELECT * FROM t WHERE id = $id\");",
    "readfile('/srv/' . basename($_GET['f']));",
    "curl_init('https://api.example.com/s?q=' . $_GET['q']);",
    "$u = 'https://api.example.com/s';\n$u .= '?q=' . $_GET['q'];\ncurl_init($u);",
    "header('Content-Type: application/json');\necho $_GET['n'];",
    "$p = $_GET['p'];\n$p = 'home';\ninclude $p . '.php';",
    # checks, both ways round
    "if (!in_array($_GET['p'], ['a', 'b'], true)) { exit; }\ninclude $_GET['p'] . '.php';",
    "$p = $_GET['p'];\nif (in_array($p, ['a', 'b'])) { include $p . '.php'; }",
    "$p = $_GET['p'];\nif (isset($pages[$p])) { include $p . '.php'; }",
    "$p = $_GET['p'];\nif (!preg_match('/^[a-z0-9_]+$/', $p)) { throw new Exception('x'); }\ninclude $p . '.php';",
    "$p = $_GET['p'];\nif ($p === 'home') { include $p . '.php'; }",
    "$n = is_numeric($_GET['n']) ? $_GET['n'] : 0;\necho $n;",
    "echo filter_input(INPUT_GET, 'n', FILTER_VALIDATE_INT);",
    "echo $_SERVER['SERVER_NAME'], $_FILES['f']['size'];",
    "echo some_library_call($_GET['n']);",
])
def test_safe_code_is_quiet(tmp_path, code):
    assert _scan(tmp_path, code) == []


@pytest.mark.parametrize("code,cls", [
    # an escape for one weakness is not one for another
    ("echo addslashes($_GET['n']);", "xss"),
    ("mysqli_query($l, 'SELECT ' . htmlspecialchars($_GET['n']));", "sql_injection"),
    ("$p = $_GET['p'];\nif (!in_array($p, $ok)) { log_it('odd'); }\ninclude $p;", "path_traversal"),        # does not leave
    ("$p = $_GET['p'];\nif (in_array($p, $ok)) { $a = 1; }\ninclude $p;", "path_traversal"),                # used outside the check
    ("$p = $_GET['p'];\nif ($strict && !in_array($p, $ok)) { exit; }\ninclude $p;", "path_traversal"),      # optional check
    ("$p = $_GET['p'];\nif (!in_array($p, $ok)) { exit; }\n$p = $_GET['q'];\ninclude $p;", "path_traversal"),
    ("$p = $_GET['p'];\nif (!in_array($_GET['q'], $ok)) { exit; }\ninclude $p;", "path_traversal"),         # another value
    ("$p = $_GET['p'];\nif (!in_array($p, $_GET['list'])) { exit; }\ninclude $p;", "path_traversal"),       # caller's own list
    ("$p = $_GET['p'];\nif (!preg_match('/[a-z]+/', $p)) { exit; }\nsystem($p);", "command_injection"),     # not anchored
    ("$p = $_GET['p'];\nif (!preg_match('/^.+$/', $p)) { exit; }\nsystem($p);", "command_injection"),
    ("curl_init('https://example.com' . $_GET['x']);", "ssrf"),                                             # host still open
])
def test_weak_checks_are_still_reported(tmp_path, code, cls):
    assert _classes(_scan(tmp_path, code)) == [cls]


def test_flow_across_files_lists_the_hops(tmp_path):
    found = _scan(tmp_path, {
        "index.php": "require 'lib/repo.php';\n$r = new Repo();\n$r->find(clean($_GET['id']));\n",
        "lib/repo.php": "class Base { protected function run($q) { return $this->pdo->query($q); } }\n"
                        "class Repo extends Base { public function find($id) { return $this->run('SELECT ' . $id); } }\n",
        "lib/util.php": "function clean($x) { return trim($x); }\n",
    })
    assert _classes(found) == ["sql_injection"]
    f = found[0]
    assert (f.sink_file, f.source_file, f.source_line) == ("lib/repo.php", "index.php", 4)
    assert [s.file for s in f.path] == ["index.php", "lib/repo.php"]


def test_a_helper_that_escapes_makes_the_flow_safe(tmp_path):
    assert _scan(tmp_path, {"a.php": "echo h($_GET['n']);", "u.php": "function h($s) { return htmlspecialchars($s); }"}) == []


def test_odd_input_vendor_and_recursion_do_not_break_the_scan(tmp_path):
    found = _scan(tmp_path, {"vendor/x.php": "echo $_GET['a'];", "bad.php": "function ( { $_GET[ ;;; }}", "empty.php": "",
                             "r.php": "function a($x) { return b($x); }\nfunction b($x) { return a($x); }\necho a($_GET['q']);"})
    assert [f for f in found if f.sink_file.startswith("vendor")] == []


def test_deeply_nested_loops_stay_fast(tmp_path):
    start = time.monotonic()
    assert _classes(_scan(tmp_path, "foreach ($a as $b) {\n" * 40 + "echo $_GET['x'];\n" + "}\n" * 40)) == ["xss"]
    assert time.monotonic() - start < 10


def test_value_set_late_in_a_loop_reaches_its_start(tmp_path):
    assert _classes(_scan(tmp_path, "while ($i < 2) {\n  system($c);\n  $c = $_GET['c'];\n}")) == ["command_injection"]


def test_runner_reports_php_as_aegis_taint(tmp_path):
    (tmp_path / "a.php").write_text("<?php\necho $_GET['n'];\n", encoding="utf-8")
    found = run_aegis_taint(tmp_path)
    assert [(f.rule_source, f.cwe, f.line_start) for f in found] == [("aegis-taint", ["CWE-79"], 2)]
    assert run_aegis_taint(tmp_path, files=[]) == []
