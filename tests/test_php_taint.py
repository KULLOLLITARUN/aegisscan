"""PHP taint tracker (scanner/taint/php_tracker.py)."""
from __future__ import annotations

import time

import pytest

from scanner.intelligence.deduplicator import deduplicate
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


# ----- include


PAGE = "switch (level()) {\n  case 'low': $f = 'low.php'; break;\n  default: $f = 'safe.php';\n}\nrequire_once ROOT . \"src/{$f}\";\n"


def test_variables_cross_an_include_chosen_by_a_switch(tmp_path):
    found = _scan(tmp_path, {
        "app/index.php": PAGE + "$page['body'] .= \"<div>{$html}</div>\";\nshow($page);\nif (isset($file)) include($file);\n",
        "app/src/low.php": "$html .= 'Hi ' . $_GET['name'];\n$file = $_GET['page'];\n",
        "app/src/safe.php": "$html .= 'Hi ' . htmlspecialchars($_GET['name']);\n$file = 'home.php';\n",
        "lib/page.php": "function show($p) { echo $p['body']; }\n",
    })
    assert {(f.cls, f.sink_file, f.source_file) for f in found} == {
        ("xss", "lib/page.php", "app/src/low.php"), ("path_traversal", "app/index.php", "app/src/low.php")}


def test_shared_output_reports_every_page_that_feeds_it(tmp_path):
    files = {f"p{i}.php": f"$x = $_GET['a'];\nshow($x);\n// {i}\n" for i in range(3)}
    found = _scan(tmp_path, {**files, "lib.php": "function show($p) { echo $p; }\n"})
    assert sorted(f.source_file for f in found) == ["p0.php", "p1.php", "p2.php"]


def test_a_view_included_from_a_method_sees_its_variables(tmp_path):
    found = _scan(tmp_path, {"c/ctl.php": "class C { function a() { $q = $_GET['q']; include __DIR__ . '/../v/list.php'; } }",
                             "v/list.php": "<b><?= $q ?></b>"})
    assert [(f.cls, f.sink_file, f.source_file) for f in found] == [("xss", "v/list.php", "c/ctl.php")]


@pytest.mark.parametrize("files", [
    # the included file cleans or replaces the value
    {"a.php": "$x = $_GET['x'];\ninclude 'b.php';\necho $x;", "b.php": "$x = htmlspecialchars($x);"},
    # not the file that is meant: two files fit an unknown folder
    {"a.php": "include UNKNOWN . '/b.php';\necho $x;", "p/b.php": "$x = $_GET['x'];", "q/b.php": "$x = $_GET['x'];"},
    # included the other way round: the value is set after the echo
    {"a.php": "echo $x;\ninclude 'b.php';", "b.php": "$x = $_GET['x'];"},
])
def test_include_safe_cases(tmp_path, files):
    assert _scan(tmp_path, files) == []


def test_only_some_included_files_clean_the_value(tmp_path):
    files = {"index.php": "$v = $_GET['v'];\n" + PAGE + "echo $v;\n", "src/low.php": "$a = 1;\n", "src/safe.php": "$v = 'x';\n"}
    assert _classes(_scan(tmp_path, files)) == ["xss"]


def test_include_cycles_end(tmp_path):
    files = {"a.php": "$x = $_GET['x'];\ninclude 'b.php';\necho $x;", "b.php": "include 'a.php';\ninclude 'b.php';"}
    assert _classes(_scan(tmp_path, files)) == ["xss"]


# ----- SQL escaping and quotes


ESC = "$id = mysqli_real_escape_string($l, $_GET['id']);\n"


@pytest.mark.parametrize("query", [
    '"SELECT * FROM t WHERE id = $id"',
    "'SELECT * FROM t WHERE id = ' . $id",
    "\"SELECT * FROM t WHERE a = 'x' AND id = $id\"",
    "'SELECT * FROM t ORDER BY ' . $id . ' LIMIT 1'",
    "sprintf('SELECT * FROM t WHERE id = %s', $id)",
    "\"SELECT * FROM t WHERE id = '\" . $x . \"' OR id = \" . $id",
])
def test_escaped_but_unquoted_values_are_reported(tmp_path, query):
    found = _scan(tmp_path, ESC + f"mysqli_query($l, {query});")
    assert _classes(found) == ["sql_injection"]
    assert "not inside quotes" in found[0].detail


@pytest.mark.parametrize("query", [
    "\"SELECT * FROM t WHERE id = '$id'\"",
    "\"SELECT * FROM t WHERE a LIKE '%{$id}%' LIMIT 1\"",
    "'SELECT * FROM t WHERE id = \\'' . $id . '\\''",
    "'SELECT * FROM t WHERE id = \"' . $id . '\"'",
    "sprintf(\"SELECT * FROM t WHERE id = '%s'\", $id)",
    "sprintf('SELECT * FROM t WHERE id = %d', $_GET['id'])",
    "'SELECT * FROM t WHERE id = ' . $pdo->quote($_GET['id'])",
])
def test_escaped_and_quoted_values_are_safe(tmp_path, query):
    assert _scan(tmp_path, ESC + f"mysqli_query($l, {query});") == []


def test_quotes_alone_do_not_make_a_raw_value_safe(tmp_path):
    assert _classes(_scan(tmp_path, "mysqli_query($l, \"SELECT * FROM t WHERE id = '{$_GET['id']}'\");")) == ["sql_injection"]


def test_escape_helper_is_judged_where_the_value_is_used(tmp_path):
    helper = "function esc($v) { global $l; return mysqli_real_escape_string($l, $v); }\nfunction by($id) { global $l; mysqli_query($l, \"S $id\"); }\n"
    assert _scan(tmp_path / "q", helper + "mysqli_query($l, \"S '\" . esc($_GET['i']) . \"'\");") == []
    assert _classes(_scan(tmp_path / "u", helper + "by(esc($_GET['i']));")) == ["sql_injection"]


# ----- comparisons joined by ||


@pytest.mark.parametrize("code", [
    "$p = $_GET['p'];\nif ($p == 'a' || $p === 'b') { include $p; }",
    "$p = $_GET['p'];\nif ($p != 'a' && $p != 'b') { exit; }\ninclude $p;",
    # the file extension is checked after the name was built from it
    "$n = $_FILES['f']['name'];\n$e = substr($n, strrpos($n, '.') + 1);\n$t = md5(uniqid()) . '.' . $e;\n$d = sys_get_temp_dir();\n$d .= '/' . $t;\n"
    "if ((strtolower($e) == 'jpg' || strtolower($e) == 'png') && $size < 9) { rename($d, 'up/' . $t); unlink($d); }",
])
def test_comparisons_with_fixed_values_are_checks(tmp_path, code):
    assert _scan(tmp_path, code) == []


@pytest.mark.parametrize("code", [
    "$p = $_GET['p'];\nif ($p == 'a' || $admin) { include $p; }",
    "$p = $_GET['p'];\nif ($p == 'a' || $q == 'b') { include $p; }",
    "$p = $_GET['p'];\nif ($p == 'a' || $p == $_GET['q']) { include $p; }",
    "$p = $_GET['p'];\nif ($p != 'a' || $p != 'b') { include $p; }",
    # what was built from a checked value is not clean if something else went into it, or the value changed in between
    "$e = $_GET['e'];\n$t = $_GET['n'] . $e;\nif ($e == 'jpg') { include $t; }",
    "$e = $_GET['e'];\n$t = 'a' . $e;\n$e = $_GET['z'];\nif ($e == 'jpg') { include $t; }",
    "$e = $_GET['e'];\n$t = 'a' . $_GET['n'];\nif ($c) { $t = 'a' . $e; }\nif ($e == 'jpg') { include $t; }",
])
def test_comparisons_that_do_not_pin_the_value(tmp_path, code):
    assert _classes(_scan(tmp_path, code)) == ["path_traversal"]


def test_a_url_fixed_on_one_branch_only_is_still_ssrf(tmp_path):
    code = "$u = $_GET['u'];\nif ($c) { $u = 'https://a.example/'; }\ncurl_init($u);"
    assert _classes(_scan(tmp_path, code)) == ["ssrf"]


def test_ternaries_built_from_a_checked_value_end(tmp_path, caplog):
    code = ("$a = $c['x'] != '' ? $c['x'] : 'n';\n$b = 'q' . ($c['x'] == 'z' ? 'y' : $a);\nif ($c['x'] == 'k') { $d = 1; }\n"
            "$e = $c['x'] == 'z' ? 1 : 2;\necho $_GET['n'];")
    assert _classes(_scan(tmp_path, code)) == ["xss"]
    assert "nested too deeply" not in caplog.text


@pytest.mark.parametrize("value,found", [("text/html; charset=utf-8", ["xss"]), ("  text/html", ["xss"]), ("text/plain", []),
                                         ("application/json", [])])
def test_only_a_non_html_content_type_turns_xss_off(tmp_path, value, found):
    assert _classes(_scan(tmp_path, f"header('Content-Type: {value}');\necho $_GET['n'];")) == found


def test_every_page_behind_a_shared_output_line_survives_deduplication(tmp_path):
    for i in range(3):
        (tmp_path / f"p{i}.php").write_text(f"<?php\n$x = $_GET['a'];\nshow($x);\n// {i}\n", encoding="utf-8")
    (tmp_path / "lib.php").write_text("<?php\nfunction show($p) { echo $p; }\n", encoding="utf-8")
    found, _dropped = deduplicate(run_aegis_taint(tmp_path))
    assert len(found) == 1
    assert all(f"p{i}.php:2" in found[0].explanation for i in range(3))


# ----- open redirects
@pytest.mark.parametrize("code", [
    "header('Location: ' . $_GET['u']);",
    "header (\"location:{$_REQUEST['u']}\", true, 302);",
    "$u = trim($_GET['u']);\nheader(\"Location: $u\");",
    "$h = 'Location: ' . $_GET['u'];\nheader($h);",
    "header(sprintf('Location: %s', $_GET['u']));",
    "$u = 'index.php';\nif (isset($_GET['u'])) { $u = $_GET['u']; }\nheader('Location: ' . $u);",
    "header('Location: ' . ($_GET['u'] ?? '/'));",
    "header('Location: ' . $_GET['u'] . '?ok=1');",
    # the host is left open by the text before it
    "header('Location: https://' . $_GET['h'] . '/x');",
    "header('Location: //' . $_GET['h']);",
    "header('Location: /' . $_GET['p']);",
    "header('Location: https://example.com' . $_GET['p']);",
    "$s = \"https://\";\nheader('Location: ' . $s . $_GET['h']);",
    "$u = 'https://';\n$u .= $_GET['h'];\nheader('Location: ' . $u);",
    "$u = '';\n$u .= $_GET['u'];\nheader('Location: ' . $u);",
    "header('Location: https://' . urlencode($_GET['h']));",
    "$h = $_GET['h'] . '/x';\nheader('Location: https://' . $h);",
    "header('Location: ' . $scheme . '://' . $_GET['h']);",
    # helpers and frameworks
    "function go($u) { header('Location: ' . $u); exit; }\ngo($_GET['u']);",
    "function to($p) { return 'https://' . $p; }\nheader('Location: ' . to($_GET['h']));",
    "wp_redirect($_GET['u']);",
    "function a($request) { return redirect($request->input('u')); }",
    "function a($request) { return redirect()->away($request->input('u'))->with('a', 1); }",
    "function a($request) { return Redirect::to($request->input('u')); }",
    "function a($request) { return new RedirectResponse($request->query->get('u')); }",
    "class C extends B { function a($request) { return $this->redirect($request->query->get('u')); } }",
    "$response->withHeader('Location', $_GET['u']);",
])
def test_open_redirects_are_found(tmp_path, code):
    assert _classes(_scan(tmp_path, code)) == ["open_redirect"]


@pytest.mark.parametrize("code", [
    "header('Location: /page?id=' . $_GET['id']);",
    "header(\"Location: index.php?id={$_GET['id']}&n={$_GET['n']}\");",
    "header(sprintf('Location: /p/%s', $_GET['id']));",
    "header('Location: https://example.com/' . $_GET['p']);",
    "header('Location: ' . $base . $_GET['p']);",
    "$u = 'index.php';\n$u .= '?id=' . $_GET['id'];\n$u .= $_GET['n'];\nheader('Location: ' . $u);",
    "$p = '/' . $_GET['p'];\nheader('Location: https://example.com' . $p);",
    "header('Location: ' . urlencode($_GET['p']) . '.php');",
    "header('Location: /' . ltrim($_GET['p'], '/\\\\'));",
    "header('Location: /u/' . (int) $_GET['id']);",
    "header('Location: ?' . http_build_query($_GET));",
    "header('X-Name: ' . $_GET['n']);",
    # a link cannot set these in the victim's browser
    "header('Location: ' . $_SERVER['PHP_SELF']);",
    "header('Location: https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI']);",
    "header('Location: ' . $_SERVER['HTTP_REFERER']);",
    "header('Location: ' . $_COOKIE['back']);",
    "function a($request) { return redirect($request->header('referer')); }",
    "function a($request) { return redirect($request->headers->get('referer')); }",
    # helpers: the caller decides how the URL starts
    "function go($u) { header('Location: ' . $u); exit; }\ngo('/page?id=' . $_GET['id']);",
    "function go($q) { header('Location: /page?q=' . $q); exit; }\ngo($_GET['q']);",
    "function a($request) { return redirect('/posts/' . $request->input('id')); }",
    "function a($request) { return redirect()->route('posts', $request->input('id')); }",
    "wp_safe_redirect($_GET['u']);",
    "function redirect($page) { return 1; }\nredirect($_GET['p']);",
    # checks that pin the site
    "$u = $_GET['u'];\nif (!in_array($u, ['/a', '/b'])) { exit; }\nheader('Location: ' . $u);",
    "$u = $_GET['u'];\nif (parse_url($u, PHP_URL_HOST) !== 'example.com') { exit; }\nheader('Location: ' . $u);",
    "$u = $_GET['u'];\nif (parse_url($u, PHP_URL_HOST) === $_SERVER['HTTP_HOST']) { header('Location: ' . $u); }",
    "$u = $_GET['u'];\n$h = parse_url($u, PHP_URL_HOST);\nif (!in_array($h, $hosts, true)) { die('no'); }\nheader('Location: ' . $u);",
    "$u = $_GET['u'];\n$p = parse_url($u);\nif ($p['host'] !== 'example.com') { exit; }\nheader('Location: ' . $u);",
    "$u = $_GET['u'];\nif (strpos($u, 'https://example.com/') === 0) { header('Location: ' . $u); }",
    "$u = $_GET['u'];\nif (!str_starts_with($u, $base . '/')) { exit; }\nheader('Location: ' . $u);",
    "$u = $_GET['u'];\nif (!preg_match('#^/(?!/|\\\\\\\\)#', $u)) { exit; }\nheader('Location: ' . $u);",
    "$u = $_GET['u'];\nif (preg_match('/^\\/[a-z0-9_-]+/i', $u)) { header('Location: ' . $u); }",
    "$u = $_GET['u'];\nif (preg_match('/^[a-z]+\\.php$/', $u)) { header('Location: ' . $u); }",
    "$u = $_GET['u'];\nif (!str_starts_with($u, '/')) { exit; }\nif (str_starts_with($u, '//') || str_starts_with($u, '/\\\\')) { exit; }\n"
    "header('Location: ' . $u);",                                               # monica
    "$u = $_GET['u'];\nif ($u[0] !== '/' || $u[1] === '/' || $u[1] === '\\\\') { exit; }\nheader('Location: ' . $u);",
    "$u = $_GET['u'];\nif (substr($u, 0, 1) === '/' && strpos($u, '//') === false && strpos($u, '\\\\') === false) { header('Location: ' . $u); }",
    "$b = url('/');\n$u = $_GET['u'] ?? $b;\n$i = parse_url($u);\n$o = parse_url($b);\n"
    "$same = ($i['host'] ?? '') === ($o['host'] ?? '') && ($i['port'] ?? 0) === ($o['port'] ?? 0);\n"
    "if (!$same) { exit; }\nheader('Location: ' . $u);",                         # BookStack
    "$u = $_GET['u'];\nif (!str_starts_with($u, '/')) { exit; }\nheader('Location: https://example.com' . $u);",
    "$t = '';\nswitch (intval($_GET['r'])) { case 1: $t = 'a.php'; break; case 2: $t = 'https://b.example'; break; }\nheader('Location: ' . $t);",
])
def test_redirects_that_stay_on_a_known_site(tmp_path, code):
    assert _classes(_scan(tmp_path, code)) == []


@pytest.mark.parametrize("check", [
    "if (preg_match('/https?:\\/\\//i', $u)) { exit; }",                         # //evil.com
    "if (strpos($u, 'info.php') === false) { exit; }",                           # //evil.com/info.php
    "if (strpos($u, 'https://example.com') !== 0) { exit; }",                    # https://example.com.evil.com
    "if (!str_starts_with($u, '/')) { exit; }",                                  # //evil.com
    "if (!str_starts_with($u, $base)) { exit; }",                                # the base may end without a slash
    "if (strpos($u, 'https://example.com/')) { exit; }",                         # 0 is false: nothing is rejected
    "if (strpos($u, 'https://example.com/') != 0) { exit; }",                    # not found is false, and false == 0
    "if (!str_starts_with($u, '/') || str_starts_with($u, '//')) { exit; }",     # /\\evil.com
    "if (str_starts_with($u, '//') || str_starts_with($u, '/\\\\')) { exit; }",  # https://evil.com
    "if ($u[0] !== '/' || $u[1] === '/') { exit; }",
    "if (substr($u, 0, 1) !== '/') { exit; }",
    "if (substr($u, 0, 5) !== '/app/x') { exit; }",
    "if (!str_contains($u, 'https://example.com/')) { exit; }",
    "$ok = str_starts_with($u, '/app/');\n$u = $_GET['w'];\nif (!$ok) { exit; }",
    "$i = parse_url($u);\n$ok = $i['host'] === 'example.com' || $debug;\nif (!$ok) { exit; }",
    "if (!preg_match('#^/#', $u)) { exit; }",
    "if (!preg_match('#^/[^/]#', $u)) { exit; }",                                # /\evil.com
    "if (!preg_match('#^/\\w*#', $u)) { exit; }",                                # the word may be empty
    "if (!preg_match('#^/\\w|x#', $u)) { exit; }",                               # the other alternative
    "if (!preg_match('#^[\\w/]+$#', $u)) { exit; }",                             # //2130706433
    "if (parse_url($u, PHP_URL_HOST)) { exit; }",                                # ///evil.com does not parse
    "if (parse_url($u, PHP_URL_HOST) != '') { exit; }",
    "if (parse_url($u, PHP_URL_HOST) !== parse_url($_GET['v'], PHP_URL_HOST)) { exit; }",
    "if (parse_url($u, PHP_URL_HOST) === 'evil.com') { exit; }",                 # a block list
    "if (parse_url($u, PHP_URL_SCHEME) !== 'https') { exit; }",
    "$h = parse_url($u, PHP_URL_HOST);\n$u = $_GET['w'];\nif ($h !== 'example.com') { exit; }",
    "if (parse_url($u, PHP_URL_HOST) !== 'example.com') { log_it(); }",
    "$u = htmlspecialchars($u);",
    "$u = filter_var($u, FILTER_VALIDATE_URL);",
    "$u = '/' . ltrim($u, '/');",                                                # /\evil.com
])
def test_weak_redirect_checks_are_still_reported(tmp_path, check):
    assert _classes(_scan(tmp_path, f"$u = $_GET['u'];\n{check}\nheader('Location: ' . $u);")) == ["open_redirect"]


def test_a_host_check_does_not_clear_other_weaknesses(tmp_path):
    code = "$u = $_GET['u'];\nif (parse_url($u, PHP_URL_HOST) !== 'example.com') { exit; }\necho $u;"
    assert _classes(_scan(tmp_path, code)) == ["xss"]


def test_redirect_findings_share_a_category_with_the_rule_for_the_same_line(tmp_path):
    (tmp_path / "a.php").write_text("<?php\n$u = $_GET['u'];\nheader('Location: ' . $u);\n", encoding="utf-8")
    found = run_aegis_taint(tmp_path)
    assert [(f.category, f.issue_type, f.cwe, f.severity.value) for f in found] == [("redirect", "Open redirect", ["CWE-601"], "medium")]


@pytest.mark.parametrize("change,found", [("", []), ("$n = $_GET['m'];\n", ["path_traversal"])])
def test_a_check_kept_in_a_variable_holds_until_the_value_changes(tmp_path, change, found):
    code = f"$n = $_GET['n'];\n$ok = in_array($n, ['a', 'b']);\n{change}if (!$ok) {{ exit; }}\ninclude $n;"
    assert _classes(_scan(tmp_path, code)) == found
