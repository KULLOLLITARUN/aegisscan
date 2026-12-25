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
    ("$c = $_POST['c'];\neval('return ' . $c . ';');", "code_injection"),       # eval($_POST['c']) alone: Windows Defender removes the file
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
    assert set(_classes(_scan(tmp_path, code))) == {"path_traversal"}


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


# ----- object properties between methods
_RUNS = "\nfunction _all($o) { $o->a(1); $o->b($db); $o->c(); $o->show(); $o->get(); $o->go(); }\n"       # one object runs them all


@pytest.mark.parametrize("code,cls", [
    ("class C { function a() { $this->n = $_GET['n']; } function b() { echo $this->n; } }", "xss"),
    ("class C { function b() { echo $this->n; } function a() { $this->n = $_GET['n']; } }", "xss"),
    ("class C { function a() { if ($x) { $this->n = $_GET['n']; } } function b() { echo $this->n; } }", "xss"),
    ("class C { function a() { if ($x) { $this->n = $_GET['n']; return 1; } $this->n = ''; } function b() { echo $this->n; } }", "xss"),
    ("class C { private $u; function __construct($u) { $this->u = $u; } function go() { system($this->u); } }\n"
     "$c = new C($_GET['u']);\n$c->go();", "command_injection"),
    ("class C { function __construct(private string $u) {} function go() { system($this->u); } }\n(new C($_GET['u']))->go();", "command_injection"),
    ("class C { function set($v) { $this->v = $v; } function go() { include $this->v; } }\n"
     "function f(C $c) { $c->set($_GET['v']); $c->go(); }", "path_traversal"),
    ("class C { function a() { $this->load(); echo $this->n; } function load() { $this->n = $_GET['n']; } }", "xss"),
    ("class C { function a() { $this->n = ''; $this->load(); echo $this->n; } function load() { $this->n = $_GET['n']; } }", "xss"),
    ("class C { function a() { $this->n = $_GET['n']; $this->show(); $this->n = ''; } function show() { echo $this->n; } }", "xss"),
    ("class C { function a() { $this->d['n'] = $_GET['n']; } function b() { echo $this->d['n']; } }", "xss"),
    ("class C { function a() { $this->d['n'] = $_GET['n']; } function b() { foreach ($this->d as $v) { echo $v; } } }", "xss"),
    ("class C { function a() { $this->d[] = $_GET['n']; $this->d[] = 'x'; } function b() { echo implode(',', $this->d); } }", "xss"),
    ("class C { function a($k) { $this->d[$k] = $_GET['n']; } function b() { echo $this->d['title']; } }", "xss"),
    ("class C { function a() { $this->q = 'SELECT 1'; $this->q .= ' WHERE a=' . $_GET['a']; } function b($db) { $db->query($this->q); } }",
     "sql_injection"),
    ("class C { function a() { self::$n = $_GET['n']; } static function b() { echo static::$n; } }", "xss"),
    ("class B { function show() { echo $this->n; } }\nclass C extends B { function a() { $this->n = $_GET['n']; } }", "xss"),
    ("class B { function a() { $this->n = $_GET['n']; } }\nclass C extends B { function show() { echo $this->n; } }", "xss"),
    ("class B { function __construct($n) { $this->n = $n; } function show() { echo $this->n; } }\n"
     "class C extends B { function __construct($n) { parent::__construct($n); } }\n$c = new C($_GET['n']);\n$c->show();", "xss"),
    # the object is passed to a function, or runs the sink through a method of its own
    ("class C { function __construct($n) { $this->n = $n; } function get() { return $this->n; } }\n"
     "function show(C $c) { echo $c->get(); }\nfunction page(C $c) { show($c); }\n$x = new C($_GET['n']);\npage($x);", "xss"),
    ("class C { function set($n) { $this->n = $n; } function go() { $this->out(); } function out() { echo $this->n; } }\n"
     "$x = new C();\n$x->set($_GET['n']);\n$x->go();", "xss"),
    # a request class: it stores the request itself, so every object of it holds request values
    ("class R { static function make() { return new self($_GET); } function __construct($g) { $this->g = $g; }\n"
     "function param($k) { return $this->g[$k]; } }\nfunction f(R $r) { system($r->param('x')); }", "command_injection"),
    # from property to property, through a getter, and through an object kept in a property
    ("class C { function a() { $this->x = $_GET['n']; } function b() { $this->y = $this->x; } function c() { echo $this->y; } }", "xss"),
    ("class C { function a() { $this->n = $_GET['n']; } function get() { return $this->n; } }\n$c = new C();\necho $c->get();", "xss"),
    ("class R { function __construct() { $this->g = $_GET; } function param($k) { return $this->g[$k]; } }\n"
     "class C { private R $r; function b() { system($this->r->param('x')); } }", "command_injection"),
    ("class R { function run($c) { system($c); } }\nclass C { function __construct(private R $r) {} function b() { $this->r->run($_GET['c']); } }",
     "command_injection"),
    ("class R { function run($c) { system($c); } }\nclass C { function __construct() { $this->r = new R(); } "
     "function b() { $this->r->run($_GET['c']); } }", "command_injection"),
    ("class U { public $n; }\nfunction show(U $u) { echo $u->n; }\n$u = new U();\n$u->n = $_GET['n'];\nshow($u);", "xss"),
    ("class C { function a() { $this->u = 'https://' . $_GET['h']; } function b() { curl_init($this->u); } }", "ssrf"),
    ("class C { function a() { $this->to = $_GET['u']; } function b() { header('Location: ' . $this->to); } }", "open_redirect"),
    ("class Db { function query($q) { return $this->run($q); } }\nclass C { private Db $db; function a() { $this->db->query('SELECT ' . $_GET['a']); } }",
     "sql_injection"),
])
def test_properties_carry_values_between_methods(tmp_path, code, cls):
    assert _classes(_scan(tmp_path, code + _RUNS)) == [cls]


@pytest.mark.parametrize("code", [
    "class C { function a() { $this->n = (int) $_GET['n']; } function b() { echo $this->n; } }",
    "class C { function a() { $this->n = $_GET['n']; $this->n = (int) $this->n; } function b() { echo $this->n; } }",
    "class C { function a() { $this->n = htmlspecialchars($_GET['n']); } function b() { echo $this->n; } }",
    "class C { function a() { $this->n = $_GET['n']; } function b() { $this->n = 'x'; echo $this->n; } }",
    "class C { function a() { $this->n = $_GET['n']; } function b() { echo htmlspecialchars($this->n); } }",
    "class C { function a() { $this->n = $_GET['n']; } function b() { if (!in_array($this->n, ['a'])) { return; } echo $this->n; } }",
    "class C { function a() { $this->n = $_GET['n']; if (!ctype_digit($this->n)) { $this->n = ''; } } function b() { echo $this->n; } }",
    "class C { function a() { $this->n = $_GET['n']; } function b() { echo $this->m; } }",
    "class C { function a() { $this->d['n'] = $_GET['n']; } function b() { echo $this->d['id']; } }",
    # other classes, also two subclasses of one parent, and two classes with one name
    "class C { function a() { $this->n = $_GET['n']; } }\nclass D { function b() { echo $this->n; } }",
    "class B {}\nclass C extends B { function a() { $this->n = $_GET['n']; } }\nclass D extends B { function b() { echo $this->n; } }",
    "class C { function __construct($n) { $this->n = $n; } function b() { echo $this->n; } }\nnew C('fixed');",
    # one event class for the whole application: what one place puts in does not come out in another
    "class E { function __construct($s) { $this->s = $s; } function get() { return $this->s; } }\n"
    "function log1() { $e = new E($_GET['n']); $e->get(); }\nfunction show() { $e = new E('fixed'); echo $e->get(); }",
    "class E { function set($s) { $this->s = $s; } function get() { return $this->s; } }\n"
    "function f() { $a = new E(); $a->set($_GET['n']); $b = new E(); echo $b->get(); }",
    "class E { function set($s) { $this->s = $s; } function get() { return $this->s; } }\n"
    "function f() { $a = new E(); $a->set($_GET['n']); $a = new E(); echo $a->get(); }",
    # a registry: one entry holds a request value, a lookup by another key does not
    "class App { function __construct() { $this->r = array_merge(['route' => $_GET['r'], 'php' => 'php'], $this->d); }\n"
    "function get($k) { return $this->r[$k]; } }\nfunction f(App $x) { system($x->get('php')); }",
    "class App { function __construct() { $this->r = ['route' => $_GET['r'], 'php' => 'php']; } function run() { system($this->r['php']); } }",
    "class C { function a() { $this->u = 'https://a.example/' . $_GET['id']; } function b() { curl_init($this->u); } }",
    "class C { function a() { $this->u = 'https://a.example/' . $_GET['id']; } function b() { return file_get_contents($this->u); } }",
    "class C { function a() { $this->to = '/page?id=' . $_GET['id']; } function b() { header('Location: ' . $this->to); } }",
    "class C { function a() { $this->x = $this->y; $this->y = $this->x; } function b() { echo $this->x; } }",
])
def test_properties_that_hold_no_request_value(tmp_path, code):
    assert _classes(_scan(tmp_path, code + _RUNS)) == []


@pytest.mark.parametrize("extra,found", [
    ("", []),                                                                     # two pages of one controller
    ("function run(C $c) { $c->one(); }\nfunction other(C $c) { $c->two(); }", []),
    ("function run(C $c) { $c->one(); $c->two(); }", ["xss"]),
    ("class D extends C { function all() { $this->one(); $this->two(); } }", ["xss"]),
])
def test_two_methods_are_linked_only_if_something_runs_both(tmp_path, extra, found):
    code = "class C { function one() { $this->n = $_GET['n']; } function two() { echo $this->n; } }\n"
    assert _classes(_scan(tmp_path, code + extra)) == found


def test_a_class_inside_a_condition_does_not_link_its_own_methods(tmp_path):
    code = ("if (!class_exists('C')) { class C { function a() { $this->n = $_GET['n']; } function b() { echo $this->n; }\n"
            "function p() { $this->a(); } function q() { $this->b(); } } }\n")
    assert _scan(tmp_path, code) == []
    assert _classes(_scan(tmp_path, code + "$c = new C();\n$c->p();\n$c->q();")) == ["xss"]


@pytest.mark.parametrize("extra,found", [
    ("function down() { $this->f = $_GET['f']; readfile($this->path()); }", [(4, 4)]),         # its own value, not up()'s
    ("function down() { $this->f = 'fixed'; readfile($this->path()); }", []),
    ("function down() { readfile($this->path()); }", []),
    ("}\nfunction other() { $c = new C(); readfile($c->path());", []),
    ("}\nfunction other() { $c = new C(); $c->up(); readfile($c->path());", [(5, 3)]),
    ("}\nfunction other() { $c = new C(); readfile($c->load());", [(5, 2)]),
])
def test_a_value_returned_by_a_getter_belongs_to_its_caller(tmp_path, extra, found):
    code = ("class C { function path() { return '/x/' . $this->f; }\n"
            "function load() { $this->read(); return $this->f; } function read() { $this->f = $_GET['f']; }\n"
            "function up() { $this->f = $_POST['f']; $y = $this->path(); }\n")
    assert [(f.sink_line - 1, f.source_line - 1) for f in _scan(tmp_path, code + extra + " }")] == found


def test_entries_of_an_array_kept_in_a_property_stay_apart(tmp_path):
    code = "class A { function __construct() { $this->r = ['route' => $_GET['r'], 'php' => 'php']; } function run() { system(%s); } }"
    assert _classes(_scan(tmp_path, code % "$this->r['route']")) == ["command_injection"]
    assert _classes(_scan(tmp_path, code % "implode(' ', $this->r)")) == ["command_injection"]


def test_the_most_direct_source_is_named(tmp_path):
    code = ("class C {\n function form() { $this->f = $_GET['f']; }\n function up() { $this->f = $_POST['f']; $this->del(); }\n"
            " function del() { unlink($this->f); }\n function run() { $this->form(); $this->up(); }\n}")
    assert [f.source_line for f in _scan(tmp_path, code)] == [4]


def test_the_temporary_name_of_an_upload_is_not_a_request_value(tmp_path):
    code = "class R { function __construct() { $this->f = $_FILES; } function read($n) { return file_get_contents($this->f[$n]['%s']); } }"
    assert _scan(tmp_path, code % "tmp_name") == []
    assert _classes(_scan(tmp_path, code % "name")) == ["path_traversal"]


def test_an_address_with_a_chosen_scheme_is_not_a_file(tmp_path):
    code = ("class C { function __construct() { $this->u = ($s ? 'https://' : 'http://') . 'a.example' . $_GET['p']; }"
            " function b() { unlink($this->u); } }")
    assert _scan(tmp_path, code) == []


def test_classes_sharing_a_name_do_not_share_properties(tmp_path):
    found = _scan(tmp_path, {"a.php": "class C { function a() { $this->n = $_GET['n']; } }", "b.php": "class C { function b() { echo $this->n; } }"})
    assert found == []


def test_a_finding_names_the_property_and_where_it_was_set(tmp_path):
    (tmp_path / "a.php").write_text("<?php\nclass C {\n function a() {\n  $v = $_GET['n'];\n  $this->n = $v;\n }\n"
                                    " function b() { $this->a(); $this->c(); }\n function c() { echo $this->n; }\n}\n", encoding="utf-8")
    found = run_aegis_taint(tmp_path)
    assert [f.line_start for f in found] == [8]
    assert "through the object property $n (set at a.php:5)" in found[0].explanation
    assert [(s.line, s.role) for s in found[0].flow] == [(4, "source"), (8, "sink")]


def test_many_linked_properties_finish_quickly(tmp_path):
    body = "".join(f"function m{i}() {{ $this->p{i} = $this->p{(i * 7) % 300} . $this->p{(i + 1) % 300}; echo $this->p{i}; }}\n" for i in range(300))
    started = time.monotonic()
    found = _scan(tmp_path, f"class C {{ function __construct() {{ $this->p0 = $_GET['a']; }}\n{body} }}\n"
                  "function _all($o) { " + "".join(f"$o->m{i}(); " for i in range(300)) + "}")
    assert found and time.monotonic() - started < 20


# ----- gaps found on published vulnerabilities (benchmarks/v2/php_pairs)
@pytest.mark.parametrize("code,cls", [
    ("function rows($sql, $p = []) { return Eloquent::DB()->select($sql, $p); }\n"
     "function devices($request) { $o = $request->get('order'); return rows(\"SELECT * FROM d ORDER BY $o\"); }", "sql_injection"),
    ("$app->get('/', function (Request $request) use ($app) { $s = $request->get('s'); $app['db']->fetchAll(\"select * from t order by $s\"); });",
     "sql_injection"),
    ("Route::get('/x', function () { echo $_GET['n']; });", "xss"),
    ("$app->get('/', fn ($request) => system($request->get('c')));", "command_injection"),
    ("class C extends Extension { function a() { $u = $this->owner->getRequest()->getVar('BackURL'); if ($u) { $this->owner->redirect($u); } } }",
     "open_redirect"),
    ("class C { function a() { $d = $this->params()->fromPost('dir'); return file_get_contents($d . '/x'); } }", "path_traversal"),
    ("if ($a) { function drop($l) { foreach ($l as $d) { q($d); } } }\nif ($b) { function drop($l) { foreach ($l as $d) { unlink($d); } } }\n"
     "drop($_POST['db']);", "path_traversal"),
])
def test_gaps_seen_in_published_vulnerabilities(tmp_path, code, cls):
    assert _classes(_scan(tmp_path, code)) == [cls]


@pytest.mark.parametrize("code", [
    "Eloquent::DB()->select('SELECT * FROM d WHERE id = ?', [$_GET['id']]);",
    "$app['db']->fetchAll('select * from t where id = ?', [$_GET['id']]);",
    "$n = $_GET['n'];\n$app->get('/', function ($n) { echo $n; });",                             # its own parameter
    "$app->get('/', function () { echo htmlspecialchars($_GET['n']); });",
    "$form->select($_GET['x']);\n$app['view']->fetchAll($_GET['x']);",
    "class C { function a() { $this->owner->redirect('/home?x=' . $this->owner->getRequest()->getVar('x')); } }",
    "if ($a) { function drop($l) { return 1; } }\nif ($b) { function drop($l) { return (int) $l; } }\nunlink(drop($_POST['db']));",
])
def test_look_alikes_of_those_gaps(tmp_path, code):
    assert _scan(tmp_path, code) == []


@pytest.mark.parametrize("check,found", [
    ("if (strpos(realpath($f), realpath($_SERVER['DOCUMENT_ROOT'])) !== 0) { exit; }", []),
    ("if (realpath($f) === false || strpos(realpath($f), $base) !== 0) { exit; }", []),
    ("if (!str_starts_with(realpath($f), $base)) { exit; }", []),
    ("$r = realpath($f);\nif (strncmp($r, $base, strlen($base)) !== 0) { exit; }", []),
    ("if (strpos($f, $base) !== 0) { exit; }", ["path_traversal"]),                              # /base/../../etc
    ("if (strpos(realpath($f), $base) === false) { exit; }", ["path_traversal"]),                # anywhere in the path
    ("if (strpos(realpath($f), $base) != 0) { exit; }", ["path_traversal"]),                     # false == 0
    ("if (strpos(realpath($f), realpath($_GET['b'])) !== 0) { exit; }", ["path_traversal"]),
    ("if (strpos(realpath($f), '/') !== 0) { exit; }", ["path_traversal"]),
    ("if (strpos(realpath($g), $base) !== 0) { exit; }", ["path_traversal"]),
    ("if (strpos(realpath($f), $base) !== 0) { log_it(); }", ["path_traversal"]),
    ("if (!realpath($f)) { exit; }", ["path_traversal"]),
    ("$r = realpath($f);\n$f = $_GET['g'];\nif (strpos($r, $base) !== 0) { exit; }", ["path_traversal"]),
])
def test_a_real_path_kept_inside_a_folder(tmp_path, check, found):
    assert _classes(_scan(tmp_path, f"$f = $root . $_GET['f'];\n{check}\nreadfile($f);")) == found


@pytest.mark.parametrize("kind,found", [("'int'", []), ("'bool'", []), ("PARAM_INT", []), ("'string'", ["path_traversal"]), ("$type", ["path_traversal"]),
                                        ("'interval'", ["path_traversal"])])
def test_a_request_helper_told_to_return_a_number(tmp_path, kind, found):
    code = "function param($n, $type) { return cast($_GET[$n], $type); }\nfunction cast($v, $type) { settype($v, $type); return $v; }\n"
    assert _classes(_scan(tmp_path, code + f"unlink('/x/' . param('id', {kind}));")) == found


@pytest.mark.parametrize("call,found", [
    ("preg_replace('@[^\\.a-z0-9_\\-]@', '', strtolower($_GET['f']))", []),
    ("preg_replace('/[^[:alnum:]]+/', '_', $_GET['f'])", []),
    ("preg_replace('/[^\\w]/', '', $_GET['f'])", []),
    ("preg_replace('/[^a-z.\\/]/', '', $_GET['f'])", ["path_traversal"]),
    ("preg_replace('/[^ -~]/', '', $_GET['f'])", ["path_traversal"]),                           # the range holds the slash
    ("preg_replace('/[^a-z.]/', '/', $_GET['f'])", ["path_traversal"]),
    ("preg_replace('/[^a-z.]/', $sep, $_GET['f'])", ["path_traversal"]),
    ("preg_replace('/^[^a-z.]/', '', $_GET['f'])", ["path_traversal"]),
    ("preg_replace('/[a-z.]/', '', $_GET['f'])", ["path_traversal"]),
])
def test_a_filter_that_leaves_only_some_characters(tmp_path, call, found):
    assert _classes(_scan(tmp_path, f"unlink('/x/' . {call});")) == found


@pytest.mark.parametrize("sink,found", [
    ("echo $f;", []), ("$db->query(\"select * from t where a = '$f'\");", []), ("system('ls ' . $f);", ["command_injection"]),
    ("$db->query(\"select * from t order by $f\");", ["sql_injection"]),
])
def test_what_such_a_filter_does_not_rule_out(tmp_path, sink, found):
    assert _classes(_scan(tmp_path, f"$f = preg_replace('/[^a-z. ();]/', '', $_GET['f']);\n{sink}")) == found


@pytest.mark.parametrize("check,use,found", [
    ("if (strpos($f, '..') !== false) { exit; }", "$root . '/' . $f", []),
    ("if (false !== strpos($f, '../')) { exit; }", "\"/x/$f.php\"", []),
    ("if (str_contains($f, '../') || str_contains($f, '..\\\\')) { exit; }", "'/x/' . $f", []),
    ("if (preg_match('/\\.\\./', $f)) { exit; }", "'/x/' . $f", []),
    ("$f = str_replace('..', '', $f);", "'/x/' . $f", []),
    ("if (strpos($f, '..') !== false) { exit; }\n$p = '/x/';\n$p .= $f;", "$p", []),
    ("if (strpos($f, '..') !== false) { exit; }", "$f", ["path_traversal"]),                     # /etc/passwd
    ("if (strpos($f, '..') != false) { exit; }", "'/x/' . $f", ["path_traversal"]),              # 0 == false
    ("if (strpos($f, '..')) { exit; }", "'/x/' . $f", ["path_traversal"]),
    ("if (strpos($f, '..') === 0) { exit; }", "'/x/' . $f", ["path_traversal"]),
    ("if (strpos($f, '/..') !== false) { exit; }", "'/x/' . $f", ["path_traversal"]),
    ("if (strpos($f, '..') === false) { exit; }", "'/x/' . $f", ["path_traversal"]),
    ("if (strpos($f, '..') !== false) { log_it(); }", "'/x/' . $f", ["path_traversal"]),
    ("if (strpos($g, '..') !== false) { exit; }", "'/x/' . $f", ["path_traversal"]),
    ("$f = str_replace('../', '', $f);", "'/x/' . $f", ["path_traversal"]),                      # ....//
])
def test_a_check_for_two_dots(tmp_path, check, use, found):
    assert _classes(_scan(tmp_path, f"$f = $_GET['f'];\n{check}\nreadfile({use});")) == found


def test_a_check_for_two_dots_only_rules_out_paths(tmp_path):
    code = "$f = $_GET['f'];\nif (strpos($f, '..') !== false) { exit; }\nsystem('ls /x/' . $f);\necho 'x' . $f;"
    assert sorted(_classes(_scan(tmp_path, code))) == ["command_injection", "xss"]


def test_copies_of_one_function(tmp_path):
    fail = "function fail($m) { die($m); }"
    same = _scan(tmp_path / "a", {"one.php": fail, "two.php": fail, "page.php": "fail($_GET['m']);"})
    assert [f.sink_file for f in same] == ["one.php"]
    own = _scan(tmp_path / "b", {"one.php": "function fail($m) { echo $m; }", "page.php": f"{fail}\nfail($_GET['m']);"})
    assert [f.sink_file for f in own] == ["page.php"]


@pytest.mark.parametrize("helper,call,found", [
    ("function css($name, $v) { return $name . ':' . $v; }", "css('float', $_GET['x'])", ["xss"]),             # only a word
    ("function field($label, $v) { $w = (int) $label; return \"<b class='$label'>$v</b>\"; }", "field('numeric', $_GET['x'])", ["xss"]),
    ("function get($n, $t) { switch ($t) { case 'int': return (int) $_GET[$n]; } return $_GET[$n]; }", "get('x', 'int')", []),
    ("function get($n, $t) { switch ($t) { case 'int': return (int) $_GET[$n]; } return $_GET[$n]; }", "get('x', 'float')", ["xss"]),
    ("function get($n, $t) { if ($t === 'bool') { return (bool) $_GET[$n]; } return $_GET[$n]; }", "get('x', 'bool')", []),
    ("function get($n, $t) { if (in_array($t, ['int', 'integer'])) { return intval($_GET[$n]); } return $_GET[$n]; }", "get('x', 'integer')", []),
    ("function get($n, $t) { return match (strtolower($t)) { 'int', 'uint' => (int) $_GET[$n], default => $_GET[$n] }; }", "get('x', 'uint')", []),
    ("function get($n, $t) { return R::read($n, $t); }\nclass R { static function read($n, $t) { return self::cast($_GET[$n], $t); }\n"
     "static function cast($v, $t) { settype($v, $t); return $v; } }", "get('x', 'int')", []),
    ("function get($n, $t) { return back($n, $t); }\nfunction back($n, $t) { return $n ? $_GET[$n] : get($n, $t); }", "back('x', 'int')", ["xss"]),
])
def test_a_type_name_counts_only_where_it_converts(tmp_path, helper, call, found):
    assert _classes(_scan(tmp_path, f"{helper}\necho {call};")) == found


@pytest.mark.parametrize("cases,found", [
    ("case 'day': case \"hour\": show($p); break;", []),
    ("case 'day': $x = 1; case 'hour': show($p); break;", []),
    ("case 'day': break; default: show($p);", ["xss"]),
    ("case 'day': default: show($p);", ["xss"]),
    ("default: $x = 1; case 'day': show($p);", ["xss"]),                                         # runs on into 'day'
    ("default: break; case 'day': show($p);", []),
    ("case 0: show($p);", ["xss"]),                                                              # PHP 7: 'abc' == 0
    ("case $other: show($p);", ["xss"]),
    ("case \"$other\": show($p);", ["xss"]),
    ("case 'day': $p = $_GET['q']; case 'hour': show($p); break;", ["xss"]),
    ("case 'day': $x = 1; }\nshow($p);\nswitch (1) {", ["xss"]),                                 # after the switch
])
def test_a_case_says_what_the_value_is(tmp_path, cases, found):
    assert _classes(_scan(tmp_path, f"function show($v) {{ exit($v); }}\n$p = $_GET['p'];\nswitch ($p) {{ {cases} }}")) == found


def test_a_case_inside_a_route_handler(tmp_path):
    code = ("function hist($request) { return allow(1, function ($id) use ($request) { $t = $request->get('t');\n"
            "switch (strtolower($t)) { case 'day': case 'hour': show($t); break; } }); }\nfunction show($v) { exit($v); }")
    assert _scan(tmp_path, code) == []
    assert _classes(_scan(tmp_path, code.replace("case 'hour'", "default"))) == ["xss"]


@pytest.mark.parametrize("check,use,found", [
    ("if (strpos($f, '..') !== false || strpos($f, $base) !== 0) { exit; }", "$f", []),
    ("if (strpos($f, '..') !== false || 0 !== strpos($f, $base)) { exit; }", "$f", []),
    ("$ok = Str::startsWith($f, base_dir());\nif (!$ok || Str::contains($f, '..')) { exit; }", "$f", []),
    ("$f = str_replace('..', '-', $f);\nif (!str_starts_with($f, '/srv/files/')) { exit; }", "$f", []),
    ("$p = $base . '/' . $f;\nif (strpos($p, '..') !== false) { exit; }", "$p", []),               # checked after it is put together
    ("if (0 !== strpos(realpath($f), $base)) { exit; }", "$f", []),
    ("if (!Str::startsWith($f, $base)) { exit; }", "$f", ["path_traversal"]),                       # /base/../../etc
    ("if (strpos($f, '..') !== false || !Str::startsWith($f, '/')) { exit; }", "$f", ["path_traversal"]),
    ("if (strpos($f, '..') !== false || strpos($f, $_GET['base']) !== 0) { exit; }", "$f", ["path_traversal"]),
    ("if (strpos($f, '..') !== false && strpos($f, $base) !== 0) { exit; }", "$f", ["path_traversal"]),    # one is enough to pass
    ("if (strpos($f, '..') !== false || strpos($f, $base) === false) { exit; }", "$f", ["path_traversal"]),
    ("$f = str_replace('..', '.', $f);", "'/x/' . $f", ["path_traversal"]),                          # "...." gives ".."
    ("$f = str_replace('..', $with, $f);", "'/x/' . $f", ["path_traversal"]),
    ("if (Text::contains($f, '..')) { exit; }", "'/x/' . $f", ["path_traversal"]),                   # not known
    ("$f = preg_replace('/[^a-z\\/]/', '', $f);", "'/x/' . $f", []),
    ("$f = preg_replace('/[^a-z\\/]/', '', $f);", "$f", ["path_traversal"]),                         # /etc/passwd
])
def test_a_path_has_two_dangers(tmp_path, check, use, found):
    assert _classes(_scan(tmp_path, f"$f = $_GET['f'];\n{check}\nreadfile({use});")) == found


@pytest.mark.parametrize("check,found", [("if (strpos($f, '..') !== false) { exit; }", []), ("", ["path_traversal"])])
def test_a_path_checked_by_the_caller(tmp_path, check, found):
    code = f"function load($n) {{ return file_get_contents('/srv/files/' . $n); }}\n$f = $_GET['f'];\n{check}\nload($f);"
    assert _classes(_scan(tmp_path, code)) == found


@pytest.mark.parametrize("code,found", [
    ("echo str_replace($_GET['q'], '<b>found</b>', $text);", []),
    ("echo preg_replace('/' . preg_quote($_GET['q']) . '/', 'x', $text);", []),
    ("echo str_replace('a', $_GET['q'], $text);", ["xss"]),
    ("echo str_ireplace('a', 'b', $_GET['q']);", ["xss"]),
])
def test_the_text_looked_for_is_not_in_the_result(tmp_path, code, found):
    assert _classes(_scan(tmp_path, code)) == found


@pytest.mark.parametrize("cases,found", [
    ("case 'a': case 'b': break; default: exit;", []),
    ("case 'a': $x = 1; break; default: throw new E();", []),
    ("default: exit; case 'a': break;", []),
    ("case 'a': case 'b': break;", ["xss"]),                                                      # no default: anything passes
    ("case 'a': break; default: $x = 1;", ["xss"]),
    ("case 'a': break; default: if ($y) { break; } exit;", ["xss"]),
    ("case 'a': break; default: log_it($p); break;", ["xss"]),
    ("case 'a': $p = $_GET['q']; break; default: exit;", ["xss"]),
])
def test_a_switch_that_refuses_everything_else(tmp_path, cases, found):
    assert _classes(_scan(tmp_path, f"$p = $_GET['p'];\nswitch ($p) {{ {cases} }}\necho $p;")) == found


def test_a_switch_on_a_property_in_a_method_of_its_own(tmp_path):
    code = ("class E { public $t = 'json'; function setT($t) { $this->t = $t; } function go() { switch ($this->t) { case 'json': case 'csv': break;\n"
            "default: throw new X(); } file_put_contents('/x/a.' . $this->t, 1); } }\n$e = new E(); $e->setT($_GET['t']); $e->go();")
    assert _scan(tmp_path, code) == []
    assert _classes(_scan(tmp_path, code.replace("throw new X();", ""))) == ["path_traversal"]


@pytest.mark.parametrize("code,found", [
    ("$_GET['id'] = (int) $_GET['id'];\necho $_GET['id'];", []),
    ("$d = $_POST;\n$d['id'] = intval($d['id']);\necho $d['id'];", []),
    ("$d = $_POST;\n$d['id'] = intval($d['id']);\necho $d['name'];", ["xss"]),
    ("$d = [];\n$d['id'] = 1;\n$d[$k] = $_GET['v'];\necho $d['id'];", ["xss"]),                     # $k may be 'id'
    ("$_GET['id'] = (int) $_GET['id'];\nif ($x) { $_GET['id'] = $_GET['raw']; }\necho $_GET['id'];", ["xss"]),
    ("if ($x) { $_GET['id'] = (int) $_GET['id']; }\necho $_GET['id'];", ["xss"]),
    ("foreach ($rows as $r) { echo $d['id']; $d['id'] = $_GET['v']; }", ["xss"]),
])
def test_an_entry_written_back(tmp_path, code, found):
    assert _classes(_scan(tmp_path, code)) == found


@pytest.mark.parametrize("code,found", [
    ("isset($_GET['id']) || $_GET['id'] = 1;\necho $_GET['id'];", ["xss"]),
    ("isset($_GET['id']) or $_GET['id'] = 1;\necho $_GET['id'];", ["xss"]),
    ("!isset($_GET['id']) && ($_GET['id'] = 1);\necho $_GET['id'];", ["xss"]),
    ("$c and $_GET['id'] = 1;\necho $_GET['id'];", ["xss"]),
    ("$c ?? $_GET['id'] = 1;\necho $_GET['id'];", ["xss"]),
    ("$x = $_GET['x'];\n$c && $x = 1;\necho $x;", ["xss"]),
    ("$x = 1;\n$c && $x = $_GET['x'];\necho $x;", ["xss"]),
    ("($_GET['id'] = 1) && $c;\necho $_GET['id'];", []),                                         # the left side always runs
    ("isset($_GET['id']) && $_GET['id'] = (int) $_GET['id'];\necho $_GET['id'];", []),           # nothing there otherwise
    ("empty($_GET['id']) || $_GET['id'] = (int) $_GET['id'];\necho $_GET['id'];", []),
    ("if (isset($_GET['id'])) { $_GET['id'] = (int) $_GET['id']; }\necho $_GET['id'];", []),
    ("isset($_GET['a']) && $_GET['id'] = (int) $_GET['id'];\necho $_GET['id'];", ["xss"]),
    ("ctype_digit($_GET['id']) || $_GET['id'] = 1;\necho $_GET['id'];", []),
    ("ctype_digit($_GET['id']) && $_GET['id'] = 1;\necho $_GET['id'];", ["xss"]),
])
def test_the_right_side_of_and_and_or_may_not_run(tmp_path, code, found):
    assert _classes(_scan(tmp_path, code)) == found


@pytest.mark.parametrize("code,found", [
    ("if ($c && ($x = (int) $x)) { echo $x; }", []),                                              # both sides ran
    ("if ($c && ($x = (int) $x)) { }\necho $x;", ["xss"]),
    ("if ($c || ($x = (int) $x)) { echo $x; }", ["xss"]),
    ("if ($c || ($x = (int) $x)) { } else { echo $x; }", []),
    ("if (!($c && ($x = (int) $x))) { exit; }\necho $x;", []),
    ("while ($c && ($x = (int) $x)) { echo $x; }", []),
    ("while ($c && ($x = (int) $x)) { }\necho $x;", ["xss"]),
    ("echo $c && ($x = (int) $x) ? $x : '';", []),
    ("echo $c && ($x = (int) $x) ? '' : $x;", ["xss"]),
])
def test_an_assignment_inside_a_condition(tmp_path, code, found):
    assert _classes(_scan(tmp_path, f"$x = $_GET['x'];\n{code}")) == found


@pytest.mark.parametrize("code,found", [
    ("if (isset($_GET['b'])) { $y = $_GET['b']; exit; }\necho $y;", ["xss"]),                    # $y is still what 'a' held
    ("if (isset($_GET['b'])) { $y = $_GET['b']; $y = 1; }\necho $y;", ["xss"]),
    ("if ($c) { $y = $_GET['b']; exit; } elseif (isset($_GET['b'])) { exit; }\necho $y;", ["xss"]),
    ("if ($c) { $y = $_GET['b']; exit; } else { if (isset($_GET['b'])) { exit; } echo $y; }", ["xss"]),
    ("if ($c) { $y = 1; } else { $y = 2; }\necho $y;", []),
    ("if ($c) { $z = 1; }\nif (!ctype_digit($_GET['a'])) { exit; }\necho $y;", []),               # untouched: still known
    ("if ($c) { $y .= $_GET['b']; }\nif (!ctype_digit($_GET['a'])) { exit; }\necho $y;", ["xss", "xss"]),       # 'a' and 'b'
])
def test_a_branch_says_nothing_about_the_path_around_it(tmp_path, code, found):
    assert _classes(_scan(tmp_path, f"$y = $_GET['a'];\n{code}")) == found


@pytest.mark.parametrize("cases,found", [
    ("case 'x': $y = $_GET['t']; exit; case 'z': echo $y;", ["xss"]),                             # $y is still what 'a' held
    ("case 'x': $y = $_GET['t']; break; case 'z': $y = 1; break; default: exit; } if (true) { echo $y;", []),      # 'x' or 1
    ("case 'x': $y = $_GET['t']; exit; case 'z': break; } if (ctype_digit($_GET['t'])) { echo $y;", ["xss"]),
    ("case 'x': $y = 1; case 'z': echo $y;", ["xss"]),                                            # 'z' is also reached directly
    ("case 'x': $z = 1; break; } if (ctype_digit($_GET['a'])) { echo $y;", []),                   # untouched: still known
    ("case 'x': $y = $_GET['t']; echo $y;", []),
])
def test_a_case_says_nothing_about_the_other_cases(tmp_path, cases, found):
    assert _classes(_scan(tmp_path, f"$y = $_GET['a'];\nswitch ($_GET['t']) {{ {cases} }}")) == found


@pytest.mark.parametrize("code,found", [
    ("echo 'https://' . $_SERVER['HTTP_HOST'] . '/a';", []),
    ("function base() { return 'https://' . $_SERVER[\"HTTP_HOST\"]; }\necho base();", []),
    ("echo $request->header('Host');", []),
    ("echo $request->headers->get('host');", []),
    ("echo Request::header('Host');", []),
    ("echo $_SERVER['HTTP_HOST'] . $_GET['p'];", ["xss"]),                                        # the rest of the text still counts
    ("echo $_SERVER['HTTP_USER_AGENT'];", ["xss"]),
    ("echo $_GET['HTTP_HOST'];", ["xss"]),
    ("echo $request->header('X-Name');", ["xss"]),
    ("echo $request->cookie('host');", ["xss"]),
    ("echo $request->attributes->get('host');", ["xss"]),
    ("mysqli_query($c, \"SELECT * FROM sites WHERE host = '\" . $_SERVER['HTTP_HOST'] . \"'\");", ["sql_injection"]),
    ("system('ping ' . $_SERVER['HTTP_HOST']);", ["command_injection"]),
    ("include 'sites/' . $_SERVER['HTTP_HOST'] . '.php';", ["path_traversal"]),
])
def test_the_host_header_is_no_xss(tmp_path, code, found):
    assert _classes(_scan(tmp_path, code)) == found


def test_every_source_line_is_named(tmp_path):
    code = "if ($c) {\n$x = $_GET['a'];\n} else {\n$x = $_POST['b'];\n}\n$x .= $_COOKIE['c'] . $_GET['d'];\necho $x;"
    assert [(f.source_line, f.sink_line) for f in _scan(tmp_path, code)] == [(3, 8), (5, 8), (7, 8)]
    found = run_aegis_taint(tmp_path)
    assert len(found) == 1                                          # one finding per line, naming them all
    assert "read at a.php:3 " in found[0].explanation and "also receives request values read at: a.php:5, a.php:7." in found[0].explanation


def test_the_source_named_first_is_the_clearest(tmp_path):
    found = _scan(tmp_path, {
        "a.php": "function show($v) {\n echo $v . $_GET['near'];\n}\nshow($_GET['far']);",
        "b.php": "$x = $_GET['x'];\nif ($c) { $x = addslashes($_GET['y']);\n$x = trim($x); }\nmysqli_query($l, 'SELECT ' . $x);",
    })
    assert [(f.source_file, f.source_line, len(f.path)) for f in found] == [("a.php", 3, 0), ("a.php", 5, 1), ("b.php", 2, 0), ("b.php", 3, 0)]
    assert [bool(f.detail) for f in found if f.sink_file == "b.php"] == [False, True]        # escaped, only the quotes are missing


@pytest.mark.parametrize("code,found", [
    ("$d = ['a' => $_GET['a'], 'b' => 1];\necho $d['b'];", []),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\necho $d['a'];", ["xss"]),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\necho $d[$k];", ["xss"]),                               # $k may be 'a'
    ("$d = ['a' => $_GET['a'], 'b' => 1];\necho implode($d);", ["xss"]),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\necho $d['c'];", ["xss"]),                             # not known: anything it holds
    ("$d = ['b' => 1, $k => $_GET['a']];\necho $d['b'];", ["xss"]),
    ("$d = ['b' => 1, ...$_GET];\necho $d['b'];", ["xss"]),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\n$d['c'] = 2;\necho $d['b'];", []),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\n$d['b'] = $_GET['b'];\necho $d['b'];", ["xss"]),
    ("$d = ['a' => 1, 'b' => 1];\n$d['b']['x'] = $_GET['b'];\necho $d['b']['x'];", ["xss"]),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\n$d['b']['x'] = $_GET['b'];\necho $d['b'];", ["xss"]),
    ("$d = ['a' => 1, 'b' => 1];\n$d[$k] = $_GET['b'];\necho $d['b'];", ["xss"]),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\n$e = $d;\necho $e['b'];", []),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\nforeach ($d as $v) { echo $v; }", ["xss"]),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\nif ($c) { $d = $_GET; }\necho $d['b'];", ["xss", "xss"]),       # two sources
    ("$d = ['a' => $_GET['a'], 'b' => 1];\n$d = array_merge($d, ['b' => 2]);\necho $d['b'];", []),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\n$d = array_merge($d, $_POST);\necho $d['b'];", ["xss"]),
    ("$d = ['a' => $_GET['a'], 'b' => 1];\nif (!ctype_digit($_GET['a'])) { exit; }\necho $d['a'];", []),
])
def test_the_keys_of_an_array_are_kept_apart(tmp_path, code, found):
    assert _classes(_scan(tmp_path, code)) == found


@pytest.mark.parametrize("code,found", [
    ("function f() { return ['a' => $_GET['a'], 'b' => 1]; }\n$d = f();\necho $d['b'];", []),
    ("function f() { return ['a' => $_GET['a'], 'b' => 1]; }\n$d = f();\necho $d['a'];", ["xss"]),
    ("function f() { return ['a' => $_GET['a'], 'b' => 1]; }\necho f()['b'];", []),
    ("function f() { return ['a' => $_GET['a'], 'b' => 1]; }\necho f()['a'];", ["xss"]),
    ("function f() { $r = ['b' => 1]; $r['a'] = $_GET['a']; return $r; }\n$d = f();\necho $d['b'];", []),
    ("function f($c) { if ($c) { return false; } return ['a' => $_GET['a'], 'b' => 1]; }\n$d = f(1);\necho $d['b'];", []),
    ("function f($c) { if ($c) { return $_POST; } return ['a' => $_GET['a'], 'b' => 1]; }\n$d = f(1);\necho $d['b'];", ["xss"]),
    ("function f($x) { return ['a' => $x, 'b' => 1]; }\n$d = f($_GET['x']);\necho $d['b'];", []),
    ("function f($x) { return ['a' => $x, 'b' => 1]; }\n$d = f($_GET['x']);\necho $d['a'];", ["xss"]),
    ("function f($o) { echo $o['b']; }\nf(['a' => $_GET['a'], 'b' => 1]);", []),
    ("function f($o) { echo $o['a']; }\nf(['a' => $_GET['a'], 'b' => 1]);", ["xss"]),
    ("function f($o) { echo $o['c']; }\nf(['a' => $_GET['a'], 'b' => 1]);", ["xss"]),
    ("function f($o) { echo $o['a']; }\nf($_GET);", ["xss"]),
    ("function f($o) { foreach ($o as $r) { echo $r['b']; } }\nf(['b' => 1, 'l' => $_GET['l']]);", ["xss"]),    # an entry of an entry
    ("function f($o) { $o = current($o); echo $o['b']; }\nf(['b' => 1, 'l' => $_GET['l']]);", ["xss"]),          # it is another array now
    ("function g($o) { echo $o['b']; }\nfunction f($o) { g($o); }\nf(['a' => $_GET['a'], 'b' => 1]);", []),
    ("function g($o) { echo $o['a']; }\nfunction f($o) { g($o); }\nf(['a' => $_GET['a'], 'b' => 1]);", ["xss"]),
    ("function f($o) { $o = array_merge(['b' => 1], $o); echo $o['b']; }\nf(['a' => $_GET['a']]);", ["xss"]),
    ("function f($o) { $o = array_merge(['b' => 1], $o); echo $o['b']; }\nf(['a' => $_GET['a'], 'b' => 2]);", []),
])
def test_the_keys_of_an_array_given_to_or_by_a_function(tmp_path, code, found):
    assert _classes(_scan(tmp_path, code)) == found


def test_an_object_filled_from_one_array(tmp_path):
    code = ("class R {\npublic $q; public $c;\nstatic function make($more = []) {\n$all = array_merge(['q' => $_GET, 'c' => $_COOKIE], $more);\n"
            "return new self($all);\n}\nfunction __construct($all = []) { $this->q = $all['q'] ?? []; $this->c = $all['c'] ?? []; }\n"
            "function show() {\necho $this->q['x'];\n}\n}\n$r = R::make(); $r->show();")
    found = _scan(tmp_path, code)
    assert [(f.sink_line, f.source_line) for f in found] == [(10, 5)]


_ASK = "\n$x = $_GET['x'];\nif (!ok($x)) { exit; }\necho $x;"


@pytest.mark.parametrize("body,found", [
    ("return ctype_digit($v);", []),
    ("return in_array($v, ['a', 'b'], true);", []),
    ("return (bool) preg_match('/^[a-z]+$/D', $v);", ["xss"]),                       # a cast is not looked through
    ("return preg_match('/^[a-z]+$/D', $v) === 1;", ["xss"]),
    ("if (ctype_digit($v)) { return true; } return false;", []),
    ("if (!ctype_digit($v)) { return false; } return true;", []),
    ("if (!ctype_digit($v)) { throw new E(); } return true;", []),
    ("if (ctype_digit($v)) { return true; }", []),                                    # no answer is a no
    ("return $v && ctype_digit($v);", []),
    ("if ($v == 'a') { return true; } return ctype_digit($v);", []),
    ("foreach (['a'] as $a) { if (ctype_digit($v)) { return true; } } return false;", []),
    # weak or partial checks prove nothing
    ("return strlen($v) > 3;", ["xss"]),
    ("return preg_match('/[a-z]/', $v);", ["xss"]),
    ("return true;", ["xss"]),
    ("if ($c) { return true; } return ctype_digit($v);", ["xss"]),                    # one way to a yes without a check
    ("$pre = apply_filter('x', $v); if ($pre !== null) { return $pre; } return ctype_digit($v);", ["xss"]),
    ("return ctype_digit($v) || $this_is_admin;", ["xss"]),
    ("return !ctype_digit($v);", ["xss"]),
    ("$v = basename($v); return in_array($v, ['a']);", ["xss"]),                      # it checked another value
    ("$v = (int) $v; return true;", ["xss"]),
    ("$f = function ($v) { return true; }; return ctype_digit($v);", ["xss"]),        # the closure's $v hides the parameter: not trusted
    ("return ok($v);", ["xss"]),
])
def test_a_function_that_answers_yes_or_no(tmp_path, body, found):
    assert _classes(_scan(tmp_path, f"function ok($v) {{ {body} }}{_ASK}")) == found


@pytest.mark.parametrize("code,found", [
    ("function bad($v) { return !ctype_digit($v); }\n$x = $_GET['x'];\nif (bad($x)) { exit; }\necho $x;", []),
    ("function ok($v) { return ctype_digit($v); }\n$x = $_GET['x'];\nif (ok($x)) { exit; }\necho $x;", ["xss"]),       # the wrong way round
    ("function ok($v) { return ctype_digit($v); }\n$x = $_GET['x'];\nif (ok($x)) { echo $x; } else { echo 1; }", []),
    ("function ok($v) { return ctype_digit($v); }\n$x = $_GET['x'];\nok($x);\necho $x;", ["xss"]),                      # the answer is ignored
    ("function ok($v) { return ctype_digit($v); }\n$x = $_GET['x'];\n$y = ok($x);\nif (!$y) { exit; }\necho $x;", []),
    ("function ok($v) { return ctype_digit($v); }\n$x = $_GET['x'];\nif (!ok(trim($x))) { exit; }\necho $x;", ["xss"]),
    ("function ok($n, $v) { return ctype_digit($v); }\n$x = $_GET['x'];\nif (!ok($x, 1)) { exit; }\necho $x;", ["xss"]),   # another parameter
    ("function ok($n, $v) { return ctype_digit($v); }\n$x = $_GET['x'];\nif (!ok(...[1, $x])) { exit; }\necho $x;", ["xss"]),
    ("function ok(&$v) { return ctype_digit($v); }\n$x = $_GET['x'];\nif (!ok($x)) { exit; }\necho $x;", ["xss"]),
    ("function ok($v) { return ctype_digit($v); }\nif (!ok($_GET['x'])) { exit; }\necho $_GET['x'];", []),
    ("function ok($v) { return ctype_digit($v); }\n$x = $_GET['x'];\nif (ok($x) === true) { echo $x; }", []),
    ("function ok($v) { return ctype_digit($v); }\n$x = $_GET['x'];\nif (ok($x) == false) { exit; }\necho $x;", []),
    ("function ok($v): bool { return ctype_digit($v); }\n$x = $_GET['x'];\nif (ok($x) === false) { exit; }\necho $x;", []),
    ("function ok($v) { if (ctype_digit($v)) { return true; } }\n$x = $_GET['x'];\nif (ok($x) === false) { exit; }\necho $x;", ["xss"]),   # null
    ("class C { static function ok($v) { return ctype_digit($v); } }\n$x = $_GET['x'];\nif (!C::ok($x)) { exit; }\necho $x;", []),
    ("class C { function ok($v) { return ctype_digit($v); } function go() { $x = $_GET['x']; if (!$this->ok($x)) { return; } echo $x; } }", []),
    ("class C { function go() { $x = $_GET['x']; if (!$this->other->ok($x)) { return; } echo $x; } }", ["xss"]),
])
def test_the_answer_of_a_check_function_is_used(tmp_path, code, found):
    assert _classes(_scan(tmp_path, code)) == found


def test_a_check_function_only_rules_out_what_it_checks(tmp_path):
    code = "function ok($v) {{ return strpos($v, '..') === false; }}\n$x = $_GET['x'];\nif (!ok($x)) {{ exit; }}\n{};"
    assert _scan(tmp_path, code.format("readfile('/srv/files/' . $x)")) == []
    assert _classes(_scan(tmp_path, code.format("readfile($x)"))) == ["path_traversal"]
    assert _classes(_scan(tmp_path, code.format("echo $x"))) == ["xss"]


def test_a_property_of_another_object_with_the_same_name(tmp_path):
    code = ("class Job { public $type = 'a'; function setType($t) { $this->type = $t; }\nfunction run() { $w = new Writer(); unlink($w->name()); } }\n"
            "class Writer { public $type = 'json'; function setType($t) { $this->type = $t; } function name() { return '/b/x.' . $this->type; } }\n"
            "$j = new Job(); $j->setType($_GET['t']); $j->run();")
    assert _scan(tmp_path, code) == []
    assert _classes(_scan(tmp_path, code.replace("new Writer();", "new Writer(); $w->setType($this->type);"))) == ["path_traversal"]


_LIBRENMS = (r"""if (preg_match('/^([a-z_]+)(?: (desc|asc))?$/i', $x, $m)) { $x = "d.`$m[1]` " . ($m[2] ?? 'ASC'); } else { $x = 'a ASC'; }"""
             "\nmysqli_query($c, \"SELECT * FROM d ORDER BY $x\");")


@pytest.mark.parametrize("code,found", [
    (_LIBRENMS, []),
    (_LIBRENMS.replace("[a-z_]+", ".+"), ["sql_injection"]),
    # each group on its own, anchored or not
    (r"preg_match('/^(\d+)-(.*)$/', $x, $m); echo $m[1];", []),
    (r"preg_match('/^(\d+)-(.*)$/', $x, $m); echo $m[2];", ["xss"]),
    (r"preg_match('/^(\d+)-(.*)$/', $x, $m); echo $m[0];", ["xss"]),
    (r"preg_match('/id=(\d+)/', $x, $m); echo $m[1];", []),
    (r"preg_match('/id=(\d+)/', $x, $m); echo $m[0];", []),
    (r"preg_match('/id=(\d+)/', $x, $m); echo $x;", ["xss"]),                         # the value itself is not checked
    (r"if (!preg_match('/(\d+)/', $x, $m)) { exit; } echo $m[1];", []),
    (r"echo preg_match('/(\d+)/', $x, $m) ? $m[1] : '';", []),
    # numbering: groups that capture nothing do not count, inner groups do
    (r"preg_match('/(?:a|b)(?=c)(\d+)(.*)/', $x, $m); echo $m[1];", []),
    (r"preg_match('/(?:a|b)(?=c)(\d+)(.*)/', $x, $m); echo $m[2];", ["xss"]),
    (r"preg_match('/((\d+)<)/', $x, $m); echo $m[2];", []),
    (r"preg_match('/((\d+)<)/', $x, $m); echo $m[1];", ["xss"]),
    (r"preg_match('/\((\d+)\)(.*)/', $x, $m); echo $m[1];", []),
    (r"preg_match('/[(](.*)([\])]+)/', $x, $m); echo $m[1];", ["xss"]),
    (r"preg_match('/[(](.*)([\])]+)/', $x, $m); echo $m[2];", []),
    # names
    (r"preg_match('/(?<id>\d+)(?P<rest>.*)/', $x, $m); echo $m['id'] . $m[1];", []),
    (r"preg_match('/(?<id>\d+)(?P<rest>.*)/', $x, $m); echo $m['rest'];", ["xss"]),
    # only what the characters rule out
    (r"preg_match('/^([\w ]+)$/', $x, $m); echo $m[1];", []),
    (r"preg_match('/^([\w ]+)$/', $x, $m); mysqli_query($c, 'SELECT ' . $m[1]);", ["sql_injection"]),
    (r"preg_match('/^([\w.\/]+)$/', $x, $m); readfile('/a/' . $m[1]);", ["path_traversal"]),
    (r"preg_match('/^(\w+)$/', $x, $m); readfile('/a/' . $m[1]);", []),
    (r"preg_match('/^([^<>]+)$/', $x, $m); echo $m[1];", ["xss"]),                    # quotes are left
    (r"preg_match('/^([\w.]+)$/', $x, $m); curl_init('http://' . $m[1]);", ["ssrf"]),
    (r"preg_match('/^(\w+)$/', $x, $m); header('Location: https://' . $m[1]);", ["open_redirect"]),
    # not known which group it is, or what it holds: still the visitor's
    (r"preg_match('/(\d+)/', $x, $m); echo $m[$i];", ["xss"]),
    (r"preg_match('/(\d+)/', $x, $m); echo implode($m);", ["xss"]),
    (r"preg_match('/(\d+)/', $x, $m); $m[1] = $x; echo $m[1];", ["xss"]),
    (r"preg_match('/(\d+)/', $x, $m); preg_match('/(.+)/', $x, $m); echo $m[1];", ["xss"]),
    (r"if ($c) { preg_match('/(\d+)/', $x, $m); } else { preg_match('/(.+)/', $x, $m); } echo $m[1];", ["xss"]),
    (r"preg_match($p, $x, $m); echo $m[1];", ["xss"]),
    (r"""preg_match("/($p)(\d+)/", $x, $m); echo $m[2];""", ["xss"]),
    (r"""preg_match("/(\\d+)/", $x, $m); echo $m[1];""", []),
    (r"""preg_match("/\x28.*)(\d+)/", $x, $m); echo $m[1];""", ["xss"]),
    (r"preg_match('/(\\\\d+)(.)/', $x, $m); echo $m[2];", ["xss"]),
    (r"preg_match('/(?|(\d+)|(.+))/', $x, $m); echo $m[1];", ["xss"]),                # both are group 1
    (r"preg_match('/(.+)(?:=(?1))(\d+)/', $x, $m); echo $m[2];", ["xss"]),
    (r"preg_match('/\Q(\E(.+)(\d+)/', $x, $m); echo $m[2];", ["xss"]),
    ("preg_match('/a # (\n(.+)(\\d+)/x', $x, $m); echo $m[2];", ["xss"]),
    (r"preg_match('/(.)(\1)/', $x, $m); echo $m[2];", ["xss"]),
    (r"preg_match('/(\D+)/', $x, $m); echo $m[1];", ["xss"]),
    (r"preg_match('/([\d[:punct:]]+)/', $x, $m); echo $m[1];", ["xss"]),
    (r"preg_match('/([\pN]+)/', $x, $m); echo $m[1];", ["xss"]),                      # a set that cannot be read
    (r"preg_match('/(\d{1,3})({.*})/', $x, $m); echo $m[1];", []),
])
def test_what_a_pattern_captures(tmp_path, code, found):
    assert _classes(_scan(tmp_path, "$x = $_GET['x'];\n" + code)) == found


def test_captured_text_is_followed_out_of_a_function(tmp_path):
    code = "function part($v) {{ preg_match('/^(\\w+):(.*)$/', $v, $m); return $m[{}]; }}\necho part($_GET['x']);"
    assert _scan(tmp_path, code.format(1)) == []
    assert _classes(_scan(tmp_path, code.format(2))) == ["xss"]


@pytest.mark.parametrize("code,found", [
    ("echo rex_escape($_GET['x']);", []),
    ("echo '<a title=\"' . rex_escape($_GET['x'], 'html_attr') . '\">';", []),
    ("$a = rex_escape($_GET['x']); echo implode(', ', $a);", []),
    ("mysqli_query($c, 'SELECT ' . rex_escape($_GET['x']));", ["sql_injection"]),     # made for HTML only
    ("system(rex_escape($_GET['x']));", ["command_injection"]),
    ("echo rex_escape($_GET['x']) . $_GET['y'];", ["xss"]),
])
def test_redaxo_escape(tmp_path, code, found):
    assert _classes(_scan(tmp_path, code)) == found


@pytest.mark.parametrize("code,found", [
    ("if (Director::is_site_url($u)) { header('Location: ' . $u); }", []),
    ("if (!Director::is_site_url($u)) { return; } header('Location: ' . $u);", []),
    ("if ($in && $u && \\SilverStripe\\Control\\Director::is_site_url($u)) { header('Location: ' . $u); }", []),
    ("if (!Director::is_site_url($u)) { header('Location: ' . $u); }", ["open_redirect"]),
    ("Director::is_site_url($u); header('Location: ' . $u);", ["open_redirect"]),
    ("if ($in || Director::is_site_url($u)) { header('Location: ' . $u); }", ["open_redirect"]),
    ("if (Director::is_site_url($v)) { header('Location: ' . $u); }", ["open_redirect"]),
    ("if (Director::is_absolute_url($u)) { header('Location: ' . $u); }", ["open_redirect"]),
    ("if (OtherDirector::is_site_url($u)) { header('Location: ' . $u); }", ["open_redirect"]),
    ("if (Director::is_site_url($u)) { echo $u; }", ["xss"]),                          # it says nothing about HTML
])
def test_silverstripe_site_url_check(tmp_path, code, found):
    assert _classes(_scan(tmp_path, "$u = $_GET['u'];\n$v = $_GET['v'];\n" + code)) == found
