"""
Taint tracker for PHP: request values that reach a command, SQL text, a file path, an outgoing URL, ``eval`` or HTML.

* Sources: ``$_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES``, the request-controlled keys of ``$_SERVER``, ``php://input``,
  ``filter_input`` and the Laravel / Symfony request object (``$request->input('x')``, ``$request->query->get('x')``).
* Functions, static methods, ``$this->method()`` and methods of a variable with a known class are followed across the
  repository through a summary per function. A name defined twice is not followed.
* Sanitizers are per class: ``htmlspecialchars`` clears XSS only, ``escapeshellarg`` commands only, ``(int)`` everything.
* SQL escaping counts only where the value ends up inside quotes: ``"id = '$x'"`` is safe, ``"id = $x"`` is not.
* Checks count only where they hold: inside ``if (in_array($x, $list))``, or after ``if (!in_array(...)) exit;``. They also
  clear variables computed from the checked value alone.
* ``include`` / ``require`` run the other file with the same variables when its path can be worked out: literals, constants,
  ``__DIR__`` and variables that are only given literal names (every such file is followed).

Not followed: object properties between methods, templating engines, unknown calls.
Static only: nothing from the scanned repository is executed.
"""
from __future__ import annotations

import logging
import os
import posixpath
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scanner.chunking.tree_sitter_chunker import _load_grammar
from scanner.intelligence.context import is_non_production
from scanner.taint.js_tracker import _ALL as _JS_ALL
from scanner.taint.js_tracker import CODE, XSS, _clean, _strict_pattern, _t
from scanner.taint.python_tracker import CMD, CWE, PATH, SQL, SSRF, BudgetExceeded, Step, TaintFinding

log = logging.getLogger(__name__)

PHP_SUFFIXES = {".php", ".phtml", ".inc"}
_MAX_FILE_BYTES = 1_000_000
_SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "third_party", "thirdparty"}
_NONE: frozenset = frozenset()
_BARE = "sql_outside_quotes"        # still dangerous in SQL text unless the value sits inside quotes
_ALL = _JS_ALL | {_BARE}
_SQL_ANY = frozenset({SQL, _BARE})
_MAX_INCLUDE_DEPTH = 6
_MAX_INCLUDES = 300                 # per entry point

_SUPERGLOBALS = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES"}
_SERVER = re.compile(r"^\$_SERVER\['(?:HTTP_\w+|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO|ORIG_PATH_INFO)'\]$")
_FILES_SAFE = re.compile(r"^\$_FILES\b.*\['(?:tmp_name|error|size)'\]")
_REQUEST = re.compile(r"^\$(?:this->)?request(?:->(?:query|request|cookies|headers|attributes))?$")
_REQUEST_METHODS = {"input", "get", "query", "post", "cookie", "header", "all", "getcontent", "getquery", "getpost", "getvar",
                    "getparam", "getqueryparams", "getparsedbody", "route", "string"}
_REQUEST_OBJECTS = {"query", "request", "cookies", "headers", "attributes", "files", "server", "session", "user"}

_INJECTIONS = frozenset({CMD, XSS, PATH}) | _SQL_ANY
_SANITIZERS: dict[str, frozenset[str]] = {
    **{n: _ALL for n in ("intval", "floatval", "doubleval", "boolval", "abs", "round", "floor", "ceil", "count", "strlen", "absint",
                         "md5", "sha1", "crc32", "bin2hex", "is_numeric", "in_array", "isset", "empty", "strcmp", "strtotime",
                         "number_format", "ctype_digit", "password_hash", "uniqid", "random_int")},
    **{n: frozenset({XSS}) for n in ("htmlspecialchars", "htmlentities", "strip_tags", "e", "esc_html", "esc_attr", "esc_url", "wp_kses",
                                     "wp_kses_post", "esc_textarea", "sanitize_text_field", "json_encode", "wp_json_encode",
                                     "http_build_query")},
    "urlencode": _INJECTIONS, "rawurlencode": _INJECTIONS, "base64_encode": frozenset({CMD, XSS}) | _SQL_ANY,
    "escapeshellarg": frozenset({CMD}), "escapeshellcmd": frozenset({CMD}),
    **{n: frozenset({SQL}) for n in ("addslashes", "mysql_real_escape_string", "mysqli_real_escape_string", "mysql_escape_string",
                                     "pg_escape_string", "sqlite_escape_string", "esc_sql")},
    **{n: _SQL_ANY for n in ("pg_escape_literal", "pg_escape_identifier", "quote", "escape")},      # these add the quotes
    "basename": frozenset({PATH}), "sanitize_file_name": frozenset({PATH}),
}
_PASS = {"trim", "ltrim", "rtrim", "chop", "strtolower", "strtoupper", "ucfirst", "ucwords", "lcfirst", "substr", "mb_substr",
         "str_replace", "str_ireplace", "preg_replace", "sprintf", "vsprintf", "implode", "join", "explode", "urldecode",
         "rawurldecode", "base64_decode", "stripslashes", "html_entity_decode", "htmlspecialchars_decode", "nl2br", "str_pad",
         "str_repeat", "strrev", "strtr", "strval", "json_decode", "unserialize", "array_merge", "array_values", "array_filter",
         "array_map", "array_shift", "array_pop", "array_slice", "array_keys", "array_unique", "reset", "end", "current", "next",
         "realpath", "dirname", "parse_url", "utf8_encode", "utf8_decode", "iconv", "mb_convert_encoding", "wp_unslash", "collect",
         "strstr", "strrchr", "stristr", "chunk_split", "wordwrap", "preg_split", "str_split", "compact", "min", "max"}

_CMD_CALLS = {"exec", "shell_exec", "system", "passthru", "popen", "proc_open", "pcntl_exec"}
_SQL_CALLS = {"mysql_query": 0, "mysqli_query": 1, "mysqli_multi_query": 1, "mysqli_real_query": 1, "mysqli_prepare": 1,
              "mysql_unbuffered_query": 0, "sqlite_query": 1, "mssql_query": 0, "sqlsrv_query": 1, "odbc_exec": 1, "db_query": 0}
_SQL_METHODS = {"query", "exec", "prepare", "multi_query", "real_query", "rawquery", "executequery", "executestatement",
                "get_results", "get_row", "get_var", "get_col"}
_SQL_RECEIVER = re.compile(r"(?:db|dbh|pdo|conn|connection|mysqli|link|sql|sqlite|database|con|wpdb|em|entitymanager)(?:\(\))?$", re.I)
_RAW_BUILDERS = {"whereraw", "orwhereraw", "selectraw", "orderbyraw", "havingraw", "groupbyraw", "fromraw"}
_DB_STATIC = {"raw", "select", "statement", "unprepared", "insert", "update", "delete"}
_PATH_CALLS = {"fopen": (0,), "file_get_contents": (0,), "readfile": (0,), "file": (0,), "unlink": (0,), "file_put_contents": (0,),
               "copy": (0, 1), "rename": (0, 1), "move_uploaded_file": (1,), "opendir": (0,), "scandir": (0,), "mkdir": (0,),
               "rmdir": (0,), "show_source": (0,), "highlight_file": (0,), "parse_ini_file": (0,), "simplexml_load_file": (0,)}
_URL_CAPABLE = {"fopen", "file_get_contents", "readfile", "file", "copy", "simplexml_load_file"}
_CODE_CALLS = {"eval", "create_function", "assert", "call_user_func", "call_user_func_array"}
_FULL_CHECKS = {"ctype_digit", "ctype_alnum", "ctype_alpha", "ctype_xdigit", "is_numeric", "is_int", "is_integer"}
_INT_FILTERS = re.compile(r"FILTER_(?:VALIDATE_(?:INT|FLOAT|BOOL|BOOLEAN|IP)|SANITIZE_NUMBER_INT)\b")
_HTML_FILTERS = re.compile(r"FILTER_SANITIZE_(?:SPECIAL_CHARS|FULL_SPECIAL_CHARS|STRING)\b")
_NOT_HTML = re.compile(r"header\s*\(\s*['\"]content-type\s*:(?!\s*text/html)", re.I)
_OPEN_HOST = re.compile(r"^(?:https?|ftp)://[^/?#]*$", re.I)
_URL = re.compile(r"^[a-z][a-z0-9+.]*://", re.I)

_SPEC = re.compile(r"%(?:\d+\$)?[-+0 ]*(?:'.)?\d*(?:\.\d+)?([a-zA-Z%])")
_IMPURE = {"assignment_expression", "augmented_assignment_expression", "reference_assignment_expression", "update_expression",
           "include_expression", "include_once_expression", "require_expression", "require_once_expression",
           "anonymous_function", "anonymous_function_creation_expression", "arrow_function"}

_FUNCTIONS = {"function_definition", "method_declaration"}
_CLASSES = {"class_declaration", "trait_declaration", "interface_declaration", "enum_declaration"}
_CLOSURES = {"anonymous_function", "anonymous_function_creation_expression", "arrow_function"}
_LITERALS = {"string", "integer", "float", "boolean", "null"}


@dataclass
class _Fn:
    name: str
    cls: str
    node: Any
    file: str
    params: list[str]
    types: dict[str, str]
    ret: frozenset = _NONE
    hits: list[tuple[str, str, int, frozenset, tuple[Step, ...]]] = field(default_factory=list)   # cls, file, line, labels, hops
    state: str = "new"


def _kids(node) -> list:
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


def _unwrap(node):
    while node is not None and node.type in ("parenthesized_expression", "argument") and _kids(node):
        node = _kids(node)[-1]
    return node


def _key(node) -> str:
    """Text of a variable, element or property with quotes normalised: ``$_GET["a"]`` and ``$_GET['a']`` are one key."""
    node = _unwrap(node)
    if node is None or node.type not in ("variable_name", "subscript_expression", "member_access_expression"):
        return ""
    return re.sub(r"\s+", "", _t(node)).replace('"', "'")


def _is_part(key: str) -> bool:
    return "[" in key or "->" in key


def _merge(a: dict, b: dict) -> dict:
    """Join of two paths. A part such as ``$_GET['x']`` is stored only once a check cleared it, so it must be on both."""
    out = {k: v for k, v in a.items() if not _is_part(k) or k in b}
    for k, v in b.items():
        if not _is_part(k) or k in a:
            out[k] = out.get(k, _NONE) | v
    return out


def _meet(a: frozenset, b: frozenset) -> frozenset:
    """Origins in both, each with the classes dangerous in both."""
    other: dict[tuple, frozenset] = {}
    for lab in b:
        other[lab[:-1]] = other.get(lab[:-1], _NONE) | lab[-1]
    return frozenset((*lab[:-1], lab[-1] & other[lab[:-1]]) for lab in a if lab[-1] & other.get(lab[:-1], _NONE))


def _subject(node) -> str:
    """The variable a comparison is about; ``strtolower($x) == 'jpg'`` is about ``$x``."""
    node = _unwrap(node)
    if node is not None and node.type == "function_call_expression" \
            and _t(node.child_by_field_name("function")).lower() in ("strtolower", "strtoupper", "mb_strtolower", "strval"):
        args = _kids(node.child_by_field_name("arguments"))
        node = _unwrap(args[0]) if args else None
    return _key(node)


def _literal(node) -> str | None:
    """Text of a piece of a string, or None when it is a value."""
    if node.type == "string":
        return _t(node)[1:-1].replace("\\'", "'")
    if node.type in ("string_content", "string_value", "nowdoc_string"):
        return _t(node)
    if node.type == "escape_sequence":
        return _t(node)[-1] if _t(node)[-1] in "'\"" else " "
    return None


def _pieces(node) -> list:
    """A string expression as its parts from left to right: ``"a$b" . $c`` gives a, $b, $c."""
    node = _unwrap(node)
    if node is None:
        return []
    if node.type == "binary_expression" and _t(node.child_by_field_name("operator")) == ".":
        return _pieces(node.child_by_field_name("left")) + _pieces(node.child_by_field_name("right"))
    if node.type in ("encapsed_string", "heredoc", "heredoc_body"):
        return [x for c in _kids(node) if c.type not in ("heredoc_start", "heredoc_end")
                for x in (_pieces(c) if c.type == "heredoc_body" else [c])]
    return [node]


def _leaves(node) -> bool:
    if node is None:
        return False
    if node.type in ("compound_statement", "colon_block"):
        body = _kids(node)
        return bool(body) and _leaves(body[-1])
    if node.type in ("return_statement", "exit_statement", "continue_statement", "break_statement", "throw_statement"):
        return True
    if node.type == "expression_statement" and _kids(node):
        inner = _kids(node)[0]
        return inner.type == "throw_expression" or (
            inner.type == "function_call_expression" and _t(inner.child_by_field_name("function")).lower() in ("die", "exit"))
    return False


def _pattern_is_strict(node) -> bool:
    node = _unwrap(node)
    if node is None or node.type not in ("string", "encapsed_string"):
        return False
    text = _t(node)[1:-1]
    if len(text) < 3 or text[0].isalnum() or text[0] in "\\ $":
        return False
    close = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(text[0], text[0])
    body, _, flags = text[1:].rpartition(close)
    return bool(body) and _strict_pattern(f"/{body}/{flags.replace('D', '')}")


_BARE_DETAIL = "The value is escaped, but it is not inside quotes in the SQL text, so escaping does not contain it."


class _Repo:
    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self.functions: dict[str, _Fn | None] = {}                 # None: defined more than once
        self.methods: dict[tuple[str, str], _Fn | None] = {}
        self.parents: dict[str, str] = {}
        self.all: list[_Fn] = []
        self.findings: list[TaintFinding] = []
        self.seen: set[tuple] = set()
        self.files: dict[str, Any] = {}                             # path below the root -> syntax tree root
        self.texts: dict[str, str] = {}
        self.tops: dict[str, str] = {}
        self.constants: dict[str, set[str]] = {}
        self.by_name: dict[str, list[str]] = {}

    def add_file(self, rel: str, root) -> None:
        self.files[rel] = root
        self.texts[rel] = _t(root)
        self.by_name.setdefault(rel.rsplit("/", 1)[-1], []).append(rel)
        for m in re.finditer(r"\bdefine\s*\(\s*['\"](\w+)['\"]\s*,\s*(?:'([^']*)'\s*\))?", self.texts[rel]):
            self.constants.setdefault(m.group(1), set()).add(m.group(2) if m.group(2) is not None else "\0")

    def names_given(self, rel: str, var: str) -> list[str]:
        """The literals assigned to *var* in a file, or an unknown when it is given anything else."""
        text, name = self.texts[rel], re.escape(var)
        found = re.findall(rf"{name}\s*=(?!=)\s*(?:'([^'\\]*)'|\"([^\"$\\]*)\")\s*;", text)
        if len(found) != len(re.findall(rf"{name}\s*(?:\[[^\]]*\]\s*)?(?:[.?]{{0,2}})=(?![=>])", text)):
            return ["\0"]
        return sorted({a or b for a, b in found} - {""}) or ["\0"]

    def find(self, path: str, dirs: list[str]) -> str | None:
        """File an include path means. ``\\1`` starts a path from the root, ``\\0`` stands for an unknown part."""
        if path.startswith("\1"):
            full = posixpath.normpath(path[1:].lstrip("/")) if "\0" not in path else ""
            return full if full in self.files else None
        rest = path.lstrip("\0")
        if "\0" in rest or not rest.strip("./"):
            return None
        if rest == path:
            for d in dirs:
                full = posixpath.normpath(posixpath.join(d, rest))
                if full in self.files:
                    return full
        tail = re.sub(r"^(?:\.{0,2}/)+", "", posixpath.normpath(rest))        # unknown start: the rest must name one file
        hits = [f for f in self.by_name.get(tail.rsplit("/", 1)[-1], []) if f == tail or f.endswith("/" + tail)]
        return hits[0] if len(hits) == 1 else None

    def check_time(self) -> None:
        if time.monotonic() > self.deadline:
            raise BudgetExceeded("php taint budget")

    def index(self, node, rel: str, cls: str = "") -> None:
        stack = [(node, cls)]
        while stack:
            n, owner = stack.pop()
            if n.type in _CLASSES:
                owner = _t(n.child_by_field_name("name")).lower()
                base = next((c for c in n.named_children if c.type == "base_clause"), None)
                if base is not None and _kids(base):
                    self.parents[owner] = _t(_kids(base)[0]).rsplit("\\", 1)[-1].lower()
            elif n.type in _FUNCTIONS:
                self._add(n, rel, owner if n.type == "method_declaration" else "")
            stack.extend((c, owner) for c in n.named_children)

    def _add(self, node, rel: str, cls: str) -> None:
        params, types = [], {}
        for p in _kids(node.child_by_field_name("parameters")):
            var = _t(p.child_by_field_name("name"))
            params.append(var)
            kind = p.child_by_field_name("type")
            if kind is not None:
                types[var] = _t(kind).lstrip("?").rsplit("\\", 1)[-1].lower()
        fn = _Fn(_t(node.child_by_field_name("name")).lower(), cls, node, rel, params, types)
        self.all.append(fn)
        if cls:
            self.methods[(cls, fn.name)] = None if (cls, fn.name) in self.methods else fn
        else:
            self.functions[fn.name] = None if fn.name in self.functions else fn

    def top_text(self, rel: str) -> str:
        """Code of a file outside its functions and classes."""
        if rel not in self.tops:
            self.tops[rel] = "\n".join(_t(c) for c in _kids(self.files[rel]) if c.type not in _FUNCTIONS and c.type not in _CLASSES)
        return self.tops[rel]

    def method(self, cls: str, name: str) -> _Fn | None:
        for _ in range(8):
            if not cls:
                return None
            if (cls, name) in self.methods:
                return self.methods[(cls, name)]
            cls = self.parents.get(cls, "")
        return None

    def summary(self, fn: _Fn) -> _Fn:
        if fn.state == "new":
            self.check_time()
            fn.state = "running"
            walker = _Walker(self, fn.file, fn)
            for i, p in enumerate(fn.params):
                walker.env[p] = frozenset({("P", i, _ALL)})
            walker.types.update(fn.types)
            try:
                walker.stmt(fn.node.child_by_field_name("body"))
            except RecursionError:
                log.warning("php taint: %s in %s is nested too deeply", fn.name, fn.file)
            fn.ret = frozenset(walker.ret)
            fn.state = "done"
        return fn

    def report(self, cls: str, file: str, line: int, label: tuple, hops: tuple[Step, ...]) -> None:
        # One shared output function can print many pages' values: one finding per file the value comes from.
        key = (cls, file, line, label[1] if label[1] != file else "")
        if key in self.seen:
            return
        self.seen.add(key)
        self.findings.append(TaintFinding(cls=cls, cwe=CWE[cls], sink_file=file, sink_line=line, source_file=label[1],
                                          source_line=label[2], path=hops,
                                          detail="" if cls != SQL or SQL in label[-1] else _BARE_DETAIL))


class _Walker:
    """Walks one function body, or the top-level code of one file."""

    def __init__(self, repo: _Repo, rel: str, fn: _Fn | None, scope_text: str = "") -> None:
        self.repo, self.rel, self.fn = repo, rel, fn
        self.env: dict[str, frozenset] = {}
        self.types: dict[str, str] = {}
        self.defs: dict[str, Any] = {}          # variable -> expression last assigned to it (to find a URL's start)
        self.def_file: dict[str, str] = {}
        self.pure: dict[str, tuple] = {}        # variable -> ((file, expression), ...) it was computed from, no side effects
        self.ret: set = set()
        self.loops = 0
        self.mute = False
        self.entry = rel
        self.active: list[str] = [] if fn is not None else [rel]        # files being included right now
        self.once: set[str] = set(self.active)
        self.included = 0
        self.html = not _NOT_HTML.search(scope_text or (_t(fn.node) if fn is not None else ""))

    # ----- recording
    def record(self, cls: str, node, taint: frozenset, file: str = "", line: int = 0, hops: tuple[Step, ...] = ()) -> None:
        if self.mute or (cls == XSS and not self.html and not hops):
            return
        wanted = _SQL_ANY if cls == SQL else frozenset({cls})
        file, line = file or self.rel, line or node.start_point[0] + 1
        for lab in taint:
            if not wanted & lab[-1]:
                continue
            if lab[0] == "S":
                self.repo.report(cls, file, line, lab, hops)
            elif self.fn is not None:
                self.fn.hits.append((cls, file, line, frozenset({(*lab[:-1], wanted & lab[-1])}), hops))

    def source(self, node) -> frozenset:
        return frozenset({("S", self.rel, node.start_point[0] + 1, _ALL)})

    # ----- statements
    def stmt(self, node) -> None:
        if node is None or node.type in _FUNCTIONS or node.type in _CLASSES or node.type == "comment":
            return
        t = node.type
        if t in ("if_statement", "switch_statement", "try_statement", "while_statement", "do_statement", "for_statement",
                 "foreach_statement"):
            known = (dict(self.defs), dict(self.pure))
            self._branching(node)
            self._settle(known)
            return
        self._plain(node)

    def _settle(self, known: tuple[dict, dict]) -> None:
        """After a branch, what a variable was computed from is known only if no path changed it."""
        self.defs = {k: v for k, v in self.defs.items() if known[0].get(k) == v}
        self.pure = {k: v for k, v in self.pure.items() if known[1].get(k) == v}

    def _branching(self, node) -> None:
        t = node.type
        if t == "if_statement":
            self._if(node)
        elif t in ("while_statement", "do_statement", "for_statement", "foreach_statement"):
            self._loop(node)
        elif t == "switch_statement":
            self.expr(node.child_by_field_name("condition"))
            before = merged = self.env
            for case in _kids(node.child_by_field_name("body")):
                self.env = dict(before)
                for c in _kids(case):
                    self.stmt(c)
                merged = _merge(merged, self.env)
            self.env = dict(merged)
        elif t == "try_statement":
            before = dict(self.env)
            self.stmt(node.child_by_field_name("body"))
            for c in _kids(node):
                if c.type == "catch_clause":
                    after = self.env
                    self.env = _merge(before, after)             # the block may have stopped anywhere
                    body = c.child_by_field_name("body")
                    self.stmt(body)
                    self.env = after if _leaves(body) else _merge(after, self.env)
                elif c.type == "finally_clause":
                    self.stmt(c.child_by_field_name("body"))

    def _plain(self, node) -> None:
        t = node.type
        if t == "echo_statement":
            for c in _kids(node):
                self._echo(c)
        elif t == "exit_statement":
            for c in _kids(node):
                self._echo(c)
        elif t == "return_statement":
            for c in _kids(node):
                self.ret |= self.expr(c)
        elif t == "expression_statement":
            before_tag = node.prev_sibling is not None and _t(node.prev_sibling).endswith("<?=")
            for c in _kids(node):
                if before_tag:
                    self._echo(c)
                else:
                    self.expr(c)
        elif t in ("compound_statement", "colon_block", "program", "namespace_definition", "else_clause", "finally_clause"):
            for c in _kids(node):
                self.stmt(c)
        elif t == "unset_statement":
            for c in _kids(node):
                self.assign(c, _NONE)
        elif t.endswith(("_statement", "_expression")) or t in ("variable_name", "argument", "assignment_expression"):
            for c in ([node] if not t.endswith("_statement") else _kids(node)):
                self.expr(c)

    def _echo(self, node) -> None:
        if node.type == "sequence_expression":
            for c in _kids(node):
                self._echo(c)
        else:
            self.record(XSS, node, self.expr(node))

    def _if(self, node) -> None:
        ends: list[dict] = []
        branches = [node, *(c for c in _kids(node) if c.type == "else_if_clause")]
        for b in branches:
            cond = b.child_by_field_name("condition")
            self.expr(cond)
            fall = dict(self.env)
            self._apply(self.checks(cond, True))
            body = b.child_by_field_name("body")
            self.stmt(body)
            if not _leaves(body):
                ends.append(self.env)
            self.env = fall
            self._apply(self.checks(cond, False))
        final = next((c for c in _kids(node) if c.type == "else_clause"), None)
        if final is not None:
            body = final.child_by_field_name("body")
            self.stmt(body)
            if _leaves(body) and ends:
                self.env = ends.pop()
        for e in ends:
            self.env = _merge(self.env, e)

    def _loop(self, node) -> None:
        body = node.child_by_field_name("body")
        parts = [c for c in _kids(node) if body is None or c.id != body.id]
        if node.type == "foreach_statement" and len(parts) >= 2:
            taint = self.expr(parts[0])
            target = parts[1]
            for v in (_kids(target) if target.type == "pair" else [target]):
                self.assign(_kids(v)[0] if v.type == "by_ref" and _kids(v) else v, taint)
        else:
            for c in parts:
                self.expr(c)
        # A second pass carries values set late in the body to its start; deep nesting gets one, or cost doubles per level.
        self.repo.check_time()
        self.loops += 1
        for _ in range(2 if self.loops <= 3 else 1):
            before = dict(self.env)
            if node.type == "while_statement":
                self._apply(self.checks(node.child_by_field_name("condition"), True))
            self.stmt(body)
            self.env = _merge(before, self.env)
        self.loops -= 1

    # ----- checks
    def _apply(self, checks: list[tuple[str, frozenset[str]]]) -> None:
        roots = set()
        for key, classes in checks:
            roots.add(re.split(r"\[|->", key)[0])
            if key in self.env or not _is_part(key):
                self.env[key] = _clean(self.env.get(key, _NONE), classes)
            else:
                self.env[key] = _clean(self._read(key, None), classes)
        if not roots or self.mute:              # a ternary being recomputed has checks of its own: once is enough
            return
        before, self.mute = (self.mute, self.rel), True
        for name, parts in self.pure.items():               # `$ext = ...$name...; if ($name is fine)` clears $ext as well
            if name in self.env and any(set(re.findall(r"\$\w+", _t(n))) & roots for _f, n in parts):
                now: frozenset = _NONE
                for self.rel, part in parts:
                    now |= self.expr(part)
                self.env[name] = _meet(self.env[name], now)
                roots.add(name)
        self.mute, self.rel = before

    def checks(self, cond, truth: bool) -> list[tuple[str, frozenset[str]]]:
        """(variable, classes ruled out) that hold when *cond* is *truth*."""
        cond = _unwrap(cond)
        if cond is None:
            return []
        if cond.type == "unary_op_expression" and _t(cond).startswith("!"):
            return self.checks(cond.child_by_field_name("argument"), not truth)
        if cond.type == "binary_expression":
            op = _t(cond.child_by_field_name("operator")).lower()
            left, right = cond.child_by_field_name("left"), cond.child_by_field_name("right")
            if op in ("&&", "and", "||", "or"):
                one, two = self.checks(left, truth), self.checks(right, truth)
                if (op in ("&&", "and")) == truth:
                    return one + two                        # both sides hold
                # Only one side holds, so a value is checked if each side checks it: `$x == 'a' || $x == 'b'`.
                sides: list[dict[str, frozenset]] = [{}, {}]
                for side, found in zip(sides, (one, two), strict=True):
                    for key, classes in found:
                        side[key] = side.get(key, _NONE) | classes
                out = [(k, c & sides[1][k]) for k, c in sides[0].items() if c & sides[1].get(k, _NONE)]
                if not truth:                               # isset($x) && !in_array($x, ...)
                    present = re.sub(r"\s+", "", _t(left)).replace('"', "'")
                    out += [c for c in two if present in (c[0], f"isset({c[0]})", f"!empty({c[0]})")]
                return out
            if (op in ("===", "==") and truth) or (op in ("!==", "!=") and not truth):
                for a, b in ((left, right), (right, left)):
                    b = _unwrap(b)
                    if _subject(a) and b is not None and (b.type == "string" or (
                            b.type == "encapsed_string" and all(c.type == "string_content" for c in _kids(b)))):
                        return [(_subject(a), _ALL)]
            return []
        if cond.type != "function_call_expression" or not truth:
            return []
        name = _t(cond.child_by_field_name("function")).lower().lstrip("\\")
        args = [_unwrap(a) for a in _kids(cond.child_by_field_name("arguments"))]
        if name in ("in_array", "array_key_exists") and len(args) >= 2 and _subject(args[0]) and not self.expr(args[1]):
            return [(_subject(args[0]), _ALL)]
        if name == "isset" and len(args) == 1 and args[0].type == "subscript_expression":
            parts = _kids(args[0])                                       # isset($allowed[$x])
            if len(parts) == 2 and _key(parts[1]) and not self.expr(parts[0]):
                return [(_key(parts[1]), _ALL)]
        if name in _FULL_CHECKS and args and _key(args[0]):
            return [(_key(args[0]), _ALL)]
        if name == "filter_var" and len(args) >= 2 and _key(args[0]) and _INT_FILTERS.search(_t(args[1])):
            return [(_key(args[0]), _ALL)]
        if name == "preg_match" and len(args) >= 2 and _key(args[1]) and _pattern_is_strict(args[0]):
            return [(_key(args[1]), _ALL - {SSRF})]
        return []

    # ----- values
    def assign(self, target, taint: frozenset) -> None:
        target = _unwrap(target)
        if target is None:
            return
        if target.type in ("list_literal", "array_creation_expression", "array_element_initializer", "pair"):
            for c in _kids(target):
                self.assign(c, taint)
            return
        key = _key(target)
        if not key:
            return
        root = re.split(r"\[|->", key)[0]
        if not self.mute:
            word = re.compile(re.escape(root) + r"\b")
            self.pure = {k: v for k, v in self.pure.items() if k != root and not any(word.search(_t(n)) for _f, n in v)}
        if target.type == "variable_name":
            for k in [k for k in self.env if k.startswith((key + "[", key + "->"))]:
                del self.env[k]
            self.env[key] = taint
            self.types.pop(key, None)
            self.defs.pop(key, None)
        elif target.type == "subscript_expression" and root != "$this":
            for k in [k for k in self.env if k.startswith(root + "[")]:
                del self.env[k]
            self.env[root] = self.env.get(root, _NONE) | taint
        else:
            self.env[key] = taint

    def _read(self, key: str, node) -> frozenset:
        """Taint of a variable, element or property."""
        if key in self.env:
            return self.env[key]
        root = re.split(r"\[|->", key)[0]
        if root in _SUPERGLOBALS and not _FILES_SAFE.match(key) or _SERVER.match(key):
            line = node.start_point[0] + 1 if node is not None else self.line_hint
            return frozenset({("S", self.rel, line, _ALL)})
        while _is_part(key):
            key = re.sub(r"(?:\[[^\[]*|->\w*)$", "", key) if re.search(r"(?:\[[^\[]*|->\w*)$", key) else root
            if key in self.env:
                return self.env[key]
        return self.env.get(root, _NONE)

    line_hint = 1

    def expr(self, node) -> frozenset:
        if node is None or node.type in _LITERALS or node.type == "comment":
            return _NONE
        t = node.type
        self.line_hint = node.start_point[0] + 1
        if t == "variable_name":
            return self._read(_t(node), node)
        if t in ("subscript_expression", "member_access_expression", "nullsafe_member_access_expression"):
            parts = _kids(node)
            if t != "subscript_expression" and _t(parts[0]) in ("$request", "$this->request") \
                    and _t(node.child_by_field_name("name")) not in _REQUEST_OBJECTS:
                return self.source(node)                    # Laravel: $request->name
            key = _key(node)
            if key.startswith("$"):
                return self._read(key, node)
            return self.expr(parts[0]) if parts else _NONE
        if t in ("assignment_expression", "reference_assignment_expression"):
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            taint = self.expr(right)
            self.assign(left, taint)
            value = _unwrap(right)
            if left is not None and left.type == "variable_name" and value is not None:
                if not re.search(re.escape(_t(left)) + r"\b", _t(value)):
                    self.defs[_t(left)], self.def_file[_t(left)] = value, self.rel
                    if self._is_pure(value):
                        self.pure[_t(left)] = ((self.rel, value),)
                if value.type == "object_creation_expression" and _kids(value):
                    self.types[_t(left)] = _t(_kids(value)[0]).rsplit("\\", 1)[-1].lower()
            return taint
        if t == "augmented_assignment_expression":
            left, op = node.child_by_field_name("left"), _t(node.child_by_field_name("operator"))
            taint = self.expr(node.child_by_field_name("right"))
            if op in (".=", "??="):
                before = self.expr(left)
                first, chain = self.defs.get(_t(left)), self.pure.get(_t(left))
                self.assign(left, before | taint)
                added = node.child_by_field_name("right")
                if chain and op == ".=" and self._is_pure(added) and not re.search(re.escape(_t(left)) + r"\b", _t(added)):
                    self.pure[_t(left)] = (*chain, (self.rel, added))
                if first is not None:
                    self.defs[_t(left)] = first             # appending does not change how the string starts
                return before | taint
            self.assign(left, _NONE)
            return _NONE
        if t == "binary_expression":
            op = _t(node.child_by_field_name("operator")).lower()
            if op == ".":
                return self._string(node)
            both = self.expr(node.child_by_field_name("left")) | self.expr(node.child_by_field_name("right"))
            return both if op == "??" else _NONE
        if t == "conditional_expression":
            return self._ternary(node)
        if t == "cast_expression":
            taint = self.expr(node.child_by_field_name("value"))
            kind = _t(node.child_by_field_name("type")).lower()
            return taint if kind in ("string", "array", "object", "binary") else _NONE
        if t in ("unary_op_expression", "update_expression", "sequence_expression"):
            taints = [self.expr(c) for c in _kids(node)]
            return taints[-1] if t == "sequence_expression" and taints else (
                taints[0] if taints and _t(node).startswith("@") else _NONE)
        if t == "print_intrinsic":
            for c in _kids(node):
                self._echo(c)
            return _NONE
        if t in ("include_expression", "include_once_expression", "require_expression", "require_once_expression"):
            for c in _kids(node):
                taint = self.expr(c)
                self.record(PATH, node, taint)
                if not taint and not self.mute:
                    self._include(c, "once" in t)
            return _NONE
        if t in ("encapsed_string", "heredoc"):
            return self._string(node)
        if t == "shell_command_expression":
            self.record(CMD, node, self._union(node))
            return _NONE
        if t in _CLOSURES:
            return self._closure(node, _NONE)
        if t == "function_call_expression":
            return self._call(node)
        if t in ("member_call_expression", "nullsafe_member_call_expression"):
            return self._method(node)
        if t == "scoped_call_expression":
            return self._static(node)
        if t == "object_creation_expression":
            for c in _kids(node):
                if c.type == "arguments":
                    self._args(c)
            return _NONE
        if t == "class_constant_access_expression":
            return _NONE
        return self._union(node)          # strings with variables, arrays, heredocs, match, throw, parentheses ...

    @staticmethod
    def _is_pure(node) -> bool:
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type in _IMPURE:
                return False
            stack.extend(n.named_children)
        return True

    def _string(self, node) -> frozenset:
        """Taint of a string being built. A value placed inside quotes can no longer break out once it is escaped."""
        out: frozenset = _NONE
        quote = ""
        parts = _pieces(node)
        for i, part in enumerate(parts):
            text = _literal(part)
            if text is None:
                after = _literal(parts[i + 1]) if i + 1 < len(parts) else None
                inside = bool(quote) or (after or " ")[0] in "'\""
                taint = self.expr(part)
                out |= _clean(taint, frozenset({_BARE})) if inside else taint
            else:
                quote = self._quote_state(text, quote)
        return out

    @staticmethod
    def _quote_state(text: str, quote: str) -> str:
        for ch in re.sub(r"\\.", "", text):
            if ch in "'\"":
                quote = "" if quote == ch else quote or ch
        return quote

    def _format(self, args: list, taints: list[frozenset]) -> frozenset:
        """``sprintf("id = '%s' AND n = %d", $a, $b)``: each value by the place it is put in."""
        text = "".join(_literal(p) or "" for p in _pieces(args[0])) if all(_literal(p) is not None for p in _pieces(args[0])) else None
        if text is None or re.search(r"%\d+\$", text):
            return frozenset().union(*taints)
        out, quote, last, i = _NONE, "", 0, 1
        for m in _SPEC.finditer(text):
            quote = self._quote_state(text[last:m.start()], quote)
            last = m.end()
            if m.group(1) == "%":
                continue
            taint = taints[i] if i < len(taints) and m.group(1) in "sc" else _NONE
            out |= _clean(taint, frozenset({_BARE})) if quote else taint
            i += 1
        return out

    # ----- include
    def _paths(self, node, depth: int = 0) -> list[str]:
        """Values an include path can have. ``\\1`` marks the project root, ``\\0`` an unknown part."""
        node = _unwrap(node)
        if node is None or depth > 8:
            return ["\0"]
        text = _literal(node)
        if text is not None:
            return [text]
        if node.type in ("binary_expression", "encapsed_string"):
            out = [""]
            for part in _pieces(node):
                if part.id == node.id:                      # an operator other than "."
                    return ["\0"]
                out = [a + b for a in out for b in self._paths(part, depth + 1)][:16]
            return out
        here = "\1/" + posixpath.dirname(self.rel)
        if node.type == "variable_name":
            return self.repo.names_given(self.rel, _t(node))
        if node.type == "name":
            name = _t(node)
            if name == "__DIR__":
                return [here]
            if name == "__FILE__":
                return ["\1/" + self.rel]
            if name == "DIRECTORY_SEPARATOR":
                return ["/"]
            values = self.repo.constants.get(name, set())
            return list(values) if len(values) == 1 else ["\0"]
        if node.type == "function_call_expression":
            args = _kids(node.child_by_field_name("arguments"))
            name = _t(node.child_by_field_name("function")).lower()
            if name == "dirname" and len(args) == 1:
                return [posixpath.dirname(x) if x.startswith("\1") else "\0" for x in self._paths(args[0], depth + 1)]
            if name == "realpath" and args:
                return self._paths(args[0], depth + 1)
        return ["\0"]

    def _include(self, node, once: bool) -> None:
        dirs = [posixpath.dirname(self.rel), posixpath.dirname(self.entry), ""]
        files = {f for f in (self.repo.find(x, dirs) for x in self._paths(node)) if f is not None}
        files = {f for f in files if f not in self.active and not (once and f in self.once)}
        if not files or len(self.active) > _MAX_INCLUDE_DEPTH or self.included + len(files) > _MAX_INCLUDES:
            return
        self.repo.check_time()
        self.included += len(files)
        before, known, ends = dict(self.env), (dict(self.defs), dict(self.pure)), []
        rel, ret, html = self.rel, self.ret, self.html
        for f in sorted(files):
            self.env, self.rel, self.ret = dict(before), f, set()
            self.html = html and not _NOT_HTML.search(self.repo.top_text(f))
            self.active.append(f)
            self.once.add(f)
            try:
                self.stmt(self.repo.files[f])
            except RecursionError:
                log.warning("php taint: %s is nested too deeply to follow from %s", f, rel)
                self.env = dict(before)
            self.active.pop()
            ends.append(self.env)
        self.rel, self.ret, self.html = rel, ret, html
        self.env = ends[0]
        for e in ends[1:]:
            self.env = _merge(self.env, e)
        if len(files) > 1:
            self._settle(known)

    def _union(self, node) -> frozenset:
        out: frozenset = _NONE
        for c in _kids(node):
            out |= self.expr(c)
        return out

    def _ternary(self, node) -> frozenset:
        cond = node.child_by_field_name("condition")
        first = self.expr(cond)
        before = dict(self.env)
        self._apply(self.checks(cond, True))
        body = node.child_by_field_name("body")
        yes = self.expr(body) if body is not None else first
        self.env = dict(before)
        self._apply(self.checks(cond, False))
        no = self.expr(node.child_by_field_name("alternative"))
        self.env = before
        return yes | no

    def _closure(self, node, param_taint: frozenset) -> frozenset:
        saved, ret = dict(self.env), self.ret
        self.ret = set()
        for p in _kids(node.child_by_field_name("parameters")):
            self.assign(p.child_by_field_name("name"), param_taint)
        body = node.child_by_field_name("body")
        if body is not None and body.type == "compound_statement":
            self.stmt(body)
        else:
            self.ret |= self.expr(body)
        out = frozenset(self.ret)
        self.env, self.ret = saved, ret
        return out

    # ----- calls
    def _args(self, arguments) -> tuple[list, list[frozenset]]:
        nodes = [_unwrap(a) for a in _kids(arguments)]
        return nodes, [self.expr(n) if n.type not in _CLOSURES else _NONE for n in nodes]

    def _lead(self, node, depth: int = 0) -> frozenset:
        """Taint that controls where a URL points: its start, or a host left open by a literal (``"https://" . $x``)."""
        node = _unwrap(node)
        if node is None or depth > 6:
            return _NONE
        if node.type == "variable_name" and _t(node) in self.defs:
            text = self._prefix(node)
            if text:                                        # `$u = 'https://'; $u .= $x;` leaves the host open
                return self.env.get(_t(node), _NONE) if _OPEN_HOST.match(text) else _NONE
            rel, self.rel = self.rel, self.def_file.get(_t(node), self.rel)
            begin = self._lead(self.defs[_t(node)], depth + 1)
            self.rel = rel
            return _meet(self.env.get(_t(node), _NONE), begin)
        text = self._prefix(node)
        if text:
            return self.expr(node) if _OPEN_HOST.match(text) else _NONE
        if node.type == "binary_expression" and _t(node.child_by_field_name("operator")) == ".":
            return self._lead(node.child_by_field_name("left"), depth + 1)
        if node.type in ("encapsed_string", "heredoc") and _kids(node):
            return self._lead(_kids(node)[0], depth + 1)
        return self.expr(node)

    def _prefix(self, node, depth: int = 0) -> str:
        """Literal text a string starts with, or '' when it starts with a value."""
        node = _unwrap(node)
        if node is None or depth > 6:
            return ""
        if node.type == "string":
            return _t(node)[1:-1]
        if node.type == "encapsed_string":
            first = _kids(node)[0] if _kids(node) else None
            return _t(first) if first is not None and first.type == "string_content" else ""
        if node.type == "binary_expression" and _t(node.child_by_field_name("operator")) == ".":
            left, right = _unwrap(node.child_by_field_name("left")), _unwrap(node.child_by_field_name("right"))
            start = self._prefix(left, depth + 1)
            return start + (_t(right)[1:-1] if start and left.type == "string" and right.type == "string" else "")
        if node.type == "variable_name" and _t(node) in self.defs:
            return self._prefix(self.defs[_t(node)], depth + 1)
        return ""

    def _call(self, node) -> frozenset:
        fn_node = node.child_by_field_name("function")
        name = _t(fn_node).lower().rsplit("\\", 1)[-1] if fn_node is not None and fn_node.type in ("name", "qualified_name") else ""
        args, taints = self._args(node.child_by_field_name("arguments"))
        every = frozenset().union(*taints)
        first = taints[0] if taints else _NONE
        if not name:
            if fn_node is not None and fn_node.type == "variable_name":
                self.record(CODE, node, self.expr(fn_node))              # $_GET['f']($x)
            elif fn_node is not None:
                self.record(CODE, node, self.expr(fn_node) if fn_node.type == "subscript_expression" else _NONE)
            return _NONE
        if name == "filter_input":
            return self._filtered(self.source(node), args[2:] and _t(args[2]))
        if name == "filter_var":
            return self._filtered(first, args[1:] and _t(args[1]))
        if name == "request" and args:                                    # Laravel helper
            return self.source(node)
        if name == "file_get_contents" and args and "php://input" in _t(args[0]):
            return self.source(node)
        if name in ("die", "exit", "printf", "vprintf", "print_r"):
            if name != "print_r" or len(args) < 2:
                self.record(XSS, node, every)
            return every if name == "print_r" else _NONE
        if name in _SANITIZERS and not (name in ("e", "escape", "quote") and self.repo.functions.get(name)):
            return _clean(every, _SANITIZERS[name])
        if name in _CMD_CALLS:
            self.record(CMD, node, first)
            return _NONE
        if name in _SQL_CALLS or name == "pg_query":
            i = _SQL_CALLS.get(name, len(args) - 1)
            self.record(SQL, node, taints[i] if 0 <= i < len(taints) else _NONE)
            return _NONE
        if name in _CODE_CALLS:
            self.record(CODE, node, every if name == "create_function" else first)
            return _NONE
        if name in ("curl_init", "get_headers", "fsockopen"):
            self.record(SSRF, node, self._lead(args[0]) if args else _NONE)
            return _NONE
        if name == "curl_setopt" and len(args) >= 3 and _t(args[1]) == "CURLOPT_URL":
            self.record(SSRF, node, self._lead(args[2]))
            return _NONE
        if name in _PATH_CALLS:
            for i in _PATH_CALLS[name]:
                if i < len(args):
                    if _URL.match(self._prefix(args[i])):
                        if name in _URL_CAPABLE:
                            self.record(SSRF, node, self._lead(args[i]))
                    else:
                        self.record(PATH, node, taints[i])
            return _NONE
        if name == "preg_match" and len(args) >= 3:
            self.assign(args[2], taints[1])
            return _NONE
        if name == "parse_str" and len(args) >= 2:
            self.assign(args[1], first)
            return _NONE
        if name in ("array_map", "array_filter", "array_walk", "usort"):
            for a in args:
                if a.type in _CLOSURES:
                    result = self._closure(a, every)
                    return result if name == "array_map" else every
            if name == "array_map" and args and args[0].type == "string":
                return _clean(every, _SANITIZERS.get(_t(args[0])[1:-1].lower(), _NONE))
        if name == "sprintf" and args:
            return self._format(args, taints)
        target = self.repo.functions.get(name)
        if target is not None:
            return self._follow(target, taints, node)
        return every if name in _PASS else _NONE

    @staticmethod
    def _filtered(taint: frozenset, how) -> frozenset:
        if how and _INT_FILTERS.search(how):
            return _NONE
        return _clean(taint, frozenset({XSS})) if how and _HTML_FILTERS.search(how) else taint

    def _method(self, node) -> frozenset:
        obj = node.child_by_field_name("object")
        name = _t(node.child_by_field_name("name")).lower()
        receiver = re.sub(r"\s+", "", _t(obj))
        args, taints = self._args(node.child_by_field_name("arguments"))
        self.expr(obj)
        if _REQUEST.match(receiver) and name in _REQUEST_METHODS:
            return self.source(node)
        cls = self.fn.cls if receiver == "$this" and self.fn is not None else self.types.get(receiver, "")
        target = self.repo.method(cls, name)
        if target is not None:
            return self._follow(target, taints, node)
        first = taints[0] if taints else _NONE
        if name in _RAW_BUILDERS or (name in _SQL_METHODS and _SQL_RECEIVER.search(receiver)):
            self.record(SQL, node, first)
            return _NONE
        if name in ("real_escape_string", "escape_string", "quote", "escape"):
            return _clean(first, _SQL_ANY if name in ("quote", "escape") else frozenset({SQL}))
        return _NONE

    def _static(self, node) -> frozenset:
        scope = _t(node.child_by_field_name("scope")).rsplit("\\", 1)[-1].lower()
        name = _t(node.child_by_field_name("name")).lower()
        _args, taints = self._args(node.child_by_field_name("arguments"))
        if scope in ("request", "input") and name in _REQUEST_METHODS:
            return self.source(node)
        if scope in ("self", "static") and self.fn is not None:
            scope = self.fn.cls
        elif scope == "parent" and self.fn is not None:
            scope = self.repo.parents.get(self.fn.cls, "")
        target = self.repo.method(scope, name)
        if target is not None:
            return self._follow(target, taints, node)
        if scope == "db" and name in _DB_STATIC:
            self.record(SQL, node, taints[0] if taints else _NONE)
        return _NONE

    def _follow(self, fn: _Fn, taints: list[frozenset], node) -> frozenset:
        self.repo.summary(fn)
        if fn.state != "done":
            return _NONE                                # recursion
        here = Step(self.rel, node.start_point[0] + 1)

        def subst(labels: Iterable) -> frozenset:
            out = set()
            for lab in labels:
                if lab[0] == "S":
                    out.add(lab)
                elif lab[1] < len(taints):
                    out |= {(*a[:-1], a[-1] & lab[-1]) for a in taints[lab[1]] if a[-1] & lab[-1]}
            return frozenset(out)

        for cls, file, line, labels, hops in list(fn.hits):
            if len(hops) < 8:
                self.record(cls, node, subst(labels), file, line, (here, *hops))
        return subst(fn.ret)


def _production_files(root: Path, exclude_dirs: Iterable[str]) -> list[Path]:
    skip = _SKIP_DIRS | set(exclude_dirs)
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for n in filenames:
            p = Path(dirpath) / n
            if p.suffix.lower() in PHP_SUFFIXES and not is_non_production(p, root):
                found.append(p)
    return sorted(found)


def analyse_php_repo(root: Path, *, exclude_dirs: Iterable[str] = (), budget_s: float = 300.0) -> list[TaintFinding]:
    """Analyse every production PHP file under *root*. Raises BudgetExceeded when out of time."""
    files = _production_files(root, exclude_dirs)
    if not files:
        return []
    language = _load_grammar("PHP")
    if language is None:
        raise RuntimeError("tree-sitter PHP grammar unavailable")
    from tree_sitter import Parser  # noqa: PLC0415
    repo = _Repo(time.monotonic() + budget_s)
    trees = []
    for path in files:
        repo.check_time()
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            tree = Parser(language).parse(path.read_bytes())
        except (OSError, ValueError) as exc:
            log.debug("php taint skipped %s: %s", path, exc)
            continue
        rel = path.relative_to(root).as_posix()
        trees.append((rel, tree))
        repo.add_file(rel, tree.root_node)
        repo.index(tree.root_node, rel)
    for fn in repo.all:
        repo.summary(fn)
    for rel, tree in trees:
        repo.check_time()
        try:
            _Walker(repo, rel, None, repo.top_text(rel) or " ").stmt(tree.root_node)
        except RecursionError:
            log.warning("php taint: %s is nested too deeply, its top-level code was not fully read", rel)
    return sorted(repo.findings, key=lambda f: (f.sink_file, f.sink_line, f.cls))
