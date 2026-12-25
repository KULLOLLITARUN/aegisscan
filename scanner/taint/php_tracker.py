"""
Taint tracker for PHP: request values that reach a command, SQL text, a file path, an outgoing URL, a redirect, ``eval``
or HTML.

* Sources: ``$_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES``, the request-controlled keys of ``$_SERVER``, ``php://input``,
  ``filter_input`` and the Laravel / Symfony request object (``$request->input('x')``, ``$request->query->get('x')``).
* Functions, static methods, ``$this->method()`` and methods of a variable with a known class are followed across the
  repository through a summary per function. A function defined a few times (one per database driver) is followed into each
  definition; a method of a class defined twice is not followed.
* Sanitizers are per class: ``htmlspecialchars`` clears XSS only, ``escapeshellarg`` commands only, ``(int)`` everything.
* SQL escaping counts only where the value ends up inside quotes: ``"id = '$x'"`` is safe, ``"id = $x"`` is not.
* Checks count only where they hold: inside ``if (in_array($x, $list))``, or after ``if (!in_array(...)) exit;``. They also
  clear variables computed from the checked value alone.
* ``preg_match('/^(\\d+)-(.*)$/', $x, $m)``: each group is judged by the characters it can match, so ``$m[1]`` is a number and
  ``$m[2]`` is still the visitor's.
* Inside ``case 'day':`` the value is that word, and after a ``switch`` whose ``default`` throws it is one of the words. A helper
  told to return a number, ``rex_request('id', 'int')``, is trusted only if it, or a function it hands the word to, makes a
  number for that word.
* A path has two dangers: ``..`` in it, and being a whole path such as ``/etc/passwd``. Each needs its own check: refusing
  ``..``, and putting the value after a folder or requiring it to start with one. A real path that must start with a folder
  (``strpos(realpath($x), $dir) === 0``) needs nothing else.
* A redirect counts only when the value picks the site: at the start of the URL, or where a literal leaves the host open
  (``"https://" . $x``, ``"/" . $x``). ``"/page?id=" . $x`` is quiet. Cookies and headers are not redirect sources, because a
  link cannot set them in the victim's browser.
* ``include`` / ``require`` run the other file with the same variables when its path can be worked out: literals, constants,
  ``__DIR__`` and variables that are only given literal names (every such file is followed).

* An object property carries a value from the method that sets it to every method of the same class, its parents and its
  subclasses that reads it, if both can run on one object: the first is a constructor, one calls the other, or some code
  calls both. The order of the calls is not known.
* A value given to an object from outside its class (constructor argument, setter, ``$o->x = ...``) stays with that object: it
  is followed only in the code that holds it and in functions it is passed to. Otherwise a class used everywhere, such as an
  event, would connect everything ever put into one to everything ever read from one.

Not followed: properties of traits and of objects made by a container, templating engines, unknown calls.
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
REDIRECT = "open_redirect"
CWE.setdefault(REDIRECT, "CWE-601")
_HOST = "redirect_host"             # would pick the site if a string put it where a host goes, as in "https://" . $x
_TWO, _BACK = "redirect_two_slashes", "redirect_backslash"        # "//evil.com" and "/\\evil.com": each needs its own check
_START = frozenset({REDIRECT, _TWO, _BACK})                       # ways the start of a URL leaves the site
_SITE = _START | {_HOST}
_DOTS, _ROOT = "path_dots", "path_root"                           # may hold "..", may be a whole path such as "/etc/passwd"
_PATHS = frozenset({PATH, _DOTS, _ROOT})
_ALL = _JS_ALL | {_BARE} | _PATHS | _SITE
_SQL_ANY = frozenset({SQL, _BARE})
_MAX_INCLUDE_DEPTH = 6
_MAX_VARIANTS = 6                   # definitions of one function
_FIRST = {"", "__construct", "__wakeup", "__unserialize", "init", "initialize", "_initialize", "boot", "booted", "mount", "setup",
          "beforeaction", "beforefilter", "predispatch"}            # run before the other methods; "": set from outside the class
_OWN_CALL = re.compile(r"(?:\$this->|\b(?:self|static|parent)::)(\w+)\s*\(")
_ANY_CALL = re.compile(r"(?:->|::)(\w+)\s*\(")
_MAX_PROPERTY_STEPS = 400           # property to property, per place a value ends up in
_MAX_INCLUDES = 300                 # per entry point

_SUPERGLOBALS = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES"}
_SERVER = re.compile(r"^\$_SERVER\['(?:HTTP_\w+|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO|ORIG_PATH_INFO)'\]$")
_FILES_SAFE = re.compile(r"^\$_FILES\b.*\['(?:tmp_name|error|size)'\]")
_REQUEST = re.compile(r"^(?:\$(?:this->)?request|\$\w+(?:->\w+)*->getRequest\(\))(?:->(?:query|request|cookies|headers|attributes))?$")
_REQUEST_METHODS = {"input", "get", "query", "post", "cookie", "header", "all", "getcontent", "getquery", "getpost", "getvar",
                    "getparam", "getqueryparams", "getparsedbody", "route", "string"}
_AS_NUMBER = re.compile(r"^(?:(['\"])(?:int|integer|uint|bool|boolean|float|double|numeric)\1|PARAM_(?:INT|BOOL|FLOAT))$", re.I)
_NUMBER_CASTS = {"int", "integer", "float", "double", "real", "bool", "boolean", "intval", "floatval", "doubleval", "boolval"}
_LAMINAS_METHODS = {"frompost", "fromquery"}              # $this->params()->fromPost('x')
_REQUEST_OBJECTS = {"query", "request", "cookies", "headers", "attributes", "files", "server", "session", "user"}

_NOT_IN_A_LINK = re.compile(r"^\$_(?:SERVER|COOKIE|FILES)\b")
_NOT_IN_A_LINK_METHODS = {"cookie", "header"}
# A page cannot make someone else's browser send another Host, so printing it is no XSS. In SQL, a command or a path it still counts:
# there the attacker sends the request.
_HOST_HEADER = "$_SERVER['HTTP_HOST']"

_INJECTIONS = frozenset({CMD, XSS}) | _PATHS | _SQL_ANY | _START
_SANITIZERS: dict[str, frozenset[str]] = {
    **{n: _ALL for n in ("intval", "floatval", "doubleval", "boolval", "abs", "round", "floor", "ceil", "count", "strlen", "absint",
                         "md5", "sha1", "crc32", "bin2hex", "is_numeric", "in_array", "isset", "empty", "strcmp", "strtotime",
                         "number_format", "ctype_digit", "password_hash", "uniqid", "random_int")},
    **{n: frozenset({XSS}) for n in ("htmlspecialchars", "htmlentities", "strip_tags", "e", "esc_html", "esc_attr", "esc_url", "wp_kses",
                                     "wp_kses_post", "esc_textarea", "sanitize_text_field", "json_encode", "wp_json_encode",
                                     "rex_escape")},                      # REDAXO: every strategy it has is safe in HTML, arrays included
    "http_build_query": frozenset({XSS}) | _SITE,
    "urlencode": _INJECTIONS, "rawurlencode": _INJECTIONS, "base64_encode": frozenset({CMD, XSS}) | _SQL_ANY | _START,
    "escapeshellarg": frozenset({CMD}), "escapeshellcmd": frozenset({CMD}),
    **{n: frozenset({SQL}) for n in ("addslashes", "mysql_real_escape_string", "mysqli_real_escape_string", "mysql_escape_string",
                                     "pg_escape_string", "sqlite_escape_string", "esc_sql")},
    **{n: _SQL_ANY for n in ("pg_escape_literal", "pg_escape_identifier", "quote", "escape")},      # these add the quotes
    "basename": _START | _PATHS, "sanitize_file_name": _START | _PATHS,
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
_SQL_FETCH = {"select", "selectone", "statement", "unprepared", "affectingstatement", "executeupdate", "fetchall", "fetchassoc",
              "fetchassociative", "fetchallassociative", "fetchone", "fetchcolumn", "fetchrow", "fetchnumeric", "getall", "getrow"}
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
_LOCATION = re.compile(r"^\s*location\s*:\s*", re.I)
_HOST_NEXT = re.compile(r"^(?:[a-z\0][a-z0-9+.\0-]*:)?//[^/?#\\\0]*$", re.I)       # "\0" stands for a value
_REDIRECT_CALLS = {"redirect", "wp_redirect"}
_REDIRECT_METHODS = {"redirect", "withredirect", "redirectto"}
_REDIRECT_RECEIVER = re.compile(r"(?:^\$this|\bresponse|\bresp?|\bapp|controller|owner|redirector)(?:\(\))?$", re.I)
_REDIRECT_CLASSES = {"redirectresponse", "trustedredirectresponse"}
# "^/" followed by something that is neither a slash nor a backslash: browsers read "/\\evil.com" like "//evil.com"
_LOCAL_PATH = re.compile(r"^\^\\?/(?:\(\?!(?=[^)]*/)(?=[^)]*\\\\)[^)]*\)|(?:\[\^(?=[^\]]*/)(?=[^\]]*\\\\)[^\]]*\]|\\w"
                         r"|\[(?!\^)(?![^\]]*\\[\\WDS])[\w\\-]+\])(?![?*{]))")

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
    ret_parts: dict[str, frozenset] = field(default_factory=dict)       # the same by key, for a returned array
    proves: dict[bool, dict[int, frozenset]] = field(default_factory=dict)      # answer -> parameter -> classes it rules out
    hits: list[tuple[str, str, int, frozenset, tuple[Step, ...]]] = field(default_factory=list)   # cls, file, line, labels, hops
    state: str = "new"
    sets: set[tuple[str, str, frozenset, Step]] = field(default_factory=set)    # class, property, labels of parameters, place
    reads: set[str] = field(default_factory=set)            # properties of $this, also through its own methods
    writes: set[str] = field(default_factory=set)
    known: set[tuple] = field(default_factory=set)          # hits already kept

    def hit(self, cls: str, file: str, line: int, labels: frozenset, hops: tuple[Step, ...]) -> None:
        if (cls, file, line, labels) not in self.known:     # the first path to a sink is enough
            self.known.add((cls, file, line, labels))
            self.hits.append((cls, file, line, labels, hops))


def _kids(node) -> list:
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


def _unwrap(node):
    while node is not None and node.type in ("parenthesized_expression", "argument") and _kids(node):
        node = _kids(node)[-1]
    return node


def _key(node) -> str:
    """Text of a variable, element or property with quotes normalised: ``$_GET["a"]`` and ``$_GET['a']`` are one key."""
    node = _unwrap(node)
    if node is None or node.type not in ("variable_name", "subscript_expression", "member_access_expression",
                                         "scoped_property_access_expression"):
        return ""
    return re.sub(r"^(?:self|static)::\$", "$this->", re.sub(r"\s+", "", _t(node)).replace('"', "'"))


_ONE_ENTRY = re.compile(r"^\$\w+(?:\['[^'\[\]$]*'\]|\[\d+\])$")
_FIRST_ENTRY = re.compile(r"^(\$\w+)\['([^'\[\]$]*)'\]")          # $x['a'] of $x['a']['b']
_ENTRY_NAME = re.compile(r"[^'\"\[\]$\\]+")
_PROPERTY = re.compile(r"^(\$\w+)->(\w+)((?:\['[^']*'\]|\[\d+\])?)(?!\w|\()")


def _property(key: str) -> tuple[str, str]:
    """(variable, property) of ``$this->data['id']``, the property with its first key; two empty strings if none.

    A key that is not a literal is written ``[*]``."""
    m = _PROPERTY.match(key)
    return (m.group(1), m.group(2) + (m.group(3) or ("[*]" if key[m.end():m.end() + 1] == "[" else ""))) if m else ("", "")


def _same_property(a: str, b: str) -> bool:
    """``data`` holds ``data['id']``; ``data['id']`` and ``data['name']`` are apart, and so are ``data['id']`` and ``data[$k]``:
    a lookup by a variable key in a registry does not mean the one entry that holds a request value."""
    return a == b or a.startswith(b + "[") or b.startswith(a + "[")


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


def _word(node) -> str:
    """``'Int'`` as int."""
    return _t(node).strip("'\"").lower()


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


def _regex(node) -> tuple[str, str]:
    """Body and flags of a literal pattern, or two empty strings."""
    node = _unwrap(node)
    if node is None or node.type not in ("string", "encapsed_string"):
        return "", ""
    text = _t(node)[1:-1]
    if len(text) < 3 or text[0].isalnum() or text[0] in "\\ $":
        return "", ""
    close = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(text[0], text[0])
    body, _, flags = text[1:].rpartition(close)
    return body, flags


def _pattern_clears(node) -> frozenset[str]:
    """Classes ruled out for a value that matches this pattern."""
    body, flags = _regex(node)
    if not body:
        return _NONE
    strict = _strict_pattern(f"/{body}/{flags.replace('D', '')}")
    out = _ALL - {SSRF} - _SITE if strict else _NONE
    if strict and "/" not in body:
        out |= _START                                       # a bare word is a page of this site
    local = _LOCAL_PATH.match(body)
    if local and "m" not in flags and "|" not in body[local.end():]:
        out |= _SITE
    return out


def _filter_clears(args: list) -> frozenset[str]:
    """Classes ruled out by ``preg_replace('/[^a-z0-9]/', '', $x)``, from the characters that can be left."""
    body, flags = _regex(args[0]) if len(args) >= 3 else ("", "")
    put = _literal(args[1]) if body else None
    if put is None or "e" in flags or not re.fullmatch(r"\[\^(?:\\.|\[:\w+:\]|[^\]\\])+\]\+*", body, re.S):
        return _NONE
    removed = _set_chars(body.rstrip("+"), "i" in flags)
    return _NONE if removed is None else _chars_clear((_ANY_CHAR - removed) | set(put))


_ANY_CHAR = frozenset(map(chr, range(9, 127)))


def _set_chars(text: str, fold: bool) -> frozenset[str] | None:
    """Characters that a set such as ``[a-z\\d]`` matches, or None if it cannot be read."""
    for name, chars in (("[:alnum:]", "a-zA-Z0-9"), ("[:alpha:]", "a-zA-Z"), ("[:digit:]", "0-9"), ("\\pL", "a-zA-Z"), ("\\p{L}", "a-zA-Z")):
        text = text.replace(name, chars)
    if "[:" in text or "\\v" in text:                       # PCRE's \v is every line break, Python's only one of them
        return None
    try:
        wanted = re.compile(text, re.I if fold else 0)
    except re.error:
        return None
    return frozenset(c for c in _ANY_CHAR if wanted.match(c))


def _chars_clear(left: Iterable[str]) -> frozenset[str]:
    """Classes ruled out for a value made of these characters only."""
    left = set(left)
    if not left & set("'\"`;&|$<>()\\%.\t\n\r "):
        return _ALL - {SSRF} - _SITE - {_ROOT} if "/" in left else _ALL - {SSRF, _HOST}
    out = _NONE if left & {"/", "\\"} else _START | _PATHS
    out |= _NONE if "." in left else frozenset({_DOTS})
    out |= _NONE if left & set("<>\"'") else frozenset({XSS})
    return out | (_NONE if left & set("'\"\\") else frozenset({SQL}))


_GROUP_OPEN = re.compile(r"\((?:\?(?:(?P<plain>:|=|!|<=|<!|>|[ims]+:)|(?P<flags>[ims]+\))|P?<(?P<name>[A-Za-z_]\w*)>|'(?P<quoted>[A-Za-z_]\w*)')|(?![?*]))")
_SET = re.compile(r"\[\^?\]?(?:\\.|\[:\^?\w+:\]|[^\]\\])*\]", re.S)
_ESCAPES = {"d": "0123456789", "s": " \t\n\r\f\v", "h": " \t", "v": "\n\r\f\v", "R": "\n\r\f\v", "n": "\n", "r": "\r", "t": "\t", "f": "\f",
            "w": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", **dict.fromkeys("bBAzZG", "")}


def _group_clears(node) -> dict[str, frozenset[str]]:
    """What each group of a literal pattern rules out for the text it captures: ``{"[0]": ..., "[1]": ..., "['name']": ...}``.

    A group holds only characters its own part of the pattern can match, wherever in the value it matched, so the pattern need
    not be anchored. Empty if the pattern has syntax that is not known here."""
    node = _unwrap(node)
    body, flags = _regex(node)
    if not body or set(flags) - set("imsuDAUS") or "\\Q" in body or "\\c" in body \
            or node.type == "encapsed_string" and (re.search(r"\\[0-7xu]", body)      # PHP would turn "\x28" into a parenthesis
                                                   or any(c.type not in ("string_content", "escape_sequence") for c in _kids(node))):
        return {}
    body = re.sub(r"\\([\\'])" if node.type == "string" else r'\\([\\"$])', r"\1", body)       # as PHP reads the string
    fold = "i" in flags or re.search(r"\(\?[ms]*i", body) is not None
    held: dict[str, set[str]] = {"[0]": set()}
    names: dict[str, str] = {}
    open_groups = ["[0]"]                                   # "" for a group that captures nothing
    i = 0
    while i < len(body):
        ch, step, chars = body[i], 1, _NONE
        if ch == "(":
            m = _GROUP_OPEN.match(body, i)
            if m is None:
                return {}
            step = len(m[0])
            if not m["flags"]:
                key = "" if m["plain"] else f"[{len(held)}]"
                open_groups.append(key)
                if key:
                    held[key] = set()
                name = m["name"] or m["quoted"]
                if name in names:
                    return {}
                if name:
                    names[name] = key
        elif ch == ")":
            if len(open_groups) == 1:
                return {}
            open_groups.pop()
        elif ch == "[":
            m = _SET.match(body, i)
            if m is None:
                return {}
            step, found = len(m[0]), _set_chars(m[0], fold)
            chars = _ANY_CHAR if found is None else found
        elif ch == "\\":
            step, after = 2, body[i + 1:i + 2]
            chars = frozenset(_ESCAPES[after]) if after in _ESCAPES else _ANY_CHAR if after.isalnum() else frozenset(after)
        elif ch == "{" and re.match(r"\{\d*,?\d*\}", body[i:]):
            step = body.index("}", i) - i + 1
        elif ch == ".":
            chars = _ANY_CHAR
        elif ch not in "^$|*+?":
            chars = frozenset({ch, ch.swapcase()} if fold else {ch})
        for key in open_groups:
            if key:
                held[key] |= chars
        i += step
    if len(open_groups) != 1:
        return {}
    out = {key: _chars_clear(chars) for key, chars in held.items()}
    return out | {f"['{name}']": out[key] for name, key in names.items()}


def _placed(taint: frozenset, before: str) -> frozenset:
    """Taint of a value put into a string after *before*, by whether it still picks the site a redirect goes to.

    After a folder it is no longer a whole path; ".." can still lead out of that folder.
    """
    if before:
        taint = _clean(taint, frozenset({_ROOT}))
    before = _LOCATION.sub("", before)
    if not before:
        return taint
    if before in ("/", "\\"):                               # "/" . "/evil.com"
        return _clean(taint, frozenset({_HOST}))
    if _HOST_NEXT.match(before):
        host = frozenset((*lab[:-1], lab[-1] | {REDIRECT}) for lab in taint if _HOST in lab[-1])
        return host | _clean(frozenset(lab for lab in taint if _HOST not in lab[-1]), _START)
    return _clean(taint, _SITE)


def _test(node) -> tuple[str, list]:
    """Name and arguments of a call that tests a string. Laravel's ``Str::startsWith`` is ``str_starts_with``."""
    args = [_unwrap(a) for a in _kids(node.child_by_field_name("arguments"))] if node is not None else []
    if args and node.type == "function_call_expression":
        return _t(node.child_by_field_name("function")).lower().lstrip("\\"), args
    if args and node.type == "scoped_call_expression" and _t(node.child_by_field_name("scope")).rsplit("\\", 1)[-1] == "Str":
        return {"startswith": "str_starts_with", "contains": "str_contains"}.get(_t(node.child_by_field_name("name")).lower(), ""), args
    return "", []


def _breaks(node) -> bool:
    """There is a ``break`` or ``continue`` somewhere in it."""
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type in ("break_statement", "continue_statement"):
            return True
        stack.extend(n.named_children)
    return False


def _strips_slashes(node) -> bool:
    """``ltrim($x, '/\\\\')``: safe after a slash."""
    node = _unwrap(node)
    if node is None or node.type != "function_call_expression" or _t(node.child_by_field_name("function")).lower() not in ("trim", "ltrim"):
        return False
    args = _kids(node.child_by_field_name("arguments"))
    chars = _t(args[1]) if len(args) == 2 else ""
    return "/" in chars and "\\" in chars


_BARE_DETAIL = "The value is escaped, but it is not inside quotes in the SQL text, so escaping does not contain it."


class _Repo:
    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self.functions: dict[str, _Fn | None] = {}                 # None: defined more than once
        self.variants: dict[str, list[_Fn]] = {}
        self.typed: dict[tuple[int, int], frozenset[str]] = {}      # (function, parameter) -> see converts()
        self.methods: dict[tuple[str, str], _Fn | None] = {}
        self.parents: dict[str, str] = {}
        self.all: list[_Fn] = []
        self.found: dict[tuple, tuple[tuple, TaintFinding]] = {}     # one per sink and source line, with its rank
        self.files: dict[str, Any] = {}                             # path below the root -> syntax tree root
        self.texts: dict[str, str] = {}
        self.tops: dict[str, str] = {}
        self.constants: dict[str, set[str]] = {}
        self.by_name: dict[str, list[str]] = {}
        self.declared: dict[str, int] = {}                          # class name -> how many classes have it
        self.kinds: dict[tuple[str, str], str] = {}                 # (class, property) -> class of the object it holds
        self.of_class: dict[str, set[str]] = {}
        self.fields: dict[str, dict[tuple, None]] = {}              # property -> what is stored in it
        self.waiting: dict[tuple, None] = {}                        # sinks that receive a property
        self.callers: dict[str, set[int]] | None = None             # method name -> numbers of the functions and pages calling it
        self.reached: dict[tuple[str, str], frozenset[str]] = {}
        self.links: dict[tuple[str, str, str], int] = {}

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
                self.declared[owner] = self.declared.get(owner, 0) + 1
                base = next((c for c in n.named_children if c.type == "base_clause"), None)
                if base is not None and _kids(base):
                    self.parents[owner] = _t(_kids(base)[0]).rsplit("\\", 1)[-1].lower()
            elif n.type == "property_declaration" and n.child_by_field_name("type") is not None:
                for c in _kids(n):
                    if c.type == "property_element":
                        self._holds(owner, _t(_kids(c)[0])[1:], _t(n.child_by_field_name("type")))
            elif n.type in _FUNCTIONS:
                self._add(n, rel, owner if n.type == "method_declaration" else "")
            stack.extend((c, owner) for c in n.named_children)

    def _holds(self, cls: str, prop: str, kind: str) -> None:
        kind = kind.lstrip("?").rsplit("\\", 1)[-1].lower()
        self.kinds[(cls, prop)] = kind if self.kinds.get((cls, prop), kind) == kind else ""

    def _add(self, node, rel: str, cls: str) -> None:
        params, types = [], {}
        for p in _kids(node.child_by_field_name("parameters")):
            var = _t(p.child_by_field_name("name"))
            params.append(var)
            kind = p.child_by_field_name("type")
            if kind is not None:
                types[var] = _t(kind).lstrip("?").rsplit("\\", 1)[-1].lower()
                if p.type == "property_promotion_parameter":
                    self._holds(cls, var[1:], _t(kind))
        fn = _Fn(_t(node.child_by_field_name("name")).lower(), cls, node, rel, params, types)
        self.all.append(fn)
        if cls:
            self.of_class.setdefault(cls, set()).add(fn.name)
            for m in re.finditer(r"\$this->(\w+)\s*=\s*(?:(\$\w+)\s*;|new\s+([\w\\]+))", _t(node.child_by_field_name("body"))):
                kind = m.group(3) or types.get(m.group(2), "")
                if kind and (cls, m.group(1)) not in self.kinds:
                    self._holds(cls, m.group(1), kind)
            self.methods[(cls, fn.name)] = None if (cls, fn.name) in self.methods else fn
        else:
            self.functions[fn.name] = None if fn.name in self.functions else fn
            self.variants.setdefault(fn.name, []).append(fn)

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

    def converts(self, fn: _Fn, i: int) -> frozenset[str]:
        """Type names for which *fn* makes a number of a value when parameter *i* names the type, itself or in a function it
        hands the name to: ``switch ($type) { case 'int': return (int) $v; }``. "*" is every name: ``settype($v, $type)``."""
        if (id(fn), i) in self.typed or i >= len(fn.params):
            return self.typed.get((id(fn), i), _NONE)
        self.typed[(id(fn), i)] = _NONE                     # until known, for functions that call each other
        name, number = fn.params[i], False
        names: set[str] = set()
        handed: frozenset = _NONE
        stack = [fn.node.child_by_field_name("body")]
        while stack:
            n = stack.pop()
            if n is None:
                continue
            stack.extend(n.named_children)
            if n.type == "cast_expression":
                number |= _word(n.child_by_field_name("type")) in _NUMBER_CASTS
            elif n.type in ("switch_statement", "match_expression") and _subject(n.child_by_field_name("condition")) == name:
                for arm in _kids(n.child_by_field_name("body")):
                    names |= {_word(v) for v in (arm.child_by_field_name("value"), *_kids(arm.child_by_field_name("conditional_expressions"))) if v}
            elif n.type == "binary_expression" and _t(n.child_by_field_name("operator")) in ("==", "==="):
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                names |= {_word(right)} if _subject(left) == name else {_word(left)} if _subject(right) == name else set()
            elif n.type in ("function_call_expression", "scoped_call_expression", "member_call_expression"):
                called = _t(n.child_by_field_name("function" if n.type[0] == "f" else "name")).lower().rsplit("\\", 1)[-1]
                args = [_unwrap(a) for a in _kids(n.child_by_field_name("arguments"))]
                number |= called in _NUMBER_CASTS or called == "filter_var" and bool(_INT_FILTERS.search(_t(n)))
                for j in [j for j, a in enumerate(args) if _subject(a) == name]:
                    if called == "settype":
                        handed |= {"*"}
                    elif called == "in_array" and j == 0 and len(args) > 1:
                        names |= {_word(x) for x in _kids(args[1])}
                    else:
                        target = self._called(n, called, fn)
                        handed |= self.converts(target, j) if target is not None else _NONE
        self.typed[(id(fn), i)] = handed | (names if number else _NONE)
        return self.typed[(id(fn), i)]

    def _called(self, node, name: str, fn: _Fn) -> _Fn | None:
        """The function a call in *fn* runs, when that is plain from its text."""
        if node.type == "function_call_expression":
            return self.functions.get(name)
        if node.type == "member_call_expression":
            return self.method(fn.cls, name) if _t(node.child_by_field_name("object")) == "$this" else None
        scope = _t(node.child_by_field_name("scope")).rsplit("\\", 1)[-1].lower()
        return self.method({"self": fn.cls, "static": fn.cls, "parent": self.parents.get(fn.cls, "")}.get(scope, scope), name)

    def ancestors(self, cls: str) -> list[str]:
        out: list[str] = []
        while cls and cls not in out:
            out.append(cls)
            cls = self.parents.get(cls, "") if self.declared.get(cls, 1) == 1 else ""
        return out

    def kind(self, cls: str, prop: str) -> str:
        return next((self.kinds[(c, prop)] for c in self.ancestors(cls) if (c, prop) in self.kinds), "")

    def identity(self, cls: str, rel: str) -> str:
        """A class name, with its file when several classes share the name."""
        return cls if self.declared.get(cls, 0) <= 1 else f"{cls}@{rel}"

    def _calls(self, cls: str, name: str) -> frozenset[str]:
        """Methods of the same object that a method runs, itself included."""
        if (cls, name) not in self.reached:
            seen, todo = {name}, [name]
            while todo:
                fn = self.method(cls, todo.pop())
                for called in _OWN_CALL.findall(_t(fn.node.child_by_field_name("body"))) if fn is not None else ():
                    if called.lower() not in seen:
                        seen.add(called.lower())
                        todo.append(called.lower())
            self.reached[(cls, name)] = frozenset(seen)
        return self.reached[(cls, name)]

    def link(self, cls: str, writer: str, reader: str) -> int:
        """How sure it is that one object runs both methods: 0 sure, 1 some code calls both, 2 nothing shows it.

        A reader ending in ``!`` handed the value to code outside the class: a writer that calls the reader itself proves
        nothing about that code."""
        if writer in _FIRST or not reader or reader.startswith("#"):
            return 0
        key = (cls, writer, reader)
        if key not in self.links:
            if writer != reader and (reader in self._calls(cls, writer) or writer in self._calls(cls, reader.rstrip("!"))):
                self.links[key] = 0
            else:
                self.links[key] = 1 if self._together(cls, writer, reader) else 2
        return self.links[key]

    @staticmethod
    def _page_calls(root) -> list[str]:
        """Methods called by the code of a file outside its functions; a class may sit inside ``if (!class_exists(...))``."""
        out, stack = [], [root]
        while stack:
            n = stack.pop()
            if n.type in ("member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression"):
                out.append(_t(n.child_by_field_name("name")))
            stack.extend(c for c in n.named_children if c.type not in _FUNCTIONS)
        return out

    def _together(self, cls: str, writer: str, reader: str) -> bool:
        if self.callers is None:
            self.callers = {}
            called = [_ANY_CALL.findall(_t(f.node.child_by_field_name("body"))) for f in self.all]
            for i, found in enumerate(called + [self._page_calls(root) for root in self.files.values()]):
                for name in found:
                    self.callers.setdefault(name.lower(), set()).add(i)
        names = {name for c in self.ancestors(cls) for name in self.of_class.get(c, ())}
        sides = [{n for n in names if wanted in self._calls(cls, n)} for wanted in (writer, reader)]
        if reader.endswith("!"):
            sides[1] = {reader[:-1]}
        if writer != reader and sides[0] & sides[1]:
            return True
        units = [set().union(*(self.callers.get(n, set()) for n in side)) for side in sides]
        return writer != reader and bool(units[0] & units[1])

    def origins(self, label: tuple) -> list[tuple[int, tuple, str]]:
        """Request values a property can hold, each with how sure the link is and the property it was read from."""
        out: list[tuple[int, tuple, str]] = []
        seen: set[tuple] = set()
        todo = [(label, "", 0)]
        while todo and len(seen) < _MAX_PROPERTY_STEPS:
            (_f, cls, prop, reader, classes), via, far = todo.pop()
            if (cls, prop, reader, classes) in seen:
                continue
            seen.add((cls, prop, reader, classes))
            up = self.ancestors(cls)
            for owner, path, labels, place, writer in self.fields.get(prop.split("[")[0], ()):
                if not _same_property(prop, path) or not (owner in up or cls in self.ancestors(owner)):
                    continue
                doubt = self.link(cls if owner in up else owner, writer, reader)
                if doubt == 2:
                    continue
                here = via or f"${prop.split('[')[0]} (set at {place.file}:{place.line})"
                for lab in sorted(labels, key=lambda x: str(x[:-1])):
                    if lab[-1] & classes:
                        cut = (*lab[:-1], lab[-1] & classes)
                        if lab[0] == "S":
                            out.append((max(far, doubt), cut, here))
                        else:
                            todo.append((cut, here, max(far, doubt)))
        return out

    def finish(self) -> None:
        """Report the sinks that receive a property, now that every write is known."""
        for cls, file, line, label, hops in self.waiting:
            self.check_time()
            for doubt, lab, via in self.origins(label):
                self.report(cls, file, line, lab, hops, via, doubt)

    def summary(self, fn: _Fn) -> _Fn:
        if fn.state == "new":
            self.check_time()
            fn.state = "running"
            walker = _Walker(self, fn.file, fn)
            for i, p in enumerate(fn.params):
                walker.env[p] = frozenset({("P", i, "", _ALL)})          # the third part: one entry of an array parameter
            walker.intact = set(fn.params)
            walker.types.update(fn.types)
            for p in _kids(fn.node.child_by_field_name("parameters")):
                if p.type == "property_promotion_parameter":
                    var = _t(p.child_by_field_name("name"))
                    walker.store(f"$this->{var[1:]}", walker.env[var], Step(fn.file, p.start_point[0] + 1))
            body = fn.node.child_by_field_name("body")
            try:
                walker.stmt(body)
                walker.save()
                if not _leaves(body):
                    walker.answer(None)
                fn.proves = walker.proven()
            except RecursionError:
                log.warning("php taint: %s in %s is nested too deeply", fn.name, fn.file)
            fn.ret = frozenset(walker.ret)
            for name in {k for _whole, parts in walker.returned for k in parts}:
                fn.ret_parts[name] = _NONE.union(*(parts.get(name, whole) for whole, parts in walker.returned))
            fn.state = "done"
        return fn

    def report(self, cls: str, file: str, line: int, label: tuple, hops: tuple[Step, ...], via: str = "", doubt: int = 0) -> None:
        """Keep the clearest way from each source line to this sink. The rank never depends on the order they were found in."""
        detail = "" if cls != SQL or SQL in label[-1] else _BARE_DETAIL
        rank = (bool(detail), doubt, len(hops), label[1] != file, label[1], label[2], [(s.file, s.line) for s in hops], via)
        key = (cls, file, line, label[1], label[2])
        if key not in self.found or rank < self.found[key][0]:
            self.found[key] = rank, TaintFinding(cls=cls, cwe=CWE[cls], sink_file=file, sink_line=line, source_file=label[1],
                                                 source_line=label[2], path=hops, via=via, detail=detail)

    def findings(self) -> list[TaintFinding]:
        """By sink; the clearest source of a sink comes first, because it is the one a report leads with.

        A doubtful source (another method may have replaced it) is left out when its file has a surer one for the same sink."""
        surest: dict[tuple, int] = {}
        for key, (rank, _f) in self.found.items():
            surest[key[:4]] = min(rank[1], surest.get(key[:4], rank[1]))
        kept = [x for key, x in self.found.items() if x[0][1] == surest[key[:4]]]
        return [f for _rank, f in sorted(kept, key=lambda x: (x[1].sink_file, x[1].sink_line, x[1].cls, x[0]))]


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
        self.places: dict[str, Step] = {}       # property -> where it was last set here
        self.held: dict[str, dict[str, tuple[frozenset, Step]]] = {}    # object -> what its constructor and setters were given
        self.made: dict[int, dict[str, tuple[frozenset, Step]]] = {}    # the same for `new C(...)`, by syntax node
        self.parts: dict[int, dict[str, frozenset]] = {}        # entries of the array a call returned, by syntax node
        self.returned: list[tuple[frozenset, dict[str, frozenset]]] = []
        self.intact: set[str] = set()           # parameters that still hold what the caller gave
        self.answers: dict[bool, list[dict[int, frozenset]]] = {True: [], False: []}    # per `return`: what it rules out
        self.html = not _NOT_HTML.search(scope_text or (_t(fn.node) if fn is not None else ""))

    # ----- recording
    def record(self, cls: str, node, taint: frozenset, file: str = "", line: int = 0, hops: tuple[Step, ...] = (),
               via: str = "") -> None:
        if self.mute or (cls == XSS and not self.html and not hops):
            return
        wanted = {SQL: _SQL_ANY, REDIRECT: _START, PATH: _PATHS - {PATH}}.get(cls, frozenset({cls}))
        file, line = file or self.rel, line or node.start_point[0] + 1
        for lab in taint:
            if not wanted & lab[-1]:
                continue
            if lab[0] == "S":
                self.repo.report(cls, file, line, lab, hops, via)
                continue
            lab = (*lab[:-1], wanted & lab[-1])
            if lab[0] == "F":
                self.repo.waiting[(cls, file, line, lab, hops)] = None
            if self.fn is not None:
                self.fn.hit(cls, file, line, frozenset({lab}), hops)

    def source(self, node) -> frozenset:
        return frozenset({("S", self.rel, node.start_point[0] + 1, _ALL)})

    def _header(self, node, args: list) -> frozenset:
        """A header or cookie read from a request object: ``$request->header('Host')``."""
        asked = _t(node).removesuffix(_t(node.child_by_field_name("arguments"))).lower()
        host = asked.endswith(("header", "headers->get")) and bool(args) and _t(args[0]).strip("'\"").lower() == "host"
        return _clean(self.source(node), _SITE | {XSS} if host else _SITE)

    # ----- object properties
    def _class(self, var: str) -> str:
        """Class of the object in a variable or in a property of ``$this``."""
        if var == "$this":
            return self.fn.cls if self.fn is not None else ""
        if var.startswith("$this->"):
            return self.repo.kind(self._class("$this"), var[7:]) if self._class("$this") else ""
        return self.types.get(var, "")

    def _owner(self, var: str) -> str:
        cls = self._class(var)
        if not cls or cls not in self.repo.declared:
            return ""
        return self.repo.identity(cls, self.fn.file if var == "$this" and self.fn is not None else "")

    def _field(self, key: str) -> frozenset:
        """A property this method did not set itself: whatever the other methods put there."""
        var, prop = _property(key)
        owner = self._owner(var) if var else ""
        if not owner:
            return _NONE
        if var == "$this" and self.fn is not None:
            self.fn.reads.add(prop)
        return frozenset({("F", owner, prop, self._seat(var), _ALL)})

    def _seat(self, var: str) -> str:
        """Who reads the property: the method, ``#1`` for an object that is the second parameter, or '' for another object."""
        if self.fn is None:
            return ""
        if var == "$this":
            return self.fn.name
        return f"#{self.fn.params.index(var)}" if var in self.fn.params else ""

    def _given(self, var: str, prop: str) -> list[tuple[frozenset, Step]]:
        """What this code itself put into a property of an object it holds."""
        out = [v for p, v in self.held.get(var, {}).items() if _same_property(p, prop)]
        for key, place in self.places.items():
            owner, own = _property(key)
            if owner == var and _same_property(own, prop) and self.env.get(key):
                out.append((self.env[key], place))
        return out

    def store(self, key: str, taint: frozenset, place: Step) -> None:
        """Keep a value of ``$this`` for the other methods."""
        owner = self._owner("$this")
        if owner:
            self._put(owner, _property(key)[1], taint, place)

    def _put(self, owner: str, prop: str, taint: frozenset, place: Step, writer: str | None = None) -> None:
        if self.mute:
            return
        known = frozenset(lab for lab in taint if lab[0] == "S" or lab[0] == "F" and lab[1:3] != (owner, prop))
        if known:
            self.repo.fields.setdefault(prop.split("[")[0], {})[
                (owner, prop, known, place, writer if writer is not None else self.fn.name if self.fn is not None else "")] = None
        given = frozenset(lab for lab in taint if lab[0] == "P")
        if given and self.fn is not None:
            self.fn.sets.add((owner, prop, given, place))

    def save(self, only: set[str] | None = None) -> None:
        """Keep what the properties of ``$this`` hold now, for the methods that read them."""
        for key in [k for k in self.places if k.startswith("$this->")]:
            if self.env.get(key) and (only is None or any(_same_property(_property(key)[1], p) for p in only)):
                self.store(key, self.env[key], self.places[key])

    def _join(self, a: dict, b: dict) -> dict:
        """Join of two paths; a property set on one of them only may still hold what other methods put there."""
        out = _merge(a, b)
        for one, other in ((a, b), (b, a)):
            for k, v in one.items():
                if k not in other and k in self.places:
                    out[k] = v | self._field(k)
        return out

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
            subject = _subject(node.child_by_field_name("condition")) if self.expr(node.child_by_field_name("condition")) else ""
            before, cases = self.env, _kids(node.child_by_field_name("body"))
            above: dict | None = None
            after: dict | None = None if any(c.type == "default_statement" for c in cases) else before
            start = (self.defs, self.pure)
            known: list[tuple[dict, dict]] = []
            for case in cases:
                self.env, self.defs, self.pure = dict(before), dict(start[0]), dict(start[1])
                value = case.child_by_field_name("value")
                if subject and value is not None and value.type in ("string", "encapsed_string") and None not in map(_literal, _pieces(value)):
                    self._apply([(subject, _ALL)])                  # here the value is this very word
                if above is not None:
                    self.env = self._join(self.env, above)          # no `break` above: also reached from there
                    self._settle(known[-1])
                body = [c for c in _kids(case) if c != value]
                for c in body:
                    self.stmt(c)
                known.append((self.defs, self.pure))
                above = None if body and _leaves(body[-1]) else self.env
                if any(map(_breaks, body)) or above is not None and case is cases[-1]:      # else it returns or throws
                    after = self._join(after, self.env) if after is not None else self.env
            self.env, (self.defs, self.pure) = dict(before if after is None else after), start
            for k in known:
                self._settle(k)
        elif t == "try_statement":
            before = dict(self.env)
            self.stmt(node.child_by_field_name("body"))
            for c in _kids(node):
                if c.type == "catch_clause":
                    after = self.env
                    self.env = self._join(before, after)             # the block may have stopped anywhere
                    body = c.child_by_field_name("body")
                    self.stmt(body)
                    self.env = after if _leaves(body) else self._join(after, self.env)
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
                whole = self.expr(c)
                self.ret |= whole
                self.returned.append((whole, self._parts(c) if whole else {}))
            self.answer(next(iter(_kids(node)), None))
            self.save()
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
        known: list[tuple[dict, dict]] = []
        branches = [node, *(c for c in _kids(node) if c.type == "else_if_clause")]
        for b in branches:
            cond = b.child_by_field_name("condition")
            _value, yes, self.env = self._sides(cond)
            start = (dict(self.defs), dict(self.pure))
            self._apply(self.checks(cond, False))
            fall, self.env = self.env, yes
            self._apply(self.checks(cond, True))
            body = b.child_by_field_name("body")
            self.stmt(body)
            if not _leaves(body):
                ends.append(self.env)
            known.append((self.defs, self.pure))
            self.env, (self.defs, self.pure) = fall, start      # `$y = $_GET['b']` in this branch says nothing about the next
        final = next((c for c in _kids(node) if c.type == "else_clause"), None)
        if final is not None:
            body = final.child_by_field_name("body")
            self.stmt(body)
            if _leaves(body) and ends:
                self.env = ends.pop()
        for e in ends:
            self.env = self._join(self.env, e)
        for k in known:
            self._settle(k)

    def _sides(self, cond, settle: bool = False) -> tuple[frozenset, dict, dict]:
        """Taint of a condition, and what is known where it is true and where it is false.

        The right side of ``&&`` and ``||`` may not run: ``isset($x) || $x = 1`` leaves ``$x`` alone when it is set.
        *settle* is for code that goes on either way: what a variable was computed from there is not certain."""
        cond = _unwrap(cond)
        if cond is not None and cond.type == "unary_op_expression" and _t(cond).startswith("!"):
            _value, yes, no = self._sides(cond.child_by_field_name("argument"), settle)
            return _NONE, no, yes
        op = _t(cond.child_by_field_name("operator")).lower() if cond is not None and cond.type == "binary_expression" else ""
        if op not in ("&&", "and", "||", "or"):
            value = self.expr(cond)
            return value, self.env, dict(self.env)
        left, both = cond.child_by_field_name("left"), op in ("&&", "and")
        _value, yes, no = self._sides(left, settle)
        self.env = no if both else yes                      # the right side does not run
        self._apply(self.checks(left, not both))
        skipped, self.env = self.env, yes if both else no
        self._apply(self.checks(left, both))
        known = (dict(self.defs), dict(self.pure)) if settle else None
        _value, yes, no = self._sides(cond.child_by_field_name("right"), settle)
        if known is not None:
            self._settle(known)
        return (_NONE, yes, self._join(skipped, no)) if both else (_NONE, self._join(skipped, yes), no)

    def _loop(self, node) -> None:
        body = node.child_by_field_name("body")
        parts = [c for c in _kids(node) if body is None or c.id != body.id]
        done: dict | None = None
        if node.type == "foreach_statement" and len(parts) >= 2:
            taint = self.expr(parts[0])
            target = parts[1]
            for v in (_kids(target) if target.type == "pair" else [target]):
                self.assign(_kids(v)[0] if v.type == "by_ref" and _kids(v) else v, taint)
        elif node.type == "while_statement":
            _value, self.env, done = self._sides(node.child_by_field_name("condition"))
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
            self.env = self._join(before, self.env)
        if done is not None:
            self.env = self._join(done, self.env)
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
                for k in [name, *(k for k in self.env if k.startswith(name + "["))]:
                    self.env[k] = _meet(self.env[k], now)
                roots.add(name)
        self.mute, self.rel = before

    # ----- functions that answer yes or no
    def answer(self, value) -> None:
        """Note what is known of the parameters when this function returns *value*, for a yes and for a no."""
        if self.fn is None or not self.fn.params:
            return
        text = "null" if value is None else _t(_unwrap(value)).lower()
        env = self.env
        for truth in (True, False):
            if text in (("false", "null", "0", "''", '""', "[]") if truth else ("true", "1")):
                continue                                    # it never answers this here
            self.env = dict(env)
            self._apply(self.checks(value, truth))
            ruled_out = {}
            for i, p in enumerate(self.fn.params):
                if p in self.intact:                        # `$x = basename($x); return in_array($x, ...)` says nothing of the original
                    left = _NONE.union(*(lab[-1] for lab in self.env.get(p, _NONE) if lab[:2] == ("P", i)))
                    ruled_out[i] = _ALL - left
            self.answers[truth].append(ruled_out)
        self.env = env

    def proven(self) -> dict[bool, dict[int, frozenset]]:
        """What an answer always proves: every `return` that can give it must have checked the parameter."""
        out: dict[bool, dict[int, frozenset]] = {}
        assert self.fn is not None
        plain = [p.type in ("simple_parameter", "property_promotion_parameter") and "&" not in _t(p)
                 for p in _kids(self.fn.node.child_by_field_name("parameters"))]
        for truth, ways in self.answers.items():
            sure = {i: _ALL.intersection(*(w.get(i, _NONE) for w in ways)) for i, ok in enumerate(plain) if ok} if ways else {}
            out[truth] = {i: classes for i, classes in sure.items() if classes}
        return out

    def _asked(self, cond) -> _Fn | None:
        """The function of this project that a condition calls."""
        name = _t(cond.child_by_field_name("name" if cond.type != "function_call_expression" else "function")).lower()
        if cond.type == "function_call_expression":
            return self.repo.functions.get(name.rsplit("\\", 1)[-1])
        if cond.type == "scoped_call_expression":
            scope = _t(cond.child_by_field_name("scope")).rsplit("\\", 1)[-1].lower()
            if scope in ("self", "static", "parent"):
                own = self.fn.cls if self.fn is not None else ""
                scope = self.repo.parents.get(own, "") if scope == "parent" else own
            return self.repo.method(scope, name)
        if cond.type in ("member_call_expression", "nullsafe_member_call_expression"):
            return self.repo.method(self._class(re.sub(r"\s+", "", _t(cond.child_by_field_name("object")))), name)
        return None

    def _told(self, cond, truth: bool) -> list[tuple[str, frozenset[str]]]:
        """What the answer of a check function says about the values it was given."""
        fn = self._asked(cond)
        if fn is None or self.repo.summary(fn).state != "done" or not fn.proves.get(truth):
            return []
        args = _kids(cond.child_by_field_name("arguments"))
        if any(a.type != "argument" or a.child_by_field_name("name") is not None or _kids(a)[:1] and _kids(a)[0].type == "variadic_unpacking"
               for a in args):
            return []                                       # f(...$all), f(name: $x): which parameter gets what is not clear
        return [(_key(args[i]), classes) for i, classes in fn.proves[truth].items() if i < len(args) and _key(args[i])]

    def checks(self, cond, truth: bool) -> list[tuple[str, frozenset[str]]]:
        """(variable, classes ruled out) that hold when *cond* is *truth*."""
        cond = _unwrap(cond)
        if cond is None:
            return []
        if cond.type == "unary_op_expression" and _t(cond).startswith("!"):
            return self.checks(cond.child_by_field_name("argument"), not truth)
        if cond.type == "variable_name":                    # $ok = in_array($x, $list); if ($ok) ...
            known = self.pure.get(_t(cond), ())
            return self.checks(known[0][1], truth) if len(known) == 1 else []
        found = self._inside_folder(cond, truth) + self._dots_check(cond, truth) + self._start_check(cond, truth)
        if found:
            return found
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
                    if b is not None and b.type == "boolean":           # is_safe($x) === true
                        return self._told(_unwrap(a), _t(b).lower() == "true")
                    if self._host_of(a) and b is not None and b.type not in ("null", "boolean") and _t(b) not in ("''", '""') \
                            and not self._picks_site(b):            # parse_url($x, PHP_URL_HOST) === 'example.com'
                        return [(self._host_of(a), _SITE), *([(_key(a), _ALL)] if _key(a) and b.type == "string" else [])]
                    if _subject(a) and b is not None and (b.type == "string" or (
                            b.type == "encapsed_string" and all(c.type == "string_content" for c in _kids(b)))):
                        return [(_subject(a), _ALL)]
            elif op in ("===", "==", "!==", "!="):          # is_safe($x) !== false: a yes, if it only answers true or false
                for a, b in ((_unwrap(left), _unwrap(right)), (_unwrap(right), _unwrap(left))):
                    asked = self._asked(a) if a is not None and b is not None and b.type == "boolean" else None
                    if asked is not None and (len(op) == 2 or _t(asked.node.child_by_field_name("return_type")).lower() == "bool"):
                        return self._told(a, _t(b).lower() != "true")
            return []
        told = self._told(cond, truth)
        if not told and truth and cond.type == "scoped_call_expression" and _t(cond.child_by_field_name("name")).lower() == "is_site_url" \
                and _t(cond.child_by_field_name("scope")).lower().rsplit("\\", 1)[-1] == "director":        # SilverStripe: a page of this site
            given = [_key(a) for a in _kids(cond.child_by_field_name("arguments"))]
            return [(given[0], _SITE)] if len(given) == 1 and given[0] else []
        if told or cond.type != "function_call_expression":
            return told
        name = _t(cond.child_by_field_name("function")).lower().lstrip("\\")
        args = [_unwrap(a) for a in _kids(cond.child_by_field_name("arguments"))]
        if name in ("isset", "empty") and truth == (name == "empty"):    # nothing there, so nothing of the visitor's
            key = _key(args[0]) if len(args) == 1 else ""
            return [(key, _ALL)] if _ONE_ENTRY.match(key) or key and not _is_part(key) else []
        if not truth:
            return []
        if name == "in_array" and len(args) >= 2 and self._host_of(args[0]) and not self.expr(args[1]):
            return [(self._host_of(args[0]), _SITE), *([(_key(args[0]), _ALL)] if _key(args[0]) else [])]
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
        if name == "preg_match" and len(args) >= 2 and _key(args[1]) and _pattern_clears(args[0]):
            return [(_key(args[1]), _pattern_clears(args[0]))]
        return []

    def _picks_site(self, node) -> bool:
        return any(_SITE & lab[-1] for lab in self.expr(node))

    def _host_of(self, node) -> str:
        """The URL variable whose host this is: ``parse_url($u, PHP_URL_HOST)``, or a variable or ``$parts['host']`` set from it."""
        node = _unwrap(node)
        if node is not None and node.type == "binary_expression" and _t(node.child_by_field_name("operator")) == "??":
            node = _unwrap(node.child_by_field_name("left"))
        whole = False
        if node is not None and node.type == "subscript_expression":
            parts = _kids(node)
            whole = len(parts) == 2 and _t(parts[1]).strip("'\"") == "host"
            node = _unwrap(parts[0]) if whole else None
        if node is not None and node.type == "variable_name":       # `pure` forgets it once the URL is given another value
            node = _unwrap(self.pure.get(_t(node), ((None, None),))[0][1])
        if node is None or node.type != "function_call_expression" or _t(node.child_by_field_name("function")).lower() != "parse_url":
            return ""
        args = _kids(node.child_by_field_name("arguments"))
        if len(args) != (1 if whole else 2) or not whole and _t(args[1]) != "PHP_URL_HOST":
            return ""
        return _key(args[0])

    def _inside_folder(self, cond, truth: bool) -> list[tuple[str, frozenset[str]]]:
        """``strpos(realpath($x), $folder) === 0``: the real path, after every ``..`` and link, starts with a folder of ours.
        Without ``realpath`` the value is no path of its own, but ".." can still lead out of the folder."""
        call = cond
        if cond.type == "binary_expression":
            op = _t(cond.child_by_field_name("operator"))
            sides = [_unwrap(cond.child_by_field_name(x)) for x in ("left", "right")]
            if op not in ("===", "!==") or truth != (op == "===") or "0" not in map(_t, sides):
                return []
            call = sides[_t(sides[0]) == "0"]
        elif not truth:
            return []
        name, args = _test(call)
        if name not in (("str_starts_with",) if call is cond else ("strpos", "stripos", "strncmp")) or len(args) < 2:
            return []
        folder = args[1]
        if folder.type in _LITERALS and _t(folder).strip("'\"/.") == "" or any(_PATHS & lab[-1] for lab in self.expr(folder)):
            return []
        real = args[0] if args[0].type != "variable_name" else _unwrap(self.pure.get(_t(args[0]), ((None, None),))[0][1])
        name, inner = _test(real)
        if name == "realpath":
            return [(_key(a), _PATHS) for a in (args[0], inner[0]) if _key(a)]
        return [(_key(args[0]), frozenset({_ROOT}))] if _key(args[0]) else []

    @staticmethod
    def _dots_check(cond, truth: bool) -> list[tuple[str, frozenset[str]]]:
        """``strpos($x, '..') === false`` and the like. ``strpos($x, '..') == false`` lets a leading ".." through."""
        call, held = cond, not truth
        if cond.type == "binary_expression":
            sides = [_unwrap(cond.child_by_field_name(x)) for x in ("left", "right")]
            op = _t(cond.child_by_field_name("operator"))
            if op not in ("===", "!==") or None in sides or not any(_t(x).lower() == "false" for x in sides):
                return []
            call, held = sides[_t(sides[0]).lower() == "false"], truth == (op == "===")
        name, args = _test(call)
        if not held or len(args) != 2 or (call is cond) != (name in ("str_contains", "preg_match")):
            return []
        if name == "preg_match":
            value, found = args[1], _regex(args[0])[0] in (r"\.\.", r"\.\./", r"\.\.\/", r"\.{2}", r"\.\.[\/\\]", r"\.\.[/\\]", r"\.\.[\/\\\\]")
        else:
            value, found = args[0], name in ("strpos", "stripos", "strstr", "str_contains") and _literal(args[1]) in ("..", "../")
        return [(_key(value), frozenset({_DOTS}))] if found and _key(value) else []

    def _start_check(self, cond, truth: bool) -> list[tuple[str, frozenset[str]]]:
        """What a test on the start of a URL rules out. ``/`` alone leaves ``//evil.com`` and ``/\\evil.com`` open."""
        node, same = cond, truth
        if cond.type == "binary_expression":
            op = _t(cond.child_by_field_name("operator"))
            left, right = _unwrap(cond.child_by_field_name("left")), _unwrap(cond.child_by_field_name("right"))
            if op not in ("==", "===", "!=", "!==") or left is None or right is None:
                return []
            if left.type in _LITERALS:
                left, right = right, left
            node, same = left, truth == (op in ("==", "==="))
        if node.type == "subscript_expression" and node is not cond and len(_kids(node)) == 2:              # $u[0] === '/'
            index, text = _t(_kids(node)[1]), self._text(right)
            if index == "0" and text == "/" and same:
                return [(_key(_kids(node)[0]), frozenset({REDIRECT, _HOST}))]
            if index == "1" and text in ("/", "\\") and not same:
                return [(_key(_kids(node)[0]), frozenset({_TWO if text == "/" else _BACK}))]
            return []
        if node.type != "function_call_expression":
            return []
        name = _t(node.child_by_field_name("function")).lower().lstrip("\\")
        args = [_unwrap(a) for a in _kids(node.child_by_field_name("arguments"))]
        key = _key(args[0]) if args else ""
        if not key or name not in ("str_starts_with", "str_contains", "strpos", "stripos", "substr", "mb_substr"):
            return []
        if (node is cond) != name.startswith("str_"):
            return []
        anywhere = name == "str_contains"
        if name in ("substr", "mb_substr"):
            text = self._text(right)
            if len(args) != 3 or _t(args[1]) != "0" or _t(args[2]) != str(len(text)):
                return []
            site = False
        else:
            if len(args) != 2:
                return []
            if name in ("strpos", "stripos"):
                if _t(right).lower() == "false" and _t(cond.child_by_field_name("operator")) in ("===", "!=="):
                    anywhere, same = True, not same
                elif _t(right) != "0" or same and _t(cond.child_by_field_name("operator")) not in ("===", "!=="):
                    return []                                                   # false == 0
            text, site = self._text(args[1]), self._picks_site(args[1])
        if not same:
            return [(key, frozenset({_TWO if text == "//" else _BACK}))] if text in ("//", "/\\") or anywhere and text == "\\" else []
        if anywhere or site:
            return []
        if text == "/":
            return [(key, frozenset({REDIRECT, _HOST}))]
        return [(key, _SITE)] if re.search(r"^/[^/\\\0]|^[^/]*//[^/\\]+/|^\0/", text) else []

    def _text(self, node) -> str:
        """A string as text, with values as "\\0"."""
        out = "".join(self._known(x) if _literal(x) is None else _literal(x) or "" for x in _pieces(node))
        return out.replace("\\\\", "\\")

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
            self.intact.discard(key)
            self.held.pop(key, None)
            self.types.pop(key, None)
            self.defs.pop(key, None)
        elif target.type == "subscript_expression" and root != "$this":
            one = _FIRST_ENTRY.match(key)                       # `$x['a'] = ...` leaves $x['b'] alone, `$x[$k] = ...` may not
            for k in [k for k in self.env if k.startswith(root + "[") and (not one or k.startswith(one[0] + "["))]:
                del self.env[k]
            if one and one[0] != key and one[0] in self.env:
                self.env[one[0]] |= taint
            self.env[root] = self.env.get(root, _NONE) | taint
            if _ONE_ENTRY.match(key):                           # $_GET['id'] = (int) $_GET['id']
                self.env[key] = taint
        elif root != key and _property(key)[1]:
            self._set_property(target, key, taint)
        else:
            self.env[key] = taint

    def _set_property(self, target, key: str, taint: frozenset) -> None:
        var, prop = _property(key)
        prop = prop.removesuffix("[*]")
        exact = key == f"{var}->{prop}"
        if not exact:                                       # $this->list[] = $x, $this->map[$k] = $x: adds to what is there
            key = f"{var}->{prop}"
            taint |= self._read(key, target)
        for k in [k for k in self.env if k.startswith((key + "[", key + "->"))]:
            del self.env[k]
        self.env[key] = taint
        if not self.mute:
            self.places[key] = Step(self.rel, target.start_point[0] + 1)
            if var == "$this" and self.fn is not None:
                self.fn.writes.add(prop)

    def _read(self, key: str, node) -> frozenset:
        """Taint of a variable, element or property."""
        if key.endswith("['tmp_name']") and not key.startswith(("$_GET", "$_POST", "$_REQUEST", "$_COOKIE")):
            return _NONE                                    # PHP names the uploaded file, not the visitor
        if key in self.env:
            inner = [v for k, v in self.env.items() if k.startswith(key + "[")] if "->" in key else []
            return self.env[key].union(*inner)
        root = re.split(r"\[|->", key)[0]
        if root in _SUPERGLOBALS and not _FILES_SAFE.match(key) or _SERVER.match(key):
            line = node.start_point[0] + 1 if node is not None else self.line_hint
            classes = _ALL - _SITE if _NOT_IN_A_LINK.match(root) else _ALL
            return frozenset({("S", self.rel, line, classes - {XSS} if key == _HOST_HEADER else classes)})
        prop = self._field(key)
        for given, _place in self._given(*_property(key)) if self.held and _property(key)[0] else ():
            prop |= given
        if prop and "[" not in key:                         # the whole array: also what was put under its keys here
            prop = prop.union(*(v for k, v in self.env.items() if k.startswith(key + "[")))
        whole = key
        while _is_part(key):
            key = re.sub(r"(?:\[[^\[]*|->\w*)$", "", key) if re.search(r"(?:\[[^\[]*|->\w*)$", key) else root
            if key in self.env:
                return self._entry_of(whole, self.env[key]) | prop if not _is_part(key) else self.env[key]
        return self.env.get(root, _NONE) | prop

    def _entry_of(self, key: str, taint: frozenset) -> frozenset:
        """An entry of an array parameter: the caller knows what it put under that key."""
        one = _FIRST_ENTRY.match(key)
        if not one or one[1] not in self.intact:
            return taint
        return frozenset(("P", lab[1], one[2], lab[-1]) if lab[0] == "P" and not lab[2] else lab for lab in taint)

    line_hint = 1

    def expr(self, node) -> frozenset:
        if node is None or node.type in _LITERALS or node.type == "comment":
            return _NONE
        t = node.type
        self.line_hint = node.start_point[0] + 1
        if t == "variable_name":
            return self._read(_t(node), node)
        if t == "scoped_property_access_expression":
            return self._read(_key(node), node) if _key(node).startswith("$this->") else _NONE
        if t in ("subscript_expression", "member_access_expression", "nullsafe_member_access_expression"):
            parts = _kids(node)
            if t != "subscript_expression" and _t(parts[0]) in ("$request", "$this->request") \
                    and _t(node.child_by_field_name("name")) not in _REQUEST_OBJECTS:
                return self.source(node)                    # Laravel: $request->name
            key = _key(node)
            if key.startswith("$"):
                return self._read(key, node)
            taint = self.expr(parts[0]) if parts else _NONE
            name = self._name(parts[1]) if t == "subscript_expression" and len(parts) == 2 else ""
            return self._parts(parts[0]).get(name, taint) if name and taint else taint     # settings()['a']
        if t in ("assignment_expression", "reference_assignment_expression"):
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            taint = self.expr(right)
            if any((_PATHS | {SSRF}) & lab[-1] for lab in taint) and _property(_key(left))[1]:
                taint = self._keeps_host(right, taint)
            value = _unwrap(right)
            entries, rest = self._entries(value) if taint and _property(_key(left))[1] and "[" not in _key(left) else ({}, _NONE)
            by_key = self._parts(value) if left is not None and left.type == "variable_name" and value is not None \
                and (taint or value.type == "array_creation_expression") else {}
            self.assign(left, rest if entries else taint)
            self.env.update({f"{_t(left)}['{name}']": inner for name, inner in by_key.items()})
            for name, inner in entries.items():
                self._set_property(left, f"{_key(left)}['{name}']", inner)
            if left is not None and left.type == "variable_name" and value is not None:
                if not re.search(re.escape(_t(left)) + r"\b", _t(value)):
                    self.defs[_t(left)], self.def_file[_t(left)] = value, self.rel
                    if self._is_pure(value):
                        self.pure[_t(left)] = ((self.rel, value),)
                if value.type == "object_creation_expression" and _kids(value):
                    self.types[_t(left)] = _t(_kids(value)[0]).rsplit("\\", 1)[-1].lower()
            if value is not None and value.id in self.made and _key(left):
                self.held[_key(left)] = self.made[value.id]
            return taint
        if t == "augmented_assignment_expression":
            left, op = node.child_by_field_name("left"), _t(node.child_by_field_name("operator"))
            taint = self.expr(node.child_by_field_name("right"))
            if op in (".=", "??="):
                before = self.expr(left)
                if op == ".=":
                    taint = _placed(taint, self._so_far(_t(left)))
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
            if op in ("&&", "and", "||", "or"):
                _value, yes, no = self._sides(node, settle=True)
                self.env = self._join(yes, no)
                return _NONE
            taint = self.expr(node.child_by_field_name("left"))
            if op != "??":
                self.expr(node.child_by_field_name("right"))
                return _NONE
            skipped, known = dict(self.env), (dict(self.defs), dict(self.pure))
            taint |= self.expr(node.child_by_field_name("right"))       # runs only if there is nothing on the left
            self.env = self._join(skipped, self.env)
            self._settle(known)
            return taint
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
                    _nodes, taints = self._args(c)
                    made = _t(_kids(node)[0]).rsplit("\\", 1)[-1].lower()
                    if made in ("self", "static"):
                        made = self._class("$this")
                    build = self.repo.method(made, "__construct")
                    if build is not None:
                        inside: dict[str, tuple[frozenset, Step]] = {}
                        self._follow(build, taints, node, inside, given=_nodes)
                        self.made[node.id] = inside
                        if made == self._class("$this"):    # a class that fills its own objects: `new self($_GET)`
                            for prop, (taint, place) in inside.items():
                                self._put(self._owner("$this"), prop, frozenset(x for x in taint if x[0] == "S"), place, "")
                    if taints and _t(_kids(node)[0]).rsplit("\\", 1)[-1].lower() in _REDIRECT_CLASSES:
                        self.record(REDIRECT, node, taints[0])
            return _NONE
        if t == "class_constant_access_expression":
            return _NONE
        return self._union(node)          # strings with variables, arrays, heredocs, match, throw, parentheses ...

    @staticmethod
    def _name(node) -> str:
        """A key written as plain text, as it is spelled in the names of ``env``."""
        text = re.sub(r"\s+", "", _t(node)[1:-1]) if node is not None and node.type in ("string", "encapsed_string") else ""
        return text if _ENTRY_NAME.fullmatch(text) else ""

    def _parts(self, node) -> dict[str, frozenset]:
        """What an array holds under each key known here. A key that is missing may hold anything the array holds.

        *node* has been evaluated just before."""
        node = _unwrap(node)
        if node is None:
            return {}
        if node.type == "variable_name":
            start = _t(node) + "['"
            return {k[len(start):-2]: v for k, v in self.env.items() if k.startswith(start) and _ONE_ENTRY.match(k)}
        if node.id in self.parts:
            return self.parts[node.id]
        merged = node.type == "function_call_expression" and _t(node.child_by_field_name("function")).lower().lstrip("\\") in (
            "array_merge", "array_replace")
        if not merged and node.type != "array_creation_expression":
            return {}
        out: dict[str, frozenset] = {}
        muted, self.mute = self.mute, True
        if merged:
            args = [_unwrap(a) for a in _kids(node.child_by_field_name("arguments"))]
            wholes = [self.expr(a) for a in args]
            for name in {k for a in args for k in self._parts(a)}:
                out[name] = _NONE.union(*(self._entry(a, name, whole) for a, whole in zip(args, wholes, strict=True)))
        else:
            unsure: frozenset = _NONE                       # under a key that is not known: may be any of them
            for item in _kids(node):
                pair = _kids(item) if item.type == "array_element_initializer" else []
                name = self._name(pair[0]) if len(pair) == 2 else ""
                if name:
                    out[name] = self.expr(pair[1])
                elif len(pair) != 1 or pair[0].type == "variadic_unpacking":
                    unsure |= self.expr(item)
            out = {k: v | unsure for k, v in out.items()}
        self.mute = muted
        return out

    def _entry(self, node, name: str, whole: frozenset) -> frozenset:
        """What one entry of an array holds."""
        node = _unwrap(node)
        if not whole:
            return whole
        if node is not None and node.type == "variable_name":
            return self._read(f"{_t(node)}['{name}']", node)
        return self._parts(node).get(name, whole)

    def _entries(self, value) -> tuple[dict[str, frozenset], frozenset]:
        """Taint of an array literal by its keys, and of what has no known key; ``array_merge`` of literals counts as one."""
        parts = [value]
        if value is not None and value.type == "function_call_expression" and _t(value.child_by_field_name("function")).lower().lstrip("\\") == "array_merge":
            parts = [_unwrap(a) for a in _kids(value.child_by_field_name("arguments"))]
        entries: dict[str, frozenset] = {}
        rest: frozenset = _NONE
        muted, self.mute = self.mute, True
        for part in parts:
            items = _kids(part) if part is not None and part.type == "array_creation_expression" else [part]
            for item in items:
                pair = _kids(item) if item is not None and item.type == "array_element_initializer" else []
                if len(pair) == 2 and pair[0].type == "string" and re.fullmatch(r"'[^']*'|\"[^\"]*\"", _t(pair[0])):
                    name = _t(pair[0])[1:-1]
                    entries[name] = entries.get(name, _NONE) | self.expr(pair[1])
                else:
                    rest |= self.expr(item)
        self.mute = muted
        return {k: v for k, v in entries.items() if v}, rest

    def _keeps_host(self, node, taint: frozenset) -> frozenset:
        """A property keeps no text, so note here whether the value can pick the host (``'https://a.example/' . $x`` cannot)."""
        muted, self.mute = self.mute, True
        lead = {lab[:-1] for lab in self._lead(node) if SSRF in lab[-1]}
        self.mute = muted
        if _URL.match(self._prefix(node)):
            taint = _clean(taint, _PATHS)                   # an address, not a file of this machine
        return frozenset(lab for x in taint for lab in ([x] if x[:-1] in lead else _clean(frozenset({x}), frozenset({SSRF}))))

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
        quote = before = ""
        parts = _pieces(node)
        for i, part in enumerate(parts):
            text = _literal(part)
            if text is None:
                after = _literal(parts[i + 1]) if i + 1 < len(parts) else None
                inside = bool(quote) or (after or " ")[0] in "'\""
                taint = _placed(self.expr(part), before)
                if before and _strips_slashes(part):
                    taint = _clean(taint, _START) if _LOCATION.sub("", before) == "/" else taint
                out |= _clean(taint, frozenset({_BARE})) if inside else taint
                before += self._known(part)
            else:
                quote = self._quote_state(text, quote)
                before += text
        return out

    def _known(self, node) -> str:
        """Text of a variable that was last given a plain literal; any other value is "\\0"."""
        value = self.defs.get(_key(node))
        texts = [_literal(x) for x in _pieces(value)] if value is not None else [None]
        return "\0" if None in texts else "".join(x or "" for x in texts)

    def _so_far(self, var: str) -> str:
        """What a string variable holds before something is appended to it, values as "\\0"."""
        parts = [n for _f, n in self.pure.get(var, ())] or ([self.defs[var]] if var in self.defs else [])
        texts = [_literal(x) for n in parts for x in _pieces(n)]
        return "".join("\0" if x is None else x for x in texts) if parts else "\0"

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
        out, quote, last, i, before = _NONE, "", 0, 1, ""
        for m in _SPEC.finditer(text):
            quote = self._quote_state(text[last:m.start()], quote)
            before += text[last:m.start()]
            last = m.end()
            if m.group(1) == "%":
                before += "%"
                continue
            taint = _placed(taints[i], before) if i < len(taints) and m.group(1) in "sc" else _NONE
            before += "\0"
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
            self.env = self._join(self.env, e)
        if len(files) > 1:
            self._settle(known)

    def _union(self, node) -> frozenset:
        out: frozenset = _NONE
        for c in _kids(node):
            out |= self.expr(c)
        return out

    def _ternary(self, node) -> frozenset:
        cond = node.child_by_field_name("condition")
        first, yes_env, self.env = self._sides(cond)
        before = self._join(yes_env, self.env)
        self._apply(self.checks(cond, False))
        fall, self.env = self.env, yes_env
        self._apply(self.checks(cond, True))
        body = node.child_by_field_name("body")
        yes = self.expr(body) if body is not None else first
        self.env = fall
        no = self.expr(node.child_by_field_name("alternative"))
        self.env = before
        return yes | no

    def _closure(self, node, param_taint: frozenset) -> frozenset:
        saved, ret, returned, answers = dict(self.env), self.ret, self.returned, self.answers
        self.ret, self.returned, self.answers = set(), [], {True: [], False: []}
        for p in _kids(node.child_by_field_name("parameters")):
            self.assign(p.child_by_field_name("name"), param_taint)
        body = node.child_by_field_name("body")
        if body is not None and body.type == "compound_statement":
            self.stmt(body)
        else:
            self.ret |= self.expr(body)
        out = frozenset(self.ret)
        self.env, self.ret, self.returned, self.answers = saved, ret, returned, answers
        return out

    def _run_closures(self, args: list) -> None:
        """A function written inside a call, as in ``$app->get('/', function ($request) { ... })``."""
        for a in args:
            if a.type in _CLOSURES:
                self._closure(a, _NONE)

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

    @staticmethod
    def _template(node):
        """The format string of a ``sprintf`` call."""
        if node.type != "function_call_expression" or _t(node.child_by_field_name("function")).lower() != "sprintf":
            return None
        return next(iter(_kids(node.child_by_field_name("arguments"))), None)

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
        if node.type == "conditional_expression":           # $https ? 'https://' : 'http://'
            one, two = (self._prefix(node.child_by_field_name(x), depth + 1) for x in ("body", "alternative"))
            return one if _URL.match(one) and _URL.match(two) and bool(_OPEN_HOST.match(one)) == bool(_OPEN_HOST.match(two)) else ""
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
        if name == "header" and args and _LOCATION.match(self._prefix(args[0]) or self._prefix(self._template(args[0]))):
            self.record(REDIRECT, node, first)
            return _NONE
        if name in _REDIRECT_CALLS and name not in self.repo.functions:
            self.record(REDIRECT, node, first)
            return _NONE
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
            if taints[1] and args[2].type == "variable_name":              # /^(\d+)-(.*)$/ makes $m[1] a number, not $m[2]
                self.env.update({_t(args[2]) + key: _clean(taints[1], classes) for key, classes in _group_clears(args[0]).items()})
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
        if name in ("str_replace", "str_ireplace", "preg_replace"):
            every = frozenset().union(*taints[1:])                         # the text looked for is not in the result
            put = _literal(args[1]) if len(args) >= 3 and name != "preg_replace" and _literal(args[0]) == ".." else None
            if put is not None and "." not in put:
                every = _clean(every, frozenset({_DOTS}))                  # removing "../" once leaves "....//"
        if name == "preg_replace" and _filter_clears(args):
            return _clean(taints[2], _filter_clears(args))
        self._run_closures(args)
        target = self.repo.functions.get(name)
        if target is not None:
            return self._follow(target, taints, node, {}, args)
        variants = self.repo.variants.get(name, [])
        if 1 < len(variants) <= _MAX_VARIANTS:
            variants = [v for v in variants if v.file == self.rel] or variants                    # the copy bundled with the caller
            variants = list({v.node.text: v for v in reversed(variants)}.values())[::-1]          # identical copies: the first
            out = frozenset().union(*(self._follow(v, taints, node, {}, args) for v in variants))
            self.parts.pop(node.id, None)
            return out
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
        self._run_closures(args)
        if _REQUEST.match(receiver) and name in _REQUEST_METHODS:
            by_link = name not in _NOT_IN_A_LINK_METHODS and not receiver.endswith(("cookies", "headers", "attributes"))
            return self.source(node) if by_link else self._header(node, args)
        if name in _LAMINAS_METHODS and receiver.endswith("params()"):
            return self.source(node)
        first = taints[0] if taints else _NONE
        made = _unwrap(obj)
        cls = self._class(receiver)
        if made is not None and made.type == "object_creation_expression" and _kids(made):
            cls = _t(_kids(made)[0]).rsplit("\\", 1)[-1].lower()
        target = self.repo.method(cls, name)
        if target is not None:
            self.repo.summary(target)
            if receiver == "$this":
                self.save(target.reads)
                out = self._follow(target, taints, node, None, args, "$this")
            elif made is not None and made.id in self.made:
                out = self._follow(target, taints, node, self.made[made.id], args)
            else:
                out = self._follow(target, taints, node, self.held.setdefault(_key(obj), {}) if _key(obj) else {}, args, _key(obj))
            if receiver == "$this":
                self._after(target)
            if receiver.startswith("$this->") and name in _SQL_METHODS and _SQL_RECEIVER.search(receiver) \
                    and not any(h[0] == SQL for h in target.hits):
                self.record(SQL, node, first)               # a wrapper whose own query is not recognised
            return out
        if name in _REDIRECT_METHODS and _REDIRECT_RECEIVER.search(receiver) \
                or name in ("to", "away") and receiver.lower() in ("redirect()", "\\redirect()"):
            self.record(REDIRECT, node, first)
            return _NONE
        if name in ("header", "withheader") and len(args) >= 2 and _t(args[0]).strip("'\"").lower() == "location":
            self.record(REDIRECT, node, taints[1])
            return _NONE
        store = re.sub(r"\[['\"](\w+)['\"]\]$", r"->\1", receiver)                    # $app['db']
        if name in _RAW_BUILDERS or (name in _SQL_METHODS | _SQL_FETCH and _SQL_RECEIVER.search(store)):
            self.record(SQL, node, first)
            return _NONE
        if name in ("real_escape_string", "escape_string", "quote", "escape"):
            return _clean(first, _SQL_ANY if name in ("quote", "escape") else frozenset({SQL}))
        return _NONE

    def _after(self, called: _Fn) -> None:
        """A method of the same object may have changed its properties."""
        if self.fn is not None:
            self.fn.reads |= called.reads
            self.fn.writes |= called.writes
        for key in list(self.env):
            var, prop = _property(key)
            if var == "$this" and any(_same_property(prop, w) for w in called.writes):
                self.env[key] |= self._field(key)

    def _static(self, node) -> frozenset:
        scope = _t(node.child_by_field_name("scope")).rsplit("\\", 1)[-1].lower()
        name = _t(node.child_by_field_name("name")).lower()
        _args, taints = self._args(node.child_by_field_name("arguments"))
        self._run_closures(_args)
        if scope in ("request", "input") and name in _REQUEST_METHODS:
            return self._header(node, _args) if name in _NOT_IN_A_LINK_METHODS else self.source(node)
        if scope in ("self", "static") and self.fn is not None:
            scope = self.fn.cls
        elif scope == "parent" and self.fn is not None:
            scope = self.repo.parents.get(self.fn.cls, "")
        target = self.repo.method(scope, name)
        if target is not None:
            self.repo.summary(target)
            own = self.fn is not None and scope in self.repo.ancestors(self.fn.cls)
            if own:
                self.save(target.reads)
            out = self._follow(target, taints, node, None if own else {}, _args, "$this" if own else "")
            if own:
                self._after(target)
            return out
        if scope == "redirect" and name in ("to", "away") or scope == "response" and name == "redirect":
            self.record(REDIRECT, node, taints[0] if taints else _NONE)
        if scope == "db" and name in _DB_STATIC:
            self.record(SQL, node, taints[0] if taints else _NONE)
        return _NONE

    def _follow(self, fn: _Fn, taints: list[frozenset], node, inside: dict[str, tuple[frozenset, Step]] | None, args: list | None = None,
                receiver: str = "", given: list | None = None) -> frozenset:
        """A call of a known function. *inside* is what its object was given so far; None when it runs on ``$this`` itself."""
        self.parts.pop(node.id, None)
        self.repo.summary(fn)
        given = args if given is None else given
        if fn.state != "done":
            return _NONE                                # recursion
        here = Step(self.rel, node.start_point[0] + 1)

        def subst(labels: Iterable) -> frozenset:
            out = set()
            for lab in labels:
                if lab[0] != "P":
                    out.add(lab)
                elif lab[1] < len(taints):
                    i = lab[1]
                    value = self._entry(given[i], lab[2], taints[i]) if lab[2] and given is not None and i < len(given) else taints[i]
                    out |= {(*a[:-1], a[-1] & lab[-1]) for a in value if a[-1] & lab[-1]}
            return frozenset(out)

        def object_of(lab: tuple) -> str:
            """The variable here that holds the object whose property the called code read."""
            if not lab[3].startswith("#"):
                return receiver
            i = int(lab[3][1:])
            return _key(args[i]) if args is not None and i < len(args) else ""

        def values(lab: tuple) -> list[tuple[frozenset, Step]]:
            if lab[3].endswith("!"):                        # read from an object the called code made or held itself
                return []
            var = object_of(lab)
            found = self._given(var, lab[2]) if var else []
            if inside and not lab[3].startswith("#") and not var:
                found += [v for p, v in inside.items() if _same_property(p, lab[2])]
            return [(cut, place) for taint, place in found
                    if (cut := frozenset((*x[:-1], x[-1] & lab[-1]) for x in taint if x[-1] & lab[-1]))]

        def passed_on(lab: tuple) -> frozenset:
            """The same property, when its object came from the caller of this code."""
            var = object_of(lab)
            seat = self._seat(var) if var else ""
            return frozenset({(*lab[:3], seat, lab[-1])}) if seat else _NONE

        for cls, file, line, labels, hops in list(fn.hits):
            if len(hops) >= 8:
                continue
            for lab in labels:
                if lab[0] == "P":
                    self.record(cls, node, subst([lab]), file, line, (here, *hops))
                    continue
                for taint, place in values(lab):
                    self.record(cls, node, taint, file, line, (here, *hops), f"${lab[2].split('[')[0]} (set at {place.file}:{place.line})")
                if self.fn is not None and not self.mute:
                    for more in passed_on(lab):
                        self.fn.hit(cls, file, line, frozenset({more}), (here, *hops))
        for owner, prop, labels, place in list(fn.sets):
            taint = subst(labels)
            if inside is None:
                self._put(owner, prop, taint, place)
            elif taint:
                inside[prop] = (inside.get(prop, (_NONE, place))[0] | taint, place)

        if any(_AS_NUMBER.match(_t(a)) and self.repo.converts(fn, i) & {"*", _word(a)} for i, a in enumerate(args or ())):
            return _NONE                                    # rex_request('id', 'int'): the caller names the type
        if fn.ret_parts:
            self.parts[node.id] = {k: self._result(subst(v), fn, inside, values, passed_on) for k, v in fn.ret_parts.items()}
        return self._result(subst(fn.ret), fn, inside, values, passed_on)

    def _result(self, labels: frozenset, fn: _Fn, inside: dict | None, values, passed_on) -> frozenset:
        """What a call gives back, with the properties it read replaced by what they hold here."""
        out: frozenset = _NONE
        for lab in labels:
            if lab[0] != "F" or not (lab[3].startswith("#") or lab[3] == fn.name and fn.cls):
                out |= {lab}
                continue
            for taint, _place in values(lab):
                out |= taint
            key = f"$this->{lab[2]}"
            if inside is None and not lab[3].startswith("#") and key in self.places and key in self.env and lab[2] not in fn.writes:
                continue                                # this method set it itself, just before the call
            out |= passed_on(lab)
            if inside is not None and not lab[3].startswith("#"):
                out |= {(*lab[:3], lab[3] + "!", lab[-1])}
        return out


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
    repo.finish()
    return repo.findings()
