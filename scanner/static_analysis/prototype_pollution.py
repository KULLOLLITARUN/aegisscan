"""
Prototype pollution checks for JavaScript / TypeScript (.js .jsx .mjs .cjs .ts .tsx).

Pure Python plus tree-sitter, no external tool. Three shapes are reported:

  PP001  Assignment through two dynamic keys, ``obj[a][b] = v``, or a loop that walks down an object
         with ``cur = cur[key]`` and then assigns ``cur[last] = v``. With ``key = "__proto__"`` the
         write lands on ``Object.prototype``.
  PP002  Recursive merge/extend helper: a function that loops over the keys of a source object,
         calls itself on ``target[key]``/``source[key]`` and assigns ``target[key] = ...``.
  PP003  A known deep-merge or deep-set call (``_.merge``, ``_.defaultsDeep``, ``_.set``,
         ``$.extend(true, ...)`` and similar) given a request value (``req.body``, ``req.query``...).

Conservative by design: a key only counts as dynamic text when it comes from a ``for...in`` loop,
``Object.keys/entries``, ``.split(...)`` or a name such as ``key``/``prop``/``path``, so matrix code
like ``grid[i][j] = 0`` stays quiet. Any function (or file) that mentions ``__proto__``,
``hasOwnProperty``, ``Object.create(null)``, ``constructor``/``prototype`` checks or ``Map`` is
treated as guarded and skipped. Findings use ``rule_source="aegis-proto"``, CWE-1321.
"""
from __future__ import annotations

import logging
import os
import re
from collections.abc import Iterable
from pathlib import Path

from scanner.models.finding import Finding, Severity
from scanner.static_analysis.minified import looks_minified
from scanner.static_analysis.optimization_js import JS_EXTENSIONS, _load_language

log = logging.getLogger(__name__)

RULE_SOURCE = "aegis-proto"
_MAX_FILE_BYTES = 1_000_000
_SKIP_DIRS = {".venv", "venv", "node_modules", "__pycache__", "dist", ".git", "build", "site-packages", "vendor", "vendors", "third_party", "third-party"}

_FUNCTIONS = {
    "function_declaration", "function_expression", "function", "arrow_function",
    "method_definition", "generator_function", "generator_function_declaration",
}
_KEYISH_NAME = re.compile(r"^(key|prop|property|segment|path)$|(Key|Prop|Property|Segment)$")
_KEY_SOURCE_NAME = re.compile(r"^(keys|path|paths|parts|segments|props|properties|fields)$|(Keys|Path|Parts|Segments)$", re.I)
_GUARD = re.compile(
    r"__proto__|hasOwnProperty|hasOwn\b|Object\.create\(\s*null|\bnew\s+Map\b|\bnew\s+WeakMap\b|"
    r"""['"`]constructor['"`]|['"`]prototype['"`]|isSafeKey|isUnsafeKey|isPlainObject|safeKey|Object\.freeze""",
)
_DEEP_CALLS = {"merge", "mergeWith", "defaultsDeep", "set", "setWith", "zipObjectDeep", "extend", "deepmerge",
               "deepMerge", "assignDeep", "mixinDeep", "merge2", "setValue", "setByPath"}
_REQUEST_RE = re.compile(
    r"^(req|request|ctx\.request|ctx|event)\.(body|query|params|queryStringParameters)\b"
    r"|^(req|request)\.(body|query|params)\b|JSON\.parse\(\s*(req|request)\b",
)

_FIX = (
    "Reject the keys `__proto__`, `constructor` and `prototype` before using a key to read or write "
    "a nested object, or build the target with Object.create(null) / a Map. Prefer a maintained "
    "library version that already blocks these keys."
)
_REF = "https://owasp.org/www-community/vulnerabilities/Prototype_pollution"


def _text(node) -> str:
    return node.text.decode("utf-8", errors="replace") if node is not None else ""


def _enclosing_function(node):
    cur = node.parent
    while cur is not None and cur.type not in _FUNCTIONS:
        cur = cur.parent
    return cur


def _walk(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def _is_dynamic_subscript(node) -> bool:
    if node is None or node.type != "subscript_expression":
        return False
    idx = node.child_by_field_name("index")
    if idx is None:
        return False
    if idx.type in ("string", "number", "template_string") and "${" not in _text(idx):
        return False
    return True


def _index_name(node) -> str:
    idx = node.child_by_field_name("index")
    return _text(idx) if idx is not None and idx.type == "identifier" else ""


def _key_vars(func) -> set[str]:
    """Names that hold a property name inside *func* (for-in vars, loops over keys/split, keys callbacks)."""
    names: set[str] = set()
    for node in _walk(func):
        if node.type == "for_in_statement":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            is_of = any(c.type == "of" for c in node.children)
            ident = next((c for c in _walk(left) if c.type == "identifier"), None) if left is not None else None
            if ident is None:
                continue
            if not is_of or _looks_like_keys(right):
                names.add(_text(ident))
        elif node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type == "member_expression" and _text(fn.child_by_field_name("property")) in (
                "forEach", "map", "reduce", "some", "every",
            ) and _looks_like_keys(fn.child_by_field_name("object")):
                args = node.child_by_field_name("arguments")
                cb = next((c for c in args.children if c.is_named), None) if args is not None else None
                params = cb.child_by_field_name("parameters") if cb is not None else None
                if params is None and cb is not None:
                    params = cb.child_by_field_name("parameter")
                if params is not None:
                    idents = [_text(c) for c in params.children if c.type in ("identifier", "required_parameter")]
                    if params.type == "identifier":
                        idents = [_text(params)]
                    # reduce(acc, key): the second parameter is the key; the others take the first
                    pick = idents[1:2] if _text(fn.child_by_field_name("property")) == "reduce" else idents[:1]
                    names.update(i for i in pick if i.isidentifier())
    return names


def _looks_like_keys(node) -> bool:
    if node is None:
        return False
    text = _text(node)
    if re.search(r"Object\.(keys|entries|getOwnPropertyNames)\(|\.split\(|\.keys\(\)", text):
        return True
    return node.type == "identifier" and bool(_KEY_SOURCE_NAME.match(text))


def _keyish(name: str, keyvars: set[str]) -> bool:
    return bool(name) and (name in keyvars or bool(_KEYISH_NAME.search(name)))


class _Checker:
    def __init__(self, path: Path, source: bytes) -> None:
        self.path = path
        self.lines = source.decode("utf-8", errors="replace").splitlines()
        self.file_text = source.decode("utf-8", errors="replace")
        self.findings: list[Finding] = []
        self._seen: set[int] = set()

    def _add(self, node, rule: str, title: str, severity: Severity, confidence: float, detail: str) -> None:
        line = node.start_point[0] + 1
        if line in self._seen:
            return
        self._seen.add(line)
        end = node.end_point[0] + 1
        self.findings.append(Finding(
            file_path=self.path,
            issue_type="Prototype pollution: " + title,
            category="injection",
            severity=severity,
            confidence=confidence,
            line_start=line,
            line_end=end,
            evidence="\n".join(self.lines[line - 1 : min(end, line + 2)]).strip()[:300],
            explanation=f"[{rule}] {detail}",
            suggested_fix=_FIX,
            rule_source=RULE_SOURCE,
            cwe=["CWE-1321"],
            references=[_REF],
        ))

    def run(self, root) -> None:
        functions = [n for n in _walk(root) if n.type in _FUNCTIONS]
        scopes: list = functions + [None]
        for func in scopes:
            if func is None:
                self._check_calls(root)
                continue
            keyvars = _key_vars(func)
            if _GUARD.search(_text(func)) or "__proto__" in self.file_text:
                continue
            self._check_double_key(func, keyvars)
            self._check_walk(func, keyvars)
            self._check_recursive_merge(func, keyvars)

    # PP001 ---------------------------------------------------------------
    def _own(self, func):
        """Nodes of *func* that do not belong to a nested function."""
        stack = list(func.children)
        while stack:
            node = stack.pop()
            if node.type in _FUNCTIONS:
                continue
            yield node
            stack.extend(node.children)

    def _check_double_key(self, func, keyvars: set[str]) -> None:
        for node in self._own(func):
            if node.type != "assignment_expression" and node.type != "augmented_assignment_expression":
                continue
            left = node.child_by_field_name("left")
            if not _is_dynamic_subscript(left):
                continue
            inner = left.child_by_field_name("object")
            if _is_dynamic_subscript(inner) and _keyish(_index_name(inner), keyvars) \
                    and _keyish(_index_name(left), keyvars):
                self._add(node, "PP001", "write through two dynamic keys", Severity.MEDIUM, 0.5,
                          f"`{_text(left)[:80]}` writes through two keys taken from data. If the first key is "
                          "`__proto__`, the second write changes Object.prototype for the whole process.")

    def _check_walk(self, func, keyvars: set[str]) -> None:
        walkers: set[str] = set()
        loops = ("for_statement", "for_in_statement", "while_statement", "do_statement")
        in_loop_or_cb = [n for n in self._own(func) if n.type in loops]
        # `cur = cur[key]` (or `cur = cur[key] = cur[key] || {}`) marks `cur` as a cursor walking the object
        scopes = in_loop_or_cb + [n for n in self._own(func) if n.type == "call_expression"]
        for scope in scopes:
            for node in _walk(scope):
                if node.type != "assignment_expression":
                    continue
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is not None and left.type == "identifier" and _step(right, _text(left), keyvars):
                    walkers.add(_text(left))
        for node in self._own(func):
            if node.type != "assignment_expression":
                continue
            left = node.child_by_field_name("left")
            if _is_dynamic_subscript(left):
                obj = left.child_by_field_name("object")
                if obj is not None and obj.type == "identifier" and _text(obj) in walkers:
                    self._add(node, "PP001", "assignment after walking nested keys", Severity.MEDIUM, 0.5,
                              f"`{_text(left)[:80]}` assigns into an object reached by following keys from data. "
                              "A key such as `__proto__` walks into Object.prototype and the final write pollutes it.")

    # PP002 ---------------------------------------------------------------
    def _check_recursive_merge(self, func, keyvars: set[str]) -> None:
        name = _function_name(func)
        if not name or not keyvars:
            return
        recursive_on: set[str] = set()      # objects whose sub-value ``obj[key]`` is passed back into this function
        for node in self._own(func):
            if node.type == "call_expression":
                fn = node.child_by_field_name("function")
                called = _text(fn.child_by_field_name("property")) if fn is not None and fn.type == "member_expression" else _text(fn)
                args = node.child_by_field_name("arguments")
                if called == name and args is not None:
                    for a in args.children:
                        if _is_dynamic_subscript(a):
                            recursive_on.add(_text(a.child_by_field_name("object")))
                        for sub in _walk(a):
                            if sub is not a and _is_dynamic_subscript(sub):
                                recursive_on.add(_text(sub.child_by_field_name("object")))
        if not recursive_on:
            return
        for node in self._own(func):
            if node.type != "assignment_expression":
                continue
            left = node.child_by_field_name("left")
            if _is_dynamic_subscript(left) and _index_name(left) in keyvars \
                    and _text(left.child_by_field_name("object")) in recursive_on:
                self._add(node, "PP002", "recursive merge without key checks", Severity.MEDIUM, 0.55,
                          f"`{name}` copies values key by key and calls itself on nested values, but never "
                          "rejects `__proto__`/`constructor`. A request body such as "
                          '`{"__proto__": {"admin": true}}` then changes Object.prototype.')
                return

    # PP003 ---------------------------------------------------------------
    def _check_calls(self, root) -> None:
        for node in _walk(root):
            if node.type != "call_expression":
                continue
            fn = node.child_by_field_name("function")
            if fn is None:
                continue
            name = _text(fn.child_by_field_name("property")) if fn.type == "member_expression" else _text(fn)
            if name not in _DEEP_CALLS:
                continue
            if fn.type == "member_expression":
                owner = _text(fn.child_by_field_name("object"))
                if owner not in ("_", "lodash", "$", "jQuery", "R", "deepmerge", "merge") and name not in ("deepmerge", "deepMerge", "mixinDeep", "assignDeep"):
                    continue
            args = node.child_by_field_name("arguments")
            named = [c for c in args.children if c.is_named] if args is not None else []
            if name == "extend" and not (named and _text(named[0]) == "true"):
                continue        # only the deep form of $.extend is a pollution sink
            if any(_REQUEST_RE.search(_text(a)) for a in named):
                self._add(node, "PP003", "deep merge of request data", Severity.HIGH, 0.6,
                          f"`{_text(node)[:80]}` deep-merges or deep-sets a value taken straight from the request. "
                          "Versions of these helpers before the `__proto__` fixes let a body such as "
                          '`{"__proto__": {"admin": true}}` pollute Object.prototype.')


def _step(node, cursor: str, keyvars: set[str]) -> bool:
    """True when *node* is ``cursor[key]`` or ``cursor[key] = ...``/``cursor[key] || ...`` with a key-like key."""
    if node is None:
        return False
    if node.type == "subscript_expression":
        obj = node.child_by_field_name("object")
        return obj is not None and _text(obj) == cursor and _keyish(_index_name(node), keyvars)
    if node.type in ("assignment_expression", "binary_expression", "parenthesized_expression"):
        return any(_step(c, cursor, keyvars) for c in node.children if c.is_named)
    return False


def _function_name(func) -> str:
    name = func.child_by_field_name("name")
    if name is not None:
        return _text(name)
    parent = func.parent
    if parent is not None and parent.type == "variable_declarator":
        return _text(parent.child_by_field_name("name"))
    if parent is not None and parent.type == "assignment_expression":
        left = parent.child_by_field_name("left")
        return _text(left.child_by_field_name("property")) if left is not None and left.type == "member_expression" else _text(left)
    return ""


def analyze_file(path: Path) -> list[Finding]:
    """Analyze one JS/TS file; returns [] on any failure or if tree-sitter is unavailable."""
    ext = path.suffix.lower()
    lang = _load_language(ext)
    if lang is None:
        return []
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return []
        source = path.read_bytes()
        if looks_minified(source.decode("utf-8", errors="replace")):
            return []
        from tree_sitter import Parser  # noqa: PLC0415
        root = Parser(lang).parse(source).root_node
        checker = _Checker(path, source)
        checker.run(root)
        return checker.findings
    except (OSError, RecursionError, ValueError) as exc:
        log.debug("prototype pollution check skipped %s: %s", path, exc)
        return []


# Generated bundles of someone else's library (webauthn-json.browser-global.js, app.bundle.js, lib.umd.js).
_BUNDLED = re.compile(r"[.-](?:browser-global|bundle|bundled|umd|global|esm)\.[cm]?js$", re.I)


def run_prototype_pollution(
    target: Path,
    exclude_dirs: Iterable[str] = (),
    files: list[Path] | None = None,
) -> list[Finding]:
    """Check every JS/TS file under *target* (or only *files*, for ``--changed-only``)."""
    target = target.resolve()
    skip = _SKIP_DIRS | set(exclude_dirs)
    candidates: list[Path] = []
    if files is not None:
        candidates = sorted(Path(f) for f in files)
    else:
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = [d for d in dirnames if d not in skip]
            candidates.extend(Path(dirpath) / n for n in filenames)
        candidates.sort()
    found: list[Finding] = []
    for path in candidates:
        if path.suffix.lower() not in JS_EXTENSIONS:
            continue
        if path.name.lower().endswith((".min.js", ".d.ts")) or _BUNDLED.search(path.name) or not path.is_file():
            continue
        try:
            found.extend(analyze_file(path))
        except Exception as exc:  # one bad file must not stop a scan
            log.debug("prototype pollution check failed on %s: %s", path, exc)
    return found
