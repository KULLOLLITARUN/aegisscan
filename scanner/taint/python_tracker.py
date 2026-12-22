"""
Cross-file taint tracker for Python, phase 1 of docs/CROSS_FILE_TAINT_DESIGN.md.

A bounded, summary-based analysis on tree-sitter parse trees. Nothing from the scanned repository is executed.

1. Index: every production ``.py`` file is parsed; imports are resolved to a repository file only when exactly
   one file matches, otherwise the callee is unknown.
2. Summaries: each function is walked statement by statement. Every parameter starts with its own taint
   label; the summary records which labels reach the return value and which reach a sink, and which
   sanitizers sat on the way (per weakness class: ``basename`` makes a value safe for paths, not for SQL).
   Plain assignment replaces a variable's taint; branches and loops take the union.
3. Propagation: a call to a repository function applies its summary. Following a value into a callee that
   reaches a sink costs one step; a path longer than ``max_depth`` is dropped. A function whose summary is
   still being computed (recursion) is an unknown call.
4. Report: only a full path from a request source to a sink with no sanitizer for that class. An unresolved
   call stops the path silently: only a short list of string and path helpers passes taint through. That
   favours precision over recall.
5. Evidence: each finding carries its source, its sink and every call hop (file:line).

Scope (design s. 3): SQL injection, OS command injection, path traversal and SSRF; request sources of Flask,
Django and Starlette/FastAPI ``Request`` objects named ``request``. Not handled: dynamic dispatch on objects
other than ``self``, values passed through containers built elsewhere, framework routing parameters, ``*args``.
"""
from __future__ import annotations

import ast
import posixpath
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scanner.chunking.tree_sitter_chunker import _load_grammar
from scanner.intelligence.context import is_non_production
from scanner.static_analysis.minified import looks_minified
from scanner.static_analysis.redos import exponential_risk, verbose_flags

SQL, CMD, PATH, SSRF, REDOS = "sql_injection", "command_injection", "path_traversal", "ssrf", "redos"
ALL = frozenset({SQL, CMD, PATH, SSRF, REDOS})
CWE = {SQL: "CWE-89", CMD: "CWE-78", PATH: "CWE-22", SSRF: "CWE-918", REDOS: "CWE-1333"}

DEFAULT_MAX_DEPTH = 4
MAX_FILE_BYTES = 1_000_000
_SKIP_DIRS = frozenset({".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "venv", "env",
                        "site-packages", "third_party", "thirdparty"})

# --- sources: attributes and methods of an object named ``request`` (or imported as flask.request)
SOURCE_ATTRS = frozenset({"args", "form", "values", "json", "data", "files", "cookies", "headers", "view_args",
                          "GET", "POST", "body", "COOKIES", "META", "FILES", "query_params", "path_params"})
SOURCE_METHODS = frozenset({"get_json", "get_data"})

# --- sinks: qualified name -> (class, positional index of the dangerous argument, its keyword names)
_REQ_VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
SINKS: dict[str, tuple[str, tuple[int, ...], tuple[str, ...]]] = {
    "os.system": (CMD, (0,), ("command",)),
    "os.popen": (CMD, (0,), ("cmd",)),
    "subprocess.getoutput": (CMD, (0,), ("cmd",)),
    "subprocess.getstatusoutput": (CMD, (0,), ("cmd",)),
    "commands.getoutput": (CMD, (0,), ("cmd",)),
    "sqlalchemy.text": (SQL, (0,), ("text",)),
    "open": (PATH, (0,), ("file",)),
    "io.open": (PATH, (0,), ("file",)),
    "codecs.open": (PATH, (0,), ("filename",)),
    "os.remove": (PATH, (0,), ("path",)),
    "os.unlink": (PATH, (0,), ("path",)),
    "os.rmdir": (PATH, (0,), ("path",)),
    "os.removedirs": (PATH, (0,), ("name",)),
    "os.mkdir": (PATH, (0,), ("path",)),
    "os.makedirs": (PATH, (0,), ("name",)),
    "os.rename": (PATH, (0, 1), ("src", "dst")),
    "os.replace": (PATH, (0, 1), ("src", "dst")),
    "shutil.rmtree": (PATH, (0,), ("path",)),
    "shutil.copy": (PATH, (0, 1), ("src", "dst")),
    "shutil.copy2": (PATH, (0, 1), ("src", "dst")),
    "shutil.copyfile": (PATH, (0, 1), ("src", "dst")),
    "shutil.move": (PATH, (0, 1), ("src", "dst")),
    "flask.send_file": (PATH, (0,), ("path_or_file", "filename_or_fp")),
    "urllib.request.urlopen": (SSRF, (0,), ("url",)),
    **{f"{lib}.{verb}": (SSRF, (0,), ("url",)) for lib in ("requests", "httpx") for verb in _REQ_VERBS},
    "requests.request": (SSRF, (1,), ("url",)),
    "httpx.request": (SSRF, (1,), ("url",)),
}
# subprocess runs a string through a shell only with shell=True
SHELL_SINKS = frozenset({"subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output",
                         "subprocess.check_call"})
SQL_METHODS = frozenset({"execute", "executemany", "executescript", "raw"})
SQL_KEYWORDS = ("sql", "query", "operation", "raw_query")

SANITIZERS: dict[str, frozenset[str]] = {
    **{name: ALL for name in ("int", "float", "bool", "len", "abs", "round")},
    "os.path.basename": frozenset({PATH}),
    "werkzeug.utils.secure_filename": frozenset({PATH}),
    "werkzeug.secure_filename": frozenset({PATH}),
    "shlex.quote": frozenset({CMD}),
    "pipes.quote": frozenset({CMD}),
}
PROPAGATORS = frozenset({
    "str", "repr", "format", "bytes", "list", "tuple", "dict", "set", "sorted", "reversed",
    "os.path.join", "os.path.normpath", "os.path.abspath", "os.path.realpath", "os.path.expanduser",
    "posixpath.join", "ntpath.join", "pathlib.Path", "pathlib.PurePath",
    "urllib.parse.urljoin", "urllib.parse.unquote", "urllib.parse.unquote_plus", "urllib.parse.quote",
})
# ReDoS: the value matched against a regex whose pattern is a literal that backtracks exponentially
# (scanner/static_analysis/redos.py). qualified function / compiled-pattern method -> index of the subject string.
_RE_SUBJECT = {"match": 1, "search": 1, "fullmatch": 1, "findall": 1, "finditer": 1, "split": 1, "sub": 2, "subn": 2}
_PATTERN_SUBJECT = {"match": 0, "search": 0, "fullmatch": 0, "findall": 0, "finditer": 0, "split": 0, "sub": 1, "subn": 1}
_STRING_BUILDERS = frozenset({"join", "format", "format_map"})   # "".join(parts), "{}".format(x)
_BOOLEAN_NODES = frozenset({"comparison_operator", "not_operator", "lambda", "integer", "float", "true", "false",
                            "none"})

class BudgetExceeded(RuntimeError):
    """The wall-clock budget ran out: the result would be partial, so none is returned."""


Taint = dict  # origin -> frozenset of classes the value is already sanitized for
# origins: ("P", parameter index) inside a summary, ("SRC", file, line) for a request value


_FIXED_HOST = re.compile(r"""^[rbfuRBFU]{0,2}(?:\'\'\'|\"\"\"|'|")https?://[A-Za-z0-9][A-Za-z0-9.\-]*(?::\d+)?[/?#]""")


def _fixed_host(node, src: bytes) -> bool:
    """True when a URL is built from a literal that already ends the host (``"https://api.x.com/" + path``).

    ``"https://api.x.com" + value`` does not count: ``.evil.com`` or ``@evil.com`` would change the host."""
    while node is not None:
        if node.type == "concatenated_string":          # "https://api.x.com" "/path": read as one literal
            return bool(_FIXED_HOST.match(re.sub(r"""(['"])\s*[rbfuRBFU]{0,2}\1""", "", _text(node, src))))
        if node.type == "string":
            return bool(_FIXED_HOST.match(_text(node, src)))
        if node.type == "parenthesized_expression" and node.named_children:
            node = node.named_children[0]
        elif node.type == "binary_operator":
            node = node.child_by_field_name("left")
        elif node.type == "call":                       # "...".format(...)
            fn = node.child_by_field_name("function")
            if fn is None or fn.type != "attribute" or _text(fn.child_by_field_name("attribute"), src) != "format":
                return False
            node = fn.child_by_field_name("object")
        else:
            return False
    return False


def _union(*taints: Taint) -> Taint:
    out: Taint = {}
    for t in taints:
        for origin, clean in t.items():
            out[origin] = out[origin] & clean if origin in out else clean
    return out


def _sanitize(t: Taint, classes: frozenset[str]) -> Taint:
    return {origin: clean | classes for origin, clean in t.items()}


def _join_states(states: list[dict[str, Taint]]) -> dict[str, Taint]:
    out: dict[str, Taint] = {}
    for s in states:
        for name, t in s.items():
            out[name] = _union(out[name], t) if name in out else dict(t)
    return out


@dataclass(frozen=True)
class Step:
    file: str
    line: int


@dataclass(frozen=True)
class TaintFinding:
    cls: str
    cwe: str
    sink_file: str
    sink_line: int
    source_file: str
    source_line: int
    path: tuple[Step, ...]   # call hops from the source's function to the sink's function
    detail: str = ""         # extra facts about the sink (for ReDoS: which pattern, and where it is defined)
    via: str = ""            # an object property that carried the value from one method to another, and where it was set


@dataclass(frozen=True)
class _Hit:
    cls: str
    file: str
    line: int
    origin: tuple
    path: tuple[Step, ...]
    detail: str = ""


@dataclass
class _Summary:
    returns: Taint
    hits: list[_Hit]


# --------------------------------------------------------------------------- index
def _text(node, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


@dataclass
class _Module:
    rel: str
    src: bytes
    root: Any   # tree-sitter nodes: the grammar ships without type stubs
    imports: dict[str, tuple[str, str | None]] = field(default_factory=dict)   # name -> (dotted, relative base)
    functions: dict[str, Any] = field(default_factory=dict)                    # "f" or "Class.m" -> node
    classes: dict[str, str] = field(default_factory=dict)                      # "Class.m" -> "Class"
    regexes: dict[str, tuple[str, int]] = field(default_factory=dict)          # module-level NAME = re.compile("lit") -> (pattern, line)


def _parse_imports(mod: _Module) -> None:
    src = mod.src
    for node in mod.root.named_children:
        if node.type == "import_statement":
            for c in node.named_children:
                if c.type == "dotted_name":
                    dotted = _text(c, src)
                    mod.imports[dotted.split(".")[0]] = (dotted.split(".")[0], None)
                elif c.type == "aliased_import":
                    mod.imports[_text(c.child_by_field_name("alias"), src)] = (
                        _text(c.child_by_field_name("name"), src), None)
        elif node.type == "import_from_statement":
            m = node.child_by_field_name("module_name")
            if m is None:
                continue
            base: str | None = None
            if m.type == "relative_import":
                prefix = next((c for c in m.children if c.type == "import_prefix"), None)
                dots = len(_text(prefix, src)) if prefix is not None else 1
                base = posixpath.dirname(mod.rel)
                for _ in range(dots - 1):
                    base = posixpath.dirname(base)
                name_node = next((c for c in m.named_children if c.type == "dotted_name"), None)
                module = _text(name_node, src) if name_node is not None else ""
            else:
                module = _text(m, src)
            for c in node.children_by_field_name("name"):
                if c.type == "aliased_import":
                    name, alias = _text(c.child_by_field_name("name"), src), _text(c.child_by_field_name("alias"), src)
                else:
                    name = alias = _text(c, src)
                mod.imports[alias] = (f"{module}.{name}" if module else name, base)


def _index_functions(mod: _Module) -> None:
    def unwrap(n):
        return n.child_by_field_name("definition") if n.type == "decorated_definition" else n

    for node in mod.root.named_children:
        node = unwrap(node)
        if node is None:
            continue
        if node.type == "function_definition":
            mod.functions[_text(node.child_by_field_name("name"), mod.src)] = node
        elif node.type == "class_definition":
            cls = _text(node.child_by_field_name("name"), mod.src)
            for m in node.child_by_field_name("body").named_children:
                m = unwrap(m)
                if m is not None and m.type == "function_definition":
                    key = f"{cls}.{_text(m.child_by_field_name('name'), mod.src)}"
                    mod.functions[key] = m
                    mod.classes[key] = cls


def _string_literal(node, src: bytes) -> str | None:
    """The value of a plain string literal node (no f-string, no concatenation, not bytes), else None."""
    if node is None or node.type != "string" or any(c.type == "interpolation" for c in node.named_children):
        return None
    try:
        value = ast.literal_eval(_text(node, src))
    except (ValueError, SyntaxError):
        return None
    return value if isinstance(value, str) else None


def _compile_literal(mod: _Module, call, src: bytes) -> str | None:
    """The pattern of ``re.compile("literal" [, flags])``, or None (not that call, not a literal, or re.VERBOSE)."""
    fn = call.child_by_field_name("function")
    args = call.child_by_field_name("arguments")
    if fn is None or fn.type != "attribute" or args is None:
        return None
    obj, attr = fn.child_by_field_name("object"), fn.child_by_field_name("attribute")
    if obj is None or attr is None or obj.type != "identifier" or _text(attr, src) != "compile":
        return None
    dotted, base = mod.imports.get(_text(obj, src), (_text(obj, src), None))
    if dotted != "re" or base is not None:
        return None
    parts = [a for a in args.named_children]
    if not parts:
        return None
    flags = [_text(a, src) for a in parts[1:]]
    if any(verbose_flags(f) for f in flags):
        return None
    return _string_literal(parts[0], src)


def _index_regexes(mod: _Module) -> None:
    """Module-level ``NAME = re.compile("literal")``: remembered so ``NAME.match(x)`` can be checked anywhere."""
    for node in mod.root.named_children:
        if node.type != "expression_statement" or not node.named_children:
            continue
        a = node.named_children[0]
        if a.type != "assignment":
            continue
        left, right = a.child_by_field_name("left"), a.child_by_field_name("right")
        if left is None or right is None or left.type != "identifier" or right.type != "call":
            continue
        pattern = _compile_literal(mod, right, mod.src)
        if pattern is not None:
            mod.regexes[_text(left, mod.src)] = (pattern, right.start_point[0] + 1)


def _params(fn, src: bytes) -> list[str | None]:
    """Parameter names in order; None marks *args, **kwargs and separators (positional mapping stops there)."""
    out: list[str | None] = []
    for c in fn.child_by_field_name("parameters").named_children:
        if c.type == "identifier":
            out.append(_text(c, src))
        elif c.type in ("default_parameter", "typed_default_parameter"):
            out.append(_text(c.child_by_field_name("name"), src))
        elif c.type == "typed_parameter":
            ident = next((x for x in c.named_children if x.type == "identifier"), None)
            out.append(_text(ident, src) if ident is not None else None)
        else:
            out.append(None)
    return out


def _production_files(root: Path, exclude_dirs: Iterable[str] = ()) -> list[Path]:
    skip = _SKIP_DIRS | {d.lower() for d in exclude_dirs}
    out = []
    for p in sorted(root.rglob("*.py")):
        if not p.is_file():
            continue
        parts = {x.lower() for x in p.relative_to(root).parts[:-1]}
        if parts & skip or is_non_production(p, root):
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        out.append(p)
    return out


# --------------------------------------------------------------------------- the analysis
class _Repo:
    def __init__(self, root: Path, max_depth: int, exclude_dirs: Iterable[str] = (), deadline: float | None = None):
        from tree_sitter import Parser  # noqa: PLC0415

        grammar = _load_grammar("Python")
        if grammar is None:
            raise RuntimeError("tree-sitter grammar for Python is not available")
        parser = Parser(grammar)
        self.max_depth = max_depth
        self.deadline = deadline
        self.modules: dict[str, _Module] = {}
        for p in _production_files(root, exclude_dirs):
            self.check_budget()
            text = p.read_text(encoding="utf-8", errors="replace")
            if looks_minified(text):
                continue
            src = text.encode("utf-8")
            mod = _Module(rel=p.relative_to(root).as_posix(), src=src, root=parser.parse(src).root_node)
            _parse_imports(mod)
            _index_functions(mod)
            _index_regexes(mod)
            self.modules[mod.rel] = mod
        self._summaries: dict[tuple[str, str], _Summary] = {}
        self._in_progress: set[tuple[str, str]] = set()

    def module_file(self, segs: list[str], base: str | None) -> _Module | None:
        """The one repository module for a dotted name (relative to *base* when given), else None."""
        if base is not None:
            stem = posixpath.normpath(posixpath.join(base, *segs)) if segs else base
            for cand in (stem + ".py", posixpath.join(stem, "__init__.py")):
                if cand in self.modules:
                    return self.modules[cand]
            return None
        tail = "/".join(segs)
        hits = [m for rel, m in self.modules.items()
                for cand in (tail + ".py", tail + "/__init__.py") if rel == cand or rel.endswith("/" + cand)]
        return hits[0] if len(hits) == 1 else None

    def check_budget(self) -> None:
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise BudgetExceeded("cross-file taint analysis ran out of time")

    def summary(self, mod: _Module, key: str) -> _Summary | None:
        k = (mod.rel, key)
        if k in self._summaries:
            return self._summaries[k]
        if k in self._in_progress:
            return None
        self.check_budget()
        self._in_progress.add(k)
        if key == "<module>":
            a = _Analyser(self, mod, None, [])
            for node in mod.root.named_children:
                if node.type not in ("function_definition", "class_definition", "decorated_definition"):
                    a.stmt(node)
        else:
            fn = mod.functions[key]
            a = _Analyser(self, mod, mod.classes.get(key), _params(fn, mod.src))
            a.block(fn.child_by_field_name("body"))
        self._in_progress.discard(k)
        s = _Summary(returns=a.returns, hits=a.hits)
        self._summaries[k] = s
        return s


class _Analyser:
    def __init__(self, repo: _Repo, mod: _Module, cls: str | None, params: list[str | None]):
        self.repo, self.mod, self.cls, self.params = repo, mod, cls, params
        self.state: dict[str, Taint] = {p: {("P", i): frozenset()} for i, p in enumerate(params) if p}
        self.returns: Taint = {}
        self.hits: list[_Hit] = []
        self.local_regexes: dict[str, tuple[str, int]] = {}   # NAME = re.compile("literal") inside this function

    # ---- helpers
    def t(self, node) -> str:
        return _text(node, self.mod.src)

    def line(self, node) -> int:
        return node.start_point[0] + 1

    def dotted(self, node) -> list[str] | None:
        if node.type == "identifier":
            return [self.t(node)]
        if node.type == "attribute":
            head = self.dotted(node.child_by_field_name("object"))
            return head + [self.t(node.child_by_field_name("attribute"))] if head else None
        return None

    def is_request(self, name: str) -> bool:
        return name == "request" or self.mod.imports.get(name, ("", None))[0].endswith(".request")

    def qualify(self, segs: list[str]) -> str | None:
        """Qualified name of an external callee (``requests.get``), or None for a method on a local object."""
        first = segs[0]
        if first in self.state or (first == "self" and self.cls):
            return None
        if first in self.mod.imports:
            dotted, base = self.mod.imports[first]
            if base is not None:
                return None
            return ".".join([dotted, *segs[1:]])
        return ".".join(segs)

    # ---- statements
    def block(self, node) -> None:
        if node is not None:
            for c in node.named_children:
                self.stmt(c)

    def stmt(self, n) -> None:
        t = n.type
        if t == "expression_statement":
            for c in n.named_children:
                self.simple(c)
        elif t == "return_statement":
            for c in n.named_children:
                self.returns = _union(self.returns, self.expr(c))
        elif t == "if_statement":
            self.expr(n.child_by_field_name("condition"))
            before = {k: dict(v) for k, v in self.state.items()}
            self.block(n.child_by_field_name("consequence"))
            branches = [self.state]
            has_else = False
            for alt in n.children_by_field_name("alternative"):
                self.state = {k: dict(v) for k, v in before.items()}
                if alt.type == "elif_clause":
                    self.expr(alt.child_by_field_name("condition"))
                    self.block(alt.child_by_field_name("consequence"))
                else:
                    has_else = True
                    self.block(alt.child_by_field_name("body"))
                branches.append(self.state)
            if not has_else:
                branches.append(before)
            self.state = _join_states(branches)
        elif t in ("for_statement", "while_statement"):
            before = {k: dict(v) for k, v in self.state.items()}
            if t == "for_statement":
                self.assign(n.child_by_field_name("left"), self.expr(n.child_by_field_name("right")))
            else:
                self.expr(n.child_by_field_name("condition"))
            for _ in range(2):                         # twice, so a value set late in the body reaches the top
                self.block(n.child_by_field_name("body"))
            self.state = _join_states([before, self.state])
            for c in n.named_children:
                if c.type == "else_clause":
                    self.block(c.child_by_field_name("body"))
        elif t == "try_statement":
            before = {k: dict(v) for k, v in self.state.items()}
            self.block(n.child_by_field_name("body"))
            self.state = _join_states([before, self.state])
            for c in n.named_children:
                if c.type in ("except_clause", "except_group_clause", "else_clause", "finally_clause"):
                    for b in c.named_children:
                        if b.type == "block":
                            self.block(b)
        elif t == "with_statement":
            for item in (x for c in n.named_children if c.type == "with_clause" for x in c.named_children):
                value = item.child_by_field_name("value")
                if value is not None and value.type == "as_pattern":
                    target = value.child_by_field_name("alias")
                    src = value.named_children[0] if value.named_children else None
                    tv = self.expr(src) if src is not None else {}
                    if target is not None:
                        self.assign(target.named_children[0] if target.named_children else target, tv)
                elif value is not None:
                    self.expr(value)
            self.block(n.child_by_field_name("body"))
        elif t in ("function_definition", "class_definition", "decorated_definition"):
            return                                     # nested definitions are not followed
        elif t == "block":
            self.block(n)
        else:
            for c in n.named_children:
                if c.type == "block":
                    self.block(c)
                else:
                    self.expr(c)

    def simple(self, n) -> None:
        if n.type == "assignment":
            right = n.child_by_field_name("right")
            left = n.child_by_field_name("left")
            if left is not None and left.type == "identifier" and right is not None and right.type == "call":
                pattern = _compile_literal(self.mod, right, self.mod.src)
                if pattern is not None:
                    self.local_regexes[self.t(left)] = (pattern, self.line(right))
            self.assign(left, self.expr(right) if right is not None else {})
        elif n.type == "augmented_assignment":
            left = n.child_by_field_name("left")
            self.assign(left, _union(self.expr(left), self.expr(n.child_by_field_name("right"))))
        else:
            self.expr(n)

    def assign(self, target, taint: Taint) -> None:
        if target is None:
            return
        if target.type == "identifier":
            self.state[self.t(target)] = dict(taint)
        elif target.type == "attribute":
            self.state[self.t(target)] = dict(taint)
        elif target.type == "subscript":
            base = target.child_by_field_name("value")
            key = self.t(base)
            self.state[key] = _union(self.state.get(key, {}), taint)
        elif target.type in ("pattern_list", "tuple_pattern", "list_pattern", "expression_list", "tuple", "list"):
            for c in target.named_children:
                self.assign(c, taint)
        elif target.type == "list_splat_pattern" and target.named_children:
            self.assign(target.named_children[0], taint)

    # ---- expressions
    def expr(self, n) -> Taint:
        if n is None or n.type in _BOOLEAN_NODES:
            if n is not None and n.type in ("comparison_operator", "not_operator"):
                for c in n.named_children:
                    self.expr(c)                       # still visit: a call inside may be a sink
            return {}
        t = n.type
        if t == "identifier":
            return dict(self.state.get(self.t(n), {}))
        if t == "attribute":
            segs = self.dotted(n)
            if segs and len(segs) >= 2 and self.is_request(segs[0]) and segs[1] in SOURCE_ATTRS:
                return {("SRC", self.mod.rel, self.line(n)): frozenset()}
            full = self.t(n)
            if full in self.state:
                return dict(self.state[full])
            return self.expr(n.child_by_field_name("object"))
        if t == "subscript":
            for c in n.children_by_field_name("subscript"):
                self.expr(c)
            return self.expr(n.child_by_field_name("value"))
        if t == "call":
            return self.call(n)
        if t == "named_expression":
            v = self.expr(n.child_by_field_name("value"))
            self.assign(n.child_by_field_name("name"), v)
            return v
        if t == "string":
            return _union(*(self.expr(c.named_children[0]) for c in n.named_children
                            if c.type == "interpolation" and c.named_children))
        return _union(*(self.expr(c) for c in n.named_children))

    def call(self, n) -> Taint:
        fn = n.child_by_field_name("function")
        args = n.child_by_field_name("arguments")
        pos, kw = [], {}
        if args is not None:
            if args.type == "generator_expression":
                pos.append(self.expr(args))
            else:
                for a in args.named_children:
                    if a.type == "keyword_argument":
                        kw[self.t(a.child_by_field_name("name"))] = (a.child_by_field_name("value"),
                                                                     self.expr(a.child_by_field_name("value")))
                    elif a.type in ("list_splat", "dictionary_splat"):
                        self.expr(a)
                    else:
                        pos.append(self.expr(a))
        kw_taint = {k: v[1] for k, v in kw.items()}
        segs = self.dotted(fn)
        receiver = fn.child_by_field_name("object") if fn.type == "attribute" else None

        if segs and len(segs) == 2 and self.is_request(segs[0]) and segs[1] in SOURCE_METHODS:
            return {("SRC", self.mod.rel, self.line(n)): frozenset()}
        qual = self.qualify(segs) if segs else None

        if qual in SANITIZERS:
            return _sanitize(_union(*pos, *kw_taint.values()), SANITIZERS[qual])
        self.redos_sink(n, qual, segs, pos, kw)
        sink = self.sink_args(qual, segs, receiver, pos, kw)
        if sink is not None:
            cls, tainted = sink
            if cls == SSRF:
                first = args.named_children[0] if args is not None and args.named_children else None
                url = kw["url"][0] if "url" in kw else first
                if _fixed_host(url, self.mod.src):
                    return {}                          # input only reaches the path or query
            for taint in tainted:
                self.record(cls, self.line(n), taint)
            return {}
        resolved = self.resolve(segs) if segs else None
        if resolved is not None:
            return self.apply(n, resolved, pos, kw_taint)
        if qual in PROPAGATORS:
            return _union(*pos, *kw_taint.values())
        if receiver is not None:
            rt = self.expr(receiver)
            method = segs[-1] if segs else self.t(fn.child_by_field_name("attribute"))
            if method in _STRING_BUILDERS:
                return _union(rt, *pos, *kw_taint.values())
            return rt
        return {}                                      # unknown callee: the path stops here

    def compiled_regex(self, segs: list[str]) -> tuple[str, str, int] | None:
        """(pattern, file, line) when *segs* is ``NAME.method`` / ``module.NAME.method`` on a literal compiled regex."""
        name = segs[0]
        if len(segs) == 2:
            if name in self.local_regexes:
                pattern, line = self.local_regexes[name]
                return pattern, self.mod.rel, line
            if name in self.state:
                return None                            # a parameter or reassigned variable: not the literal
            if name in self.mod.regexes:
                pattern, line = self.mod.regexes[name]
                return pattern, self.mod.rel, line
            if name in self.mod.imports:               # from patterns import EMAIL
                dotted, base = self.mod.imports[name]
                head, _, attr = dotted.rpartition(".")
                target = self.repo.module_file(head.split(".") if head else [], base) if head or base is not None else None
                if target is not None and attr in target.regexes:
                    pattern, line = target.regexes[attr]
                    return pattern, target.rel, line
        elif len(segs) == 3 and name in self.mod.imports and name not in self.state:   # import patterns; patterns.EMAIL
            dotted, base = self.mod.imports[name]
            target = self.repo.module_file(dotted.split("."), base) if dotted else None
            if target is not None and segs[1] in target.regexes:
                pattern, line = target.regexes[segs[1]]
                return pattern, target.rel, line
        return None

    def redos_sink(self, n, qual, segs, pos, kw) -> None:
        """Record a hit when a value is matched against a regex with an exponential literal pattern."""
        method = segs[-1] if segs else ""
        where = pattern = None
        subject: int | None = None
        if qual and qual.startswith("re.") and qual.count(".") == 1 and method in _RE_SUBJECT:
            args = n.child_by_field_name("arguments")
            first = args.named_children[0] if args is not None and args.named_children else None
            pattern = _string_literal(first, self.mod.src)
            if pattern is not None and any(a.type == "keyword_argument" and verbose_flags(self.t(a)) for a in args.named_children):
                return
            if pattern is not None and len(args.named_children) > 2 and verbose_flags(self.t(args.named_children[-1])) and method not in ("sub", "subn"):
                return
            where, subject = (self.mod.rel, self.line(n)), _RE_SUBJECT[method]
        elif segs and len(segs) in (2, 3) and method in _PATTERN_SUBJECT:
            found = self.compiled_regex(segs)
            if found is not None:
                pattern, where, subject = found[0], (found[1], found[2]), _PATTERN_SUBJECT[method]
        if pattern is None or where is None or subject is None:
            return
        risk = exponential_risk(pattern, method == "fullmatch")
        if risk is None:
            return
        tainted = [pos[subject]] if subject < len(pos) else []
        if "string" in kw:
            tainted.append(kw["string"][1])
        shown = pattern if len(pattern) <= 60 else pattern[:57] + "..."
        detail = f"The pattern `{shown}` (defined at {where[0]}:{where[1]}) backtracks exponentially [{risk.rule}]: {risk.detail}."
        for taint in tainted:
            self.record(REDOS, self.line(n), taint, detail=detail)

    def sink_args(self, qual, segs, receiver, pos, kw) -> tuple[str, list[Taint]] | None:
        def picked(indexes, names):
            out = [pos[i] for i in indexes if i < len(pos)]
            out += [kw[k][1] for k in names if k in kw]
            return out

        if qual in SINKS:
            cls, idx, names = SINKS[qual]
            return cls, picked(idx, names)
        if qual in SHELL_SINKS:
            shell = kw.get("shell")
            if shell is not None and shell[0] is not None and shell[0].type == "true":
                return CMD, picked((0,), ("args",))
            return None
        if segs and len(segs) >= 2 and segs[-1] in SQL_METHODS and receiver is not None:
            if qual is not None and qual.split(".")[0] in ("subprocess", "os", "shutil", "requests", "httpx"):
                return None
            self.expr(receiver)
            return SQL, picked((0,), SQL_KEYWORDS)
        return None

    def record(self, cls: str, line: int, taint: Taint, path: tuple[Step, ...] = (), detail: str = "") -> None:
        for origin, clean in taint.items():
            if cls not in clean:
                self.hits.append(_Hit(cls, self.mod.rel, line, origin, path, detail))

    def resolve(self, segs: list[str]) -> tuple[_Module, str, int] | None:
        """(module, function key, index of the first mapped parameter) of a repository callee, or None."""
        mod = self.mod
        if len(segs) == 1 and segs[0] not in mod.imports and segs[0] in mod.functions and segs[0] not in self.state:
            return mod, segs[0], 0
        if len(segs) == 2 and segs[0] == "self" and self.cls:
            key = f"{self.cls}.{segs[1]}"
            return (mod, key, 1) if key in mod.functions else None
        if segs[0] in mod.imports and segs[0] not in self.state:
            dotted, base = mod.imports[segs[0]]
            full = [*(dotted.split(".") if dotted else []), *segs[1:]]
            for k in range(len(full) - 1, 0, -1) if base is None else range(len(full) - 1, -1, -1):
                target = self.repo.module_file(full[:k], base)
                if target is None:
                    continue
                attr = full[k:]
                if len(attr) == 1 and attr[0] in target.functions:
                    return target, attr[0], 0
                return None
        return None

    def apply(self, n, resolved, pos: list[Taint], kw: dict[str, Taint]) -> Taint:
        target, key, offset = resolved
        summ = self.repo.summary(target, key)
        if summ is None:
            return {}                                  # recursion: treated as an unknown call
        params = _params(target.functions[key], target.src)
        by_index: dict[int, Taint] = {}
        for i, t in enumerate(pos):
            j = i + offset
            if j >= len(params) or params[j] is None:
                break
            by_index[j] = t
        for name, t in kw.items():
            if name in params:
                by_index[params.index(name)] = t

        def substitute(origin, clean) -> Taint:
            if origin[0] == "P":
                return _sanitize(by_index.get(origin[1], {}), clean)
            return {origin: clean}

        out: Taint = {}
        for origin, clean in summ.returns.items():
            out = _union(out, substitute(origin, clean))
        step = Step(self.mod.rel, self.line(n))
        for hit in summ.hits:
            if hit.origin[0] != "P":
                continue                               # a source inside the callee is reported there
            path = (step, *hit.path)
            if len(path) > self.repo.max_depth:
                continue
            for origin, clean in substitute(hit.origin, frozenset()).items():
                if hit.cls not in clean:
                    self.hits.append(_Hit(hit.cls, hit.file, hit.line, origin, path, hit.detail))
        return out


def analyse_repo(root: Path, *, max_depth: int = DEFAULT_MAX_DEPTH, exclude_dirs: Iterable[str] = (),
                 budget_s: float | None = None) -> list[TaintFinding]:
    """Every request-to-sink path in the repository's production Python code, deterministic order.

    Raises BudgetExceeded when *budget_s* seconds pass first: a partial result is never returned as if complete.
    """
    deadline = time.monotonic() + budget_s if budget_s is not None else None
    repo = _Repo(Path(root), max_depth, exclude_dirs, deadline)
    best: dict[tuple, TaintFinding] = {}
    for rel in sorted(repo.modules):
        mod = repo.modules[rel]
        for key in ["<module>", *sorted(mod.functions, key=lambda k: (mod.functions[k].start_point, k))]:
            summ = repo.summary(mod, key)
            for hit in summ.hits if summ else []:
                if hit.origin[0] != "SRC":
                    continue
                f = TaintFinding(hit.cls, CWE[hit.cls], hit.file, hit.line, hit.origin[1], hit.origin[2], hit.path, hit.detail)
                k = (f.cls, f.sink_file, f.sink_line, f.source_file, f.source_line)
                if k not in best or (len(f.path), f.path) < (len(best[k].path), best[k].path):
                    best[k] = f
    return sorted(best.values(), key=lambda f: (f.sink_file, f.sink_line, f.cls, f.source_file, f.source_line,
                                                 f.path))
