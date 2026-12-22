"""
Taint tracker for JavaScript / TypeScript (Express, Koa, Fastify, AWS Lambda style handlers).

A bounded, summary-based analysis on tree-sitter parse trees, the same idea as ``python_tracker``. Nothing
from the scanned repository is executed.

* Sources: ``req.body/query/params/headers/cookies/url``, ``ctx.query/params/request.body``,
  ``event.body/queryStringParameters/pathParameters``, ``req.get()/req.header()/req.param()``.
* Sinks: OS command (``child_process.exec``), SQL text (``db.query``/``knex.raw``/``$queryRawUnsafe``),
  file paths (``fs.*``, ``res.sendFile``), outgoing requests (``axios``/``fetch``/``got``, only when the value
  controls the start of the URL) and code (``eval``, ``new Function``, ``vm.run*``).
* Within a file, a call to a function defined in that file applies that function's summary (which parameters
  reach a sink, which reach the return value), so ``handler -> helper -> exec`` is found. Relative imports are
  followed into other files. npm packages are known by name only (``_PACKAGE_PASS``, ``_PACKAGE_SINKS``); any
  other unresolved call stops the path (precision over recall).
* XSS means a string sent as an HTML response (``res.send``); browser-side DOM XSS is not covered.
* Sanitizers are per class: ``parseInt``/``Number`` clear everything, ``path.basename`` clears path
  traversal, ``shell-quote``/``shellescape`` clear commands, ``mysql.escape`` clears SQL.
* Tagged templates (``prisma.$queryRaw`\\`...${x}\\```) are parameterised by the driver and never a sink.

A guard that rejects and leaves clears the value it checked, from that point on and only for the classes the check
rules out: an allow-list (``if (!ALLOWED.includes(x)) return``), a strict anchored pattern defined in the same file,
``!built.startsWith(base)`` on a ``path.join``/``path.resolve`` result, and helpers named like ``isPathInside``.
Anything weaker (raw ``startsWith``, unanchored or imported patterns, other helpers) does not clear it.
"""
from __future__ import annotations

import logging
import posixpath
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scanner.intelligence.context import is_non_production
from scanner.static_analysis.minified import looks_minified
from scanner.static_analysis.optimization_js import JS_EXTENSIONS, _load_language
from scanner.taint.python_tracker import CMD, CWE, PATH, SQL, SSRF, BudgetExceeded, Step, TaintFinding

log = logging.getLogger(__name__)

CODE = "code_injection"
CWE.setdefault(CODE, "CWE-94")
XSS = "xss"
CWE.setdefault(XSS, "CWE-79")
_MAX_FILE_BYTES = 1_000_000
_SKIP_DIRS = frozenset({".git", "node_modules", "vendor", "dist", "build", "coverage", ".next", "out", "bower_components",
                        "third_party", "thirdparty", "public", "static"})
_ALL = frozenset({SQL, CMD, PATH, SSRF, CODE, XSS})

_FUNCTIONS = {"function_declaration", "function_expression", "function", "arrow_function", "method_definition",
              "generator_function", "generator_function_declaration"}
_SOURCE_RE = re.compile(
    r"^(?:(?:req|request)\.(?:body|query|params|headers|cookies|signedCookies|files|url|originalUrl|path|hostname|rawBody)\b"
    r"|ctx\.(?:query|params|headers|cookies|path|url|querystring)\b"
    r"|ctx\.request\.(?:body|query|headers|url|path)\b"
    r"|event\.(?:body|queryStringParameters|pathParameters|headers|multiValueQueryStringParameters|rawQueryString|rawPath)\b)"
)
_SOURCE_CALLS = {"req.get", "req.header", "req.param", "request.get", "request.header", "request.param"}
_STRING_METHODS = {"trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "replace", "replaceAll", "slice", "substring",
                   "substr", "concat", "split", "join", "padStart", "padEnd", "toString", "normalize", "repeat", "at", "charAt"}
_PROPAGATING_CALLS = {"String", "decodeURIComponent", "decodeURI", "encodeURI", "unescape", "JSON.parse",
                      "JSON.stringify", "Buffer.from", "util.format", "path.join", "path.resolve", "path.normalize",
                      "path.relative", "path.posix.join", "path.win32.join", "Object.assign", "Array.from", "url.resolve",
                      "String.raw", "Object.values", "Object.keys", "Object.entries", "structuredClone"}
_SANITIZERS: dict[str, frozenset[str]] = {
    **{n: _ALL for n in ("parseInt", "parseFloat", "Number", "Boolean", "isNaN", "isFinite", "Math.floor", "Math.round",
                         "Math.abs", "Math.max", "Math.min", "Number.parseInt", "Number.parseFloat", "Number.isInteger")},
    "path.basename": frozenset({PATH}),
    "basename": frozenset({PATH}),
    "sanitize-filename": frozenset({PATH}),
    "sanitizeFilename": frozenset({PATH}),
    "shellescape": frozenset({CMD}),
    "shellQuote": frozenset({CMD}),
    "shell-quote.quote": frozenset({CMD}),
    "quote": frozenset({CMD}),
    "escapeShell": frozenset({CMD}),
    "escape": frozenset({SQL, XSS}),
    **{n: frozenset({XSS}) for n in (
        "encodeURIComponent", "escapeHtml", "escapeHTML", "htmlEscape", "escape-html", "he.escape", "he.encode", "_.escape",
        "lodash.escape", "validator.escape", "sanitizeHtml", "sanitize-html", "DOMPurify.sanitize", "dompurify.sanitize",
        "isomorphic-dompurify.sanitize", "xss", "filterXSS", "xss.filterXSS")},
    "escapeId": frozenset({SQL}),
    "mysql.escape": frozenset({SQL}),
    "mysql.escapeId": frozenset({SQL}),
    "connection.escape": frozenset({SQL}),
    "pool.escape": frozenset({SQL}),
    "SqlString.escape": frozenset({SQL}),
    "sqlstring.escape": frozenset({SQL}),
}
_CHILD_OWNERS = {"child_process", "cp", "childProcess", "shelljs", "shell", "sh"}
_SQL_OWNERS = {"db", "pool", "connection", "conn", "client", "knex", "sequelize", "sqlite", "database", "mysql", "pg", "con",
               "trx", "tx", "prisma", "mssql", "sql", "pgp", "oracledb", "dbConn", "dbClient", "connectionPool"}
_SQL_METHODS = {"query", "execute", "raw", "all", "run", "exec", "prepare", "queryRaw", "executeRaw", "get", "each"}
_FS_OWNERS = {"fs", "fsp", "promises", "fsPromises", "fs.promises", "fse", "fsExtra", "fs-extra", "graceful-fs"}
_FS_ONE = {"readFile", "readFileSync", "createReadStream", "createWriteStream", "writeFile", "writeFileSync", "appendFile",
           "appendFileSync", "unlink", "unlinkSync", "readdir", "readdirSync", "rm", "rmSync", "rmdir", "rmdirSync", "stat",
           "statSync", "lstat", "access", "open", "openSync", "mkdir", "mkdirSync", "readJson", "readJsonSync", "outputFile",
           "remove", "emptyDir", "truncate", "chmod", "chown", "utimes", "readlink", "realpath", "opendir"}
_FS_TWO = {"rename", "renameSync", "copyFile", "copyFileSync", "cp", "cpSync", "move", "copy", "symlink", "link"}
_HTTP_OWNERS = {"axios", "got", "request", "needle", "superagent", "http", "https", "ky", "undici", "client", "api", "instance"}
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "request", "stream", "options"}
_HTTP_BARE = {"fetch", "axios", "got", "needle", "request", "ky", "superagent", "undici"}
_LODASH = {"get", "trim", "trimStart", "trimEnd", "toString", "toLower", "toUpper", "replace", "pick", "omit", "merge", "assign",
           "defaults", "cloneDeep", "clone", "join", "concat", "first", "head", "last", "values", "split", "truncate"}
# What common npm packages do with a value, by package name. Any other package call still stops the path.
_PACKAGE_PASS = {*(f"lodash.{m}" for m in _LODASH), *(f"_.{m}" for m in _LODASH), "qs.parse", "qs.stringify", "querystring.parse",
                 "querystring.stringify", "url.parse", "util.format", "path.join", "path.resolve", "path.normalize",
                 "marked", "marked.parse", "marked.marked"}
_PACKAGE_SINKS = {"node-serialize.unserialize": CODE, "ejs.render": CODE, "ejs.compile": CODE, "pug.render": CODE, "pug.compile": CODE,
                  "handlebars.compile": CODE, "nunjucks.renderString": CODE, "lodash.template": CODE, "_.template": CODE,
                  "child_process.exec": CMD, "child_process.execSync": CMD, "shelljs.exec": CMD, "execa.command": CMD,
                  "execa.commandSync": CMD, "execa.execaCommand": CMD, "axios": SSRF, "node-fetch": SSRF, "got": SSRF,
                  "needle": SSRF, "request": SSRF, "superagent": SSRF}
_SPAWN = {f"child_process.{m}" for m in ("spawn", "spawnSync", "execFile", "execFileSync")} | {"cross-spawn", "execa", "execa.execa"}
_INLINE_REQUIRE = re.compile(r"""require\(\s*['"](?:node:)?([^'"./][^'"]*)['"]\s*\)""")
_RESPONSE = re.compile(r"^(?:res|response)(?:\.(?:status|set|header|cookie|type|append)\([^;{}]*\))*$")
_NOT_HTML = re.compile(r"""(?:setHeader|set|type|header|contentType|writeHead)\([^;]*?(?:json|text/plain|['"](?:txt|text)['"]|javascript"""
                       r"""|csv|octet-stream|application/|image/)""", re.I)
_VM_METHODS = {"runInContext", "runInNewContext", "runInThisContext"}
_LOOP_CALLBACKS = {"forEach", "map", "filter", "some", "every", "find", "findIndex", "flatMap", "reduce"}


@dataclass(frozen=True)
class _Hit:
    cls: str
    line: int
    labels: frozenset
    path: tuple[tuple[str, int], ...]
    file: str


@dataclass
class _Fn:
    name: str
    key: str
    owner: Any
    node: Any
    params: list[str | None]
    ret: frozenset = frozenset()
    hits: list[_Hit] = field(default_factory=list)
    state: str = "new"          # new | running | done


def _iter_nodes(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def _t(node) -> str:
    return node.text.decode("utf-8", errors="replace") if node is not None else ""


_PATH_BUILDERS = frozenset({"path.join", "path.resolve", "path.normalize", "path.posix.join", "path.win32.join"})
_PATH_VALIDATOR = re.compile(r"^(?:isPathInside|isInside|isWithin\w*|is(?:Safe|Valid|Allowed)\w*(?:Path|File|Dir)\w*)$")
_URL_VALIDATOR = re.compile(r"^is(?:Safe|Valid|Allowed)\w*(?:Url|URL|Host|Origin)\w*$")
_NAMES = ("identifier", "member_expression")


def _leaves(node) -> bool:
    """True when the statement always leaves the function: ``throw`` / ``return``, or a block ending in one."""
    if node is None:
        return False
    if node.type == "statement_block":
        body = [c for c in node.named_children if c.type != "comment"]
        return bool(body) and _leaves(body[-1])
    return node.type in ("throw_statement", "return_statement")


def _unwrap(node):
    while node is not None and node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    return node


def _strict_pattern(regex: str) -> bool:
    """True for a fully anchored pattern that admits no dots in a set, quotes, spaces or shell characters."""
    m = re.match(r"^/\^(.*)\$/([a-z]*)$", regex, re.S)
    if m is None or "m" in m.group(2):
        return False
    body = m.group(1)
    sets = re.findall(r"\[(?:\\.|[^\]\\])*\]", body)
    if any(c.startswith("[^") or re.search(r"[.;&$`'\"<>|%\s]|\\[sSWD]", c) for c in sets):
        return False
    rest = re.sub(r"\[(?:\\.|[^\]\\])*\]", "", body).replace("\\.", "")
    if re.search(r"[.;&$`'\"<>%\s]|\\[sSWD$|]", rest):
        return False
    depth = 0
    for ch in rest:
        depth += (ch == "(") - (ch == ")")
        if ch == "|" and depth == 0:            # /^a|b$/ anchors only one end of each alternative
            return False
    return True


def _clean(taint: frozenset, classes: frozenset[str]) -> frozenset:
    """Taint after a sanitizer for *classes*: labels carry the classes still dangerous."""
    out = set()
    for lab in taint:
        left = lab[-1] - classes
        if left:
            out.add((*lab[:-1], left))
    return frozenset(out)


def _src(rel: str, line: int):
    return ("S", rel, line, _ALL)


class _FileAnalyser:
    def __init__(self, path: Path, rel: str, source: bytes, root, deadline: float | None) -> None:
        self.path = path
        self.rel = rel
        self.text = source.decode("utf-8", errors="replace")
        self.root = root
        self.deadline = deadline
        self.findings: list[TaintFinding] = []
        self.fns: dict[str, _Fn] = {}
        self._seen: set[tuple] = set()
        self.lead_env: dict[str, frozenset] = {}     # variable -> taint that controls the START of its string value
        self.repo: dict[str, _FileAnalyser] = {}
        self.exports: dict[str, _Fn] = {}
        self.imports: dict[str, tuple[str, str | None]] = {}   # local name -> (module file, export name; None = whole module)
        self.has_child = "child_process" in self.text or "shelljs" in self.text
        self.packages: dict[str, str] = {}      # local name -> npm/node package, or "package.member"
        # context while walking one function body
        self.built: dict[str, list[str]] = {}    # path-builder results -> values they are a plain copy of
        self.env: dict[str, frozenset] = {}
        self.hits: list[_Hit] = []
        self.ret: set = set()
        self.cur_fn: _Fn | None = None

    def _index_packages(self) -> None:
        """Local names bound to a package: ``const cp = require('child_process')``, ``import { exec as run } from ...``,
        ``const sh = promisify(run)``."""
        spec = r"""['"](?:node:)?([^'"./][^'"]*)['"]"""
        for m in re.finditer(rf"(?:const|let|var)\s+(\w+|\{{[^}}]*\}})\s*=\s*require\(\s*{spec}\s*\)(?:\.(\w+))?", self.text):
            self._bind_package(m.group(1), m.group(2) + (f".{m.group(3)}" if m.group(3) else ""))
        for m in re.finditer(rf"import\s+(?:\*\s+as\s+)?(\w+)?\s*,?\s*(\{{[^}}]*\}})?\s*from\s*{spec}", self.text):
            for names in (m.group(1), m.group(2)):
                if names:
                    self._bind_package(names, m.group(3))
        for m in re.finditer(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:util\.)?promisify\(\s*([\w.]+|require\([^)]*\)\.\w+)\s*\)", self.text):
            self.packages[m.group(1)] = self.canonical(m.group(2))

    def _bind_package(self, names: str, package: str) -> None:
        if not names.startswith("{"):
            self.packages[names] = package
            return
        for part in names.strip("{} \n").split(","):
            m = re.match(r"^\s*(\w+)\s*(?:(?::|\bas\b)\s*(\w+))?\s*$", part)
            if m:
                self.packages[m.group(2) or m.group(1)] = f"{package}.{m.group(1)}"

    def canonical(self, callee: str) -> str:
        """*callee* with its local alias replaced by the package it was imported from."""
        callee = _INLINE_REQUIRE.sub(r"\1", callee)
        root, dot, rest = callee.partition(".")
        return self.packages[root] + dot + rest if root in self.packages else callee

    # ----- indexing --------------------------------------------------------------------------
    def index(self) -> None:
        self._index_packages()
        for node in self.root.children:
            self._index_node(node)
        for node in self.root.children:
            self._index_exports(node)

    def _index_node(self, node) -> None:
        if node.type in ("function_declaration", "generator_function_declaration"):
            self._add_fn(_t(node.child_by_field_name("name")), node)
        elif node.type in ("lexical_declaration", "variable_declaration"):
            for d in node.children:
                if d.type == "variable_declarator":
                    val = d.child_by_field_name("value")
                    name = d.child_by_field_name("name")
                    if val is not None and val.type in ("arrow_function", "function_expression", "function") and name is not None \
                            and name.type == "identifier":
                        self._add_fn(_t(name), val)
        elif node.type in ("export_statement", "ambient_declaration"):
            for c in node.children:
                self._index_node(c)

    def _add_fn(self, name: str, node, export: str | None = None) -> _Fn | None:
        if not name:
            return None
        fn = self.fns.get(name)
        if fn is None or fn.node is not node:
            fn = _Fn(name, f"{self.rel}:{name}", self, node, self._params(node))
            self.fns[name] = fn
        if export:
            self.exports[export] = fn
        return fn

    # exports: `exports.f = ...`, `module.exports = {...}`, `export function f`, `export default f`
    def _index_exports(self, node) -> None:
        if node.type == "export_statement":
            default = any(c.type == "default" for c in node.children)
            for c in node.children:
                if c.type in ("function_declaration", "generator_function_declaration"):
                    name = _t(c.child_by_field_name("name"))
                    self._add_fn(name, c, "default" if default else name)
                elif c.type in ("lexical_declaration", "variable_declaration"):
                    for d in c.children:
                        if d.type == "variable_declarator":
                            val, nm = d.child_by_field_name("value"), d.child_by_field_name("name")
                            if val is not None and val.type in ("arrow_function", "function_expression", "function") and nm is not None:
                                self._add_fn(_t(nm), val, _t(nm))
                elif c.type == "identifier" and default and _t(c) in self.fns:
                    self.exports["default"] = self.fns[_t(c)]
                elif c.type == "export_clause":
                    for spec in c.children:
                        if spec.type == "export_specifier":
                            local = _t(spec.child_by_field_name("name"))
                            alias = spec.child_by_field_name("alias")
                            if local in self.fns:
                                self.exports[_t(alias) if alias is not None else local] = self.fns[local]
        elif node.type == "expression_statement":
            for c in node.children:
                if c.type != "assignment_expression":
                    continue
                left, right = c.child_by_field_name("left"), c.child_by_field_name("right")
                ltxt = re.sub(r"\s+", "", _t(left))
                m = re.fullmatch(r"(?:module\.)?exports\.(\w+)", ltxt)
                if m:
                    self._export_value(m.group(1), right)
                elif ltxt == "module.exports":
                    if right is not None and right.type == "object":
                        for pair in right.children:
                            if pair.type == "pair":
                                self._export_value(_t(pair.child_by_field_name("key")).strip("'\""), pair.child_by_field_name("value"))
                            elif pair.type == "shorthand_property_identifier" and _t(pair) in self.fns:
                                self.exports[_t(pair)] = self.fns[_t(pair)]
                            elif pair.type == "method_definition":
                                nm = _t(pair.child_by_field_name("name"))
                                self._add_fn(f"{nm}", pair, nm)
                    else:
                        self._export_value("default", right)

    def _export_value(self, name: str, value) -> None:
        if value is None:
            return
        if value.type in ("arrow_function", "function_expression", "function"):
            self._add_fn(f"<export {name}>", value, name)
        elif value.type == "identifier" and _t(value) in self.fns:
            self.exports[name] = self.fns[_t(value)]

    # imports: require('./x') and ES import, relative paths only
    def _index_imports(self) -> None:
        for node in _iter_nodes(self.root):
            if node.type == "import_statement":
                src = node.child_by_field_name("source")
                mod = self._module_file(_t(src).strip("'\"")) if src is not None else None
                if mod is None:
                    continue
                for c in _iter_nodes(node):
                    if c.type == "import_clause":
                        for part in c.children:
                            if part.type == "identifier":
                                self.imports[_t(part)] = (mod, "default")
                            elif part.type == "namespace_import":
                                ids = [x for x in part.children if x.type == "identifier"]
                                if ids:
                                    self.imports[_t(ids[0])] = (mod, None)
                            elif part.type == "named_imports":
                                for spec in part.children:
                                    if spec.type == "import_specifier":
                                        name = _t(spec.child_by_field_name("name"))
                                        alias = spec.child_by_field_name("alias")
                                        self.imports[_t(alias) if alias is not None else name] = (mod, name)
            elif node.type == "variable_declarator":
                val, target = node.child_by_field_name("value"), node.child_by_field_name("name")
                member = None
                if val is not None and val.type == "member_expression":      # require('./x').f
                    member, val = _t(val.child_by_field_name("property")), val.child_by_field_name("object")
                if val is None or val.type != "call_expression" or _t(val.child_by_field_name("function")) != "require":
                    continue
                args = self.args_of(val)
                if not args or args[0].type != "string":
                    continue
                mod = self._module_file(_t(args[0]).strip("'\""))
                if mod is None or target is None:
                    continue
                if target.type == "identifier":
                    self.imports[_t(target)] = (mod, member) if member else (mod, None)
                elif target.type == "object_pattern":
                    for c in target.children:
                        if c.type == "shorthand_property_identifier_pattern":
                            self.imports[_t(c)] = (mod, _t(c))
                        elif c.type == "pair_pattern":
                            key, value = c.child_by_field_name("key"), c.child_by_field_name("value")
                            if value is not None and value.type == "identifier":
                                self.imports[_t(value)] = (mod, _t(key))

    def _module_file(self, spec: str) -> str | None:
        if not spec.startswith("."):
            return None
        base = posixpath.normpath(posixpath.join(posixpath.dirname(self.rel), spec))
        for cand in (base, *(base + e for e in sorted(JS_EXTENSIONS)), *(f"{base}/index{e}" for e in sorted(JS_EXTENSIONS))):
            if cand in self.repo:
                return cand
        return None

    def resolve(self, owner: str, name: str) -> _Fn | None:
        """The repository function a call refers to: a local function, or one imported from another file."""
        if not owner:
            if name in self.fns:
                return self.fns[name]
            imp = self.imports.get(name)
            if imp is None:
                return None
            mod, export = imp
            target = self.repo.get(mod)
            return target.exports.get(export or "default") if target is not None and export != "" else None
        imp = self.imports.get(owner)
        if imp is not None and imp[1] in (None, "default"):
            target = self.repo.get(imp[0])
            if target is not None:
                return target.exports.get(name)
        return None

    @staticmethod
    def _params(fn) -> list[str | None]:
        params = fn.child_by_field_name("parameters")
        if params is None:
            single = fn.child_by_field_name("parameter")
            return [_t(single)] if single is not None else []
        out: list[str | None] = []
        for c in params.children:
            if not c.is_named or c.type == "comment":
                continue
            if c.type == "identifier":
                out.append(_t(c))
            elif c.type in ("required_parameter", "optional_parameter"):
                pat = c.child_by_field_name("pattern")
                out.append(_t(pat) if pat is not None and pat.type == "identifier" else None)
            elif c.type == "assignment_pattern":
                left = c.child_by_field_name("left")
                out.append(_t(left) if left is not None and left.type == "identifier" else None)
            else:
                out.append(None)
        return out

    # ----- driver ----------------------------------------------------------------------------
    def run(self) -> list[TaintFinding]:
        for fn in list(self.fns.values()):
            self.summary(fn)
        self._begin(None)
        for node in self.root.children:
            if node.type in ("function_declaration", "generator_function_declaration", "class_declaration"):
                if node.type == "class_declaration":
                    self._walk_class(node)
                continue
            if node.type in ("lexical_declaration", "variable_declaration") and self._declares_indexed(node):
                continue
            self.stmt(node)
        return self.findings

    def _declares_indexed(self, node) -> bool:
        return any(d.type == "variable_declarator" and _t(d.child_by_field_name("name")) in self.fns
                   and d.child_by_field_name("value") is not None
                   and d.child_by_field_name("value").type in ("arrow_function", "function_expression", "function")
                   for d in node.children)

    def _walk_class(self, cls) -> None:
        body = cls.child_by_field_name("body")
        for m in (body.children if body is not None else []):
            if m.type == "method_definition":
                self._begin(None)
                self._bind_params(m, source_named=True)
                self.stmt(m.child_by_field_name("body"))

    def _begin(self, fn: _Fn | None) -> None:
        self.env = {}
        self.lead_env = {}
        self.hits = []
        self.ret = set()
        self.built = {}
        self.cur_fn = fn

    def summary(self, fn: _Fn) -> _Fn:
        if fn.state != "new":
            return fn
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise BudgetExceeded("js taint budget")
        fn.state = "running"
        saved = (self.env, self.hits, self.ret, self.cur_fn, self.lead_env, self.built)
        self._begin(fn)
        for i, p in enumerate(fn.params):
            if p:
                self.env[p] = frozenset({("P", fn.key, i, _ALL)})
        body = fn.node.child_by_field_name("body")
        if body is not None:
            if body.type == "statement_block":
                self.stmt(body)
            else:                                # arrow function with an expression body
                self.ret |= self.expr(body)
        fn.ret = frozenset(self.ret)
        fn.hits = list(self.hits)
        fn.state = "done"
        self.env, self.hits, self.ret, self.cur_fn, self.lead_env, self.built = saved
        return fn

    def _bind_params(self, fn_node, source_named: bool = False) -> None:
        for p in self._params(fn_node):
            if p:
                self.env.setdefault(p, frozenset())

    # ----- recording -------------------------------------------------------------------------
    def record(self, cls: str, line: int, taint: frozenset, path: tuple[tuple[str, int], ...] = (),
               sink_file: str | None = None) -> None:
        sink_file = sink_file or self.rel
        live = frozenset(lab for lab in taint if cls in lab[-1])
        if not live:
            return
        for lab in live:
            if lab[0] == "S":
                key = (cls, sink_file, line, lab[1], lab[2])
                if key in self._seen:
                    continue
                self._seen.add(key)
                self.findings.append(TaintFinding(
                    cls=cls, cwe=CWE[cls], sink_file=sink_file, sink_line=line, source_file=lab[1], source_line=lab[2],
                    path=tuple(Step(f, ln) for f, ln in path)))
        params = frozenset(lab for lab in live if lab[0] == "P")
        if params:
            self.hits.append(_Hit(cls, line, params, path, sink_file))

    # ----- statements ------------------------------------------------------------------------
    def stmt(self, node) -> None:
        if node is None:
            return
        t = node.type
        if t == "if_statement":
            self.expr(node.child_by_field_name("condition"))
            before = dict(self.env)
            self.stmt(node.child_by_field_name("consequence"))
            after_then = self.env
            self.env = dict(before)
            alt = node.child_by_field_name("alternative")
            if alt is not None:
                self.stmt(alt)
            self.env = self._merge(after_then, self.env)
            if alt is None and _leaves(node.child_by_field_name("consequence")):
                for name, classes in self._passed_checks(node.child_by_field_name("condition")):
                    self._validate(name, classes)
        elif t in ("for_statement", "while_statement", "do_statement", "for_in_statement"):
            self._loop(node)
        elif t == "try_statement":
            before = dict(self.env)
            for child in node.children:
                if child.type == "catch_clause":
                    after_try = self.env
                    self.env = self._merge(before, after_try)      # the block may have stopped anywhere
                    self.stmt(child)
                    self.env = after_try if _leaves(child.child_by_field_name("body")) else self._merge(after_try, self.env)
                elif child.type in ("statement_block", "finally_clause"):
                    self.stmt(child)
        elif t == "switch_statement":
            self.expr(node.child_by_field_name("value"))
            body = node.child_by_field_name("body")
            before = dict(self.env)
            merged = dict(before)
            for case in (body.children if body is not None else []):
                self.env = dict(before)
                for c in case.children:
                    if c.is_named and c.type != "comment":
                        self.stmt(c)
                merged = self._merge(merged, self.env)
            self.env = merged
        elif t in ("lexical_declaration", "variable_declaration"):
            for d in node.children:
                if d.type == "variable_declarator":
                    val = d.child_by_field_name("value")
                    taint = self.expr(val)
                    self.assign(d.child_by_field_name("name"), taint)
                    self._set_lead(d.child_by_field_name("name"), val, taint)
                    self._note_derivation(d.child_by_field_name("name"), val)
        elif t == "return_statement":
            for c in node.children:
                if c.is_named:
                    self.ret |= self.expr(c)
        elif t == "expression_statement":
            for c in node.children:
                if c.is_named:
                    self.expr(c)
        elif t in ("statement_block", "catch_clause", "finally_clause", "else_clause", "labeled_statement",
                   "export_statement", "program", "switch_case", "switch_default", "with_statement"):
            for c in node.children:
                if c.is_named and c.type not in ("comment", "identifier", "formal_parameters"):
                    self.stmt(c)
        elif t in _FUNCTIONS or t in ("function_declaration", "class_declaration"):
            return                      # nested declarations: handled when called / skipped
        else:
            self.expr(node)

    def _note_derivation(self, name_node, value) -> None:
        """``const p = path.join(base, x)``: remember that ``p`` is built from ``x`` (path builders only)."""
        if name_node is None or name_node.type != "identifier" or value is None:
            return
        while value.type in ("await_expression", "parenthesized_expression") and value.named_children:
            value = value.named_children[0]
        if value.type != "call_expression" or _t(value.child_by_field_name("function")) not in _PATH_BUILDERS:
            return
        args = value.child_by_field_name("arguments")
        named = [a for a in (args.named_children if args is not None else []) if a.type != "comment"]
        # Only a one-argument resolve/normalize is the same path as its input; a join says nothing about its parts.
        same = len(named) == 1 and named[0].type in _NAMES
        self.built[_t(name_node)] = [_t(named[0])] if same else []

    def _passed_checks(self, cond) -> list[tuple[str, frozenset[str]]]:
        """(expression, classes ruled out) that must hold once a branch taken on *cond* has left the function."""
        cond = _unwrap(cond)
        if cond is None:
            return []
        if cond.type == "binary_expression":
            op = _t(cond.child_by_field_name("operator"))
            left, right = _unwrap(cond.child_by_field_name("left")), _unwrap(cond.child_by_field_name("right"))
            lc, rc = self._passed_checks(left), self._passed_checks(right)
            if op == "||":
                return lc + rc
            if op == "&&":      # `x && !ok(x)`, `x !== base && !ok(x)`: the other half must be about x itself
                return [c for c in lc if self._about(right, c[0])] + [c for c in rc if self._about(left, c[0])]
            return []
        if cond.type != "unary_expression" or _t(cond.child_by_field_name("operator")) != "!":
            return []
        call = _unwrap(cond.child_by_field_name("argument"))
        if call is None or call.type != "call_expression":
            return []
        fn, args = call.child_by_field_name("function"), call.child_by_field_name("arguments")
        named = [c for c in args.named_children if c.type != "comment"] if args is not None else []
        if fn is None or not named:
            return []
        recv = fn.child_by_field_name("object") if fn.type == "member_expression" else None
        method = _t(fn.child_by_field_name("property")) if recv is not None else _t(fn)
        names = [_t(a) for a in named if a.type in _NAMES]
        if _PATH_VALIDATOR.match(method):
            return [(n, frozenset({PATH})) for n in names]
        if _URL_VALIDATOR.match(method):
            return [(n, frozenset({SSRF})) for n in names]
        if recv is None:
            return []
        if method in ("includes", "has") and named[0].type in _NAMES:
            if recv.type in ("identifier", "member_expression", "array") and not self.expr(recv):
                return [(_t(named[0]), _ALL)]
        elif method == "test" and named[0].type in _NAMES:
            if _strict_pattern(_t(recv) if recv.type == "regex" else self._regex_named(_t(recv))):
                return [(_t(named[0]), _ALL - {SSRF})]
        elif method == "startsWith" and _t(recv) in self.built and _t(named[0]).strip("'\"`") not in ("", "/", "."):
            return [(_t(recv), frozenset({PATH}))]
        return []

    @staticmethod
    def _about(node, name: str) -> bool:
        if node is None:
            return False
        if node.type == "binary_expression" and _t(node.child_by_field_name("operator")) in ("!==", "!="):
            return name in (_t(node.child_by_field_name("left")), _t(node.child_by_field_name("right")))
        return _t(node) == name

    def _regex_named(self, name: str) -> str:
        """Source of a regex constant defined exactly once in this file, else ''."""
        found = re.findall(rf"\bconst\s+{re.escape(name)}\s*=\s*(/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n])+/[a-z]*)", self.text)
        return found[0] if len(found) == 1 else ""

    def _validate(self, name: str, classes: frozenset[str]) -> None:
        """Clear *classes* from *name* in the current flow state, and from the value it is a resolved copy of."""
        for n in (name, *self.built.get(name, [])):
            if "." in n:
                self.env[n] = _clean(self.env[n] if n in self.env else self._member_taint(n), classes)
            elif n in self.env:
                self.env[n] = _clean(self.env[n], classes)
            if n in self.lead_env:
                self.lead_env[n] = _clean(self.lead_env[n], classes)

    def _member_taint(self, text: str) -> frozenset:
        if _SOURCE_RE.match(text):
            return frozenset({_src(self.rel, 1 + self.text[:max(self.text.find(text), 0)].count("\n"))})
        return self.env.get(text.split(".")[0], frozenset())

    def _forget(self, name: str) -> None:
        """*name* gets a new value: what was known about it, its members and copies of it no longer holds."""
        for k in [k for k in self.env if k.startswith(name + ".")]:
            del self.env[k]
        for k in [k for k, v in self.built.items() if k == name or any(x == name or x.startswith(name + ".") for x in v)]:
            del self.built[k]

    def _loop(self, node) -> None:
        if node.type == "for_in_statement":
            right = self.expr(node.child_by_field_name("right"))
            self.assign(node.child_by_field_name("left"), right)
        before = dict(self.env)
        for c in node.children:
            if c.is_named and c.type not in ("comment",) and c is not node.child_by_field_name("left") \
                    and c is not node.child_by_field_name("right"):
                self.stmt(c)
        self.env = self._merge(before, self.env)

    @staticmethod
    def _merge(a: dict[str, frozenset], b: dict[str, frozenset]) -> dict[str, frozenset]:
        out = {k: v for k, v in a.items() if "." not in k or k in b}     # "req.query.x": checked on both paths
        for k, v in b.items():
            if "." not in k or k in a:
                out[k] = out.get(k, frozenset()) | v
        return out

    def _set_lead(self, target, value, taint: frozenset) -> None:
        """Remember what controls the start of a string built from a template or a ``+`` chain."""
        if target is None or target.type != "identifier" or value is None:
            return
        if value.type in ("template_string", "binary_expression", "parenthesized_expression"):
            self.lead_env[_t(target)] = self.lead(value)
        else:
            self.lead_env.pop(_t(target), None)

    def assign(self, target, taint: frozenset) -> None:
        if target is None:
            return
        t = target.type
        if t == "identifier":
            self._forget(_t(target))
            self.env[_t(target)] = taint
            self.lead_env.pop(_t(target), None)
        elif t in ("object_pattern", "array_pattern"):
            for c in target.children:
                if c.type in ("shorthand_property_identifier_pattern", "identifier"):
                    self.env[_t(c)] = taint
                elif c.type == "pair_pattern":
                    self.assign(c.child_by_field_name("value"), taint)
                elif c.type in ("object_pattern", "array_pattern", "rest_pattern", "assignment_pattern"):
                    self.assign(c.child_by_field_name("left") if c.type == "assignment_pattern" else c, taint)
                elif c.type == "object_assignment_pattern":
                    left = c.child_by_field_name("left")
                    if left is not None:
                        self.env[_t(left)] = taint
        elif t == "rest_pattern":
            for c in target.children:
                if c.type == "identifier":
                    self.env[_t(c)] = taint
        elif t in ("member_expression", "subscript_expression"):
            obj = target.child_by_field_name("object")
            self._forget(_t(target).split(".")[0].split("[")[0])
            if obj is not None and obj.type == "identifier" and taint:
                self.env[_t(obj)] = self.env.get(_t(obj), frozenset()) | taint

    # ----- expressions -----------------------------------------------------------------------
    def expr(self, node) -> frozenset:
        if node is None:
            return frozenset()
        t = node.type
        if t == "identifier":
            return self.env.get(_t(node), frozenset())
        if t in ("member_expression", "subscript_expression"):
            if t == "member_expression" and _t(node) in self.env:       # a member that passed a check
                return self.env[_t(node)]
            prop = node.child_by_field_name("property")
            if t == "member_expression" and _t(prop) == "length":
                return frozenset()
            if _SOURCE_RE.match(_t(node)):
                return frozenset({_src(self.rel, node.start_point[0] + 1)})
            inner = self.expr(node.child_by_field_name("object"))
            if t == "subscript_expression":
                self.expr(node.child_by_field_name("index"))
            return inner
        if t in ("string", "number", "true", "false", "null", "undefined", "regex", "this", "comment", "string_fragment",
                 "property_identifier", "shorthand_property_identifier"):
            return self.env.get(_t(node), frozenset()) if t == "shorthand_property_identifier" else frozenset()
        if t == "assignment_expression" or t == "augmented_assignment_expression":
            right = self.expr(node.child_by_field_name("right"))
            left = node.child_by_field_name("left")
            if t == "augmented_assignment_expression":
                right = right | self.expr(left)
            self.assign(left, right)
            if t == "assignment_expression":
                self._set_lead(left, node.child_by_field_name("right"), right)
            return right
        if t == "call_expression":
            return self.call(node)
        if t == "new_expression":
            return self.new(node)
        if t == "template_string":
            return self._union(c for c in node.children if c.type == "template_substitution")
        if t == "binary_expression":
            op = _t(node.child_by_field_name("operator"))
            left, right = self.expr(node.child_by_field_name("left")), self.expr(node.child_by_field_name("right"))
            return left | right if op in ("+", "||", "??", "&&") else frozenset()
        if t in ("unary_expression", "update_expression"):
            self.expr(node.child_by_field_name("argument"))
            return frozenset()
        if t in _FUNCTIONS:
            self.inline(node, frozenset())
            return frozenset()
        if t == "class" or t == "class_declaration":
            return frozenset()
        if t == "object":
            out: set = set()
            for c in node.children:
                if c.type == "pair":
                    out |= self.expr(c.child_by_field_name("value"))
                elif c.type in ("spread_element", "shorthand_property_identifier", "method_definition"):
                    out |= self.expr(c) if c.type != "method_definition" else frozenset()
            return frozenset(out)
        if t == "spread_element":
            return self._union(c for c in node.children if c.is_named)
        # parenthesized, await, ternary, array, as/non-null, sequence, arguments ...: union of the parts
        return self._union(c for c in node.children if c.is_named and c.type != "comment")

    def _union(self, nodes: Iterable) -> frozenset:
        out: set = set()
        for n in nodes:
            out |= self.expr(n)
        return frozenset(out)

    def inline(self, fn_node, param_taint: frozenset) -> None:
        """Walk a callback body in place (outer variables stay visible); its parameters start with *param_taint*."""
        saved_env, saved_ret, saved_built = dict(self.env), set(self.ret), dict(self.built)
        for p in self._params(fn_node):
            if p:
                self._forget(p)
                self.env[p] = param_taint
        body = fn_node.child_by_field_name("body")
        if body is not None:
            if body.type == "statement_block":
                self.stmt(body)
            else:
                self.expr(body)
        self.env = saved_env
        self.ret = saved_ret
        self.built = saved_built

    # ----- calls -----------------------------------------------------------------------------
    def args_of(self, node) -> list:
        args = node.child_by_field_name("arguments")
        if args is None or args.type != "arguments":
            return []
        return [c for c in args.children if c.is_named and c.type != "comment"]

    def call(self, node) -> frozenset:
        fn = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if arguments is not None and arguments.type == "template_string":      # tagged template: parameterised
            self.expr(arguments)
            return frozenset()
        line = node.start_point[0] + 1
        callee = _t(fn) if fn is not None and fn.type in ("identifier", "member_expression") else ""
        callee = re.sub(r"\s+", "", callee)
        name = callee.rsplit(".", 1)[-1]
        owner = callee.rsplit(".", 1)[0] if "." in callee else ""
        args = self.args_of(node)
        receiver = fn.child_by_field_name("object") if fn is not None and fn.type == "member_expression" else None
        # callbacks run inline; array callbacks see the element taint
        recv_taint = self.expr(receiver) if receiver is not None else frozenset()
        arg_taint: list[frozenset] = []
        for a in args:
            if a.type in _FUNCTIONS:
                self.inline(a, recv_taint if name in _LOOP_CALLBACKS else frozenset())
                arg_taint.append(frozenset())
            else:
                arg_taint.append(self.expr(a))
        if callee in _SOURCE_CALLS:
            return frozenset({_src(self.rel, line)})
        package_call = self.canonical(callee)
        san = _SANITIZERS.get(callee) or _SANITIZERS.get(package_call) or _SANITIZERS.get(name)
        if san is not None:
            return _clean(self._union_t(recv_taint, arg_taint), san)
        sink = self.sink(callee, name, owner, args, arg_taint, node) or self.package_sink(package_call, args, arg_taint)
        if sink:
            for cls, taint in sink:
                self.record(cls, line, taint)
            return frozenset()
        target = self.resolve(owner, name)
        if target is not None:
            return self.apply(target, arg_taint, line)
        if callee in _PROPAGATING_CALLS or package_call in _PACKAGE_PASS:
            return self._union_t(frozenset(), arg_taint)
        if receiver is not None and name in _STRING_METHODS:
            return recv_taint | self._union_t(frozenset(), arg_taint)
        if receiver is not None and name in ("then", "catch", "finally"):
            return recv_taint
        return frozenset()                      # unknown callee: the path stops here

    @staticmethod
    def _union_t(first: frozenset, rest: list[frozenset]) -> frozenset:
        out = set(first)
        for r in rest:
            out |= r
        return frozenset(out)

    def apply(self, fn: _Fn, arg_taint: list[frozenset], line: int) -> frozenset:
        fn.owner.summary(fn)
        if fn.state != "done":
            return frozenset()              # recursion: unknown call
        mapped: dict[int, frozenset] = {i: t for i, t in enumerate(arg_taint)}

        def subst(labels: Iterable, keep_source: bool) -> frozenset:
            out: set = set()
            for lab in labels:
                if lab[0] == "P" and lab[1] == fn.key:
                    for a in mapped.get(lab[2], frozenset()):
                        out.add((*a[:-1], a[-1] & lab[-1]))
                elif lab[0] == "S" and keep_source:
                    out.add(lab)
            return frozenset(x for x in out if x[-1])

        for hit in fn.hits:
            labels = subst(hit.labels, keep_source=False)
            if labels:
                for lab in labels:
                    if lab[0] == "S":
                        self.record(hit.cls, hit.line, frozenset({(*lab[:-1], lab[-1] & frozenset({hit.cls}))}),
                                    ((self.rel, line), *hit.path), hit.file)
                    else:
                        self.hits.append(_Hit(hit.cls, hit.line, frozenset({lab}), ((self.rel, line), *hit.path), hit.file))
        return subst(fn.ret, keep_source=True)

    def new(self, node) -> frozenset:
        ctor = _t(node.child_by_field_name("constructor"))
        args = self.args_of(node)
        taints = [self.expr(a) for a in args]
        line = node.start_point[0] + 1
        if ctor == "Function":
            for tt in taints:
                self.record(CODE, line, tt)
            return frozenset()
        if ctor in ("vm.Script", "Script"):
            if taints:
                self.record(CODE, line, taints[0])
            return frozenset()
        if ctor == "URL" and taints:
            return taints[0]
        return frozenset()

    # ----- sinks -----------------------------------------------------------------------------
    def package_sink(self, callee: str, args: list, taints: list[frozenset]) -> list[tuple[str, frozenset]] | None:
        if not args:
            return None
        if callee in _SPAWN:        # no shell: only the program name matters, unless a shell is asked for or started
            shell = any(re.search(r"\bshell\s*:\s*(?!false)", _t(a)) for a in args[1:]) \
                or re.fullmatch(r"""['"`](?:/bin/)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?)['"`]""", _t(args[0])) is not None
            return [(CMD, t) for t in (taints[:2] if shell else taints[:1])]
        cls = _PACKAGE_SINKS.get(callee)
        if cls is None:
            return None
        return [(cls, self.lead(args[0]) if cls == SSRF else taints[0])]

    def _html_response(self, name: str, owner: str, args: list, node) -> bool:
        """``res.send(x)`` with a string is served as HTML by Express; an object is sent as JSON."""
        if name not in ("send", "write", "end") or not args or not _RESPONSE.match(owner):
            return False
        if args[0].type in ("object", "array") or re.fullmatch(r"(?:req|request)\.(?:body|query|params|headers|cookies)", _t(args[0])):
            return False
        func = node.parent
        while func is not None and func.type not in _FUNCTIONS:
            func = func.parent
        body = _t(func) if func is not None else ""
        if _NOT_HTML.search(body):
            return False
        if args[0].type == "identifier" and re.search(rf"\b{re.escape(_t(args[0]))}\s*(?::[^=;]*)?=\s*[{{\[]", body):
            return False                    # `const result = {}; ... res.send(result)` is JSON
        return name == "send" or "text/html" in body or "<" in _t(args[0])      # write/end set no type of their own

    def sink(self, callee: str, name: str, owner: str, args: list, taints: list[frozenset], node) -> list[tuple[str, frozenset]] | None:
        first = taints[0] if taints else frozenset()
        if self._html_response(name, owner, args, node):
            return [(XSS, first)]
        owner_last = owner.rsplit(".", 1)[-1]
        if name == "eval" and not owner:
            return [(CODE, first)]
        if owner in ("vm",) and name in _VM_METHODS:
            return [(CODE, first)]
        if name in ("exec", "execSync") and (owner_last in _CHILD_OWNERS or (not owner and self.has_child)):
            return [(CMD, first)]
        if name in ("$queryRawUnsafe", "$executeRawUnsafe"):
            return [(SQL, first)]
        if name in _SQL_METHODS and owner_last in _SQL_OWNERS and args:
            if name in ("get", "all", "each", "run") and owner_last not in ("db", "sqlite", "database", "connection", "conn"):
                return None
            return [(SQL, first)]
        if owner_last in _FS_OWNERS or owner in _FS_OWNERS:
            if name in _FS_ONE:
                return [(PATH, first)]
            if name in _FS_TWO:
                return [(PATH, t) for t in taints[:2]]
        if name in ("sendFile", "download", "sendfile") and owner_last in ("res", "response") and args:
            if len(args) > 1 and "root" in _t(args[1]):
                return None
            return [(PATH, first)]
        if (owner_last in _HTTP_OWNERS and name in _HTTP_METHODS) or (not owner and name in _HTTP_BARE):
            if not args:
                return None
            return [(SSRF, self.lead(args[0]))]
        return None

    def lead(self, node) -> frozenset:
        """Taint that controls the *start* of a URL expression (the host), not just a path or query part."""
        t = node.type
        if t == "template_string":
            kids = [c for c in node.children if c.type in ("template_substitution", "string_fragment")]
            if kids and kids[0].type == "template_substitution":
                return self._union(c for c in kids[0].children if c.is_named)
            return frozenset()
        if t == "binary_expression" and _t(node.child_by_field_name("operator")) == "+":
            return self.lead(node.child_by_field_name("left"))
        if t in ("parenthesized_expression", "await_expression"):
            inner = [c for c in node.children if c.is_named]
            return self.lead(inner[0]) if inner else frozenset()
        if t == "object":
            for c in node.children:
                if c.type == "pair" and _t(c.child_by_field_name("key")).strip("'\"") in ("url", "uri", "baseURL", "host", "hostname"):
                    return self.lead(c.child_by_field_name("value"))
            return frozenset()
        if t in ("string",):
            return frozenset()
        if t == "identifier" and _t(node) in self.lead_env:
            return self.lead_env[_t(node)]
        return self.expr(node)


def _production_files(root: Path, exclude_dirs: Iterable[str]) -> list[Path]:
    import os  # noqa: PLC0415
    skip = _SKIP_DIRS | set(exclude_dirs)
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for n in filenames:
            p = Path(dirpath) / n
            if p.suffix.lower() in JS_EXTENSIONS and not n.lower().endswith((".min.js", ".d.ts")) and not is_non_production(p, root):
                found.append(p)
    return sorted(found)


def _parse(path: Path, rel: str, deadline: float | None) -> _FileAnalyser | None:
    lang = _load_language(path.suffix.lower())
    if lang is None:
        return None
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        source = path.read_bytes()
        if looks_minified(source.decode("utf-8", errors="replace")):
            return None
        from tree_sitter import Parser  # noqa: PLC0415
        root = Parser(lang).parse(source).root_node
        return _FileAnalyser(path, rel, source, root, deadline)
    except (OSError, RecursionError, ValueError) as exc:
        log.debug("js taint skipped %s: %s", path, exc)
        return None


def _analyse_all(files: list[tuple[Path, str]], deadline: float | None) -> list[TaintFinding]:
    repo: dict[str, _FileAnalyser] = {}
    for path, rel in files:
        if deadline is not None and time.monotonic() > deadline:
            raise BudgetExceeded("js taint budget")
        fa = _parse(path, rel, deadline)
        if fa is not None:
            repo[rel] = fa
    for fa in repo.values():
        fa.repo = repo
        fa.index()
    for fa in repo.values():
        fa._index_imports()
    out: list[TaintFinding] = []
    for fa in repo.values():
        if deadline is not None and time.monotonic() > deadline:
            raise BudgetExceeded("js taint budget")
        try:
            out.extend(fa.run())
        except RecursionError as exc:
            log.debug("js taint skipped %s: %s", fa.path, exc)
    return out


def analyse_js_file(path: Path, rel: str, deadline: float | None = None) -> list[TaintFinding]:
    """Analyse one file on its own (imports of other files are not followed)."""
    return _analyse_all([(path, rel)], deadline)


def analyse_js_repo(root: Path, *, exclude_dirs: Iterable[str] = (), budget_s: float = 300.0) -> list[TaintFinding]:
    """Analyse every production JS/TS file under *root*, following relative imports between them.
    Raises BudgetExceeded when out of time."""
    deadline = time.monotonic() + budget_s
    files = [(p, p.relative_to(root).as_posix()) for p in _production_files(root, exclude_dirs)]
    return _analyse_all(files, deadline)
