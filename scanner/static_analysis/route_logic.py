"""
Route-level logic checks: IDOR and mass assignment, for Python (ast) and JS/TS (tree-sitter).

Pure Python, no external tool, no network. These are heuristics about *missing* checks, so they are
reported at medium severity with modest confidence and the explanation says what to verify.

  IDOR001  A request handler fetches or changes a record using only an id taken from the request
           (``Model.findById(req.params.id)``, ``Model.objects.get(pk=pk)``) and the handler never
           refers to the signed-in user, an owner field or a permission check. Reads are reported
           only for models that usually hold private data (user, order, ticket, invoice...); writes
           and deletes are reported for any model.
  MA001    A request body is copied wholesale into a model: ``Model.create(req.body)``,
           ``new User(req.body)``, ``Object.assign(user, req.body)``, ``Model(**request.json)``,
           ``for k, v in request.json.items(): setattr(obj, k, v)``. A caller can then set fields such
           as ``isAdmin`` or ``role``. A handler that picks fields (pick/allowed/whitelist/``fields:``)
           stays quiet.

Authorization done outside the handler (a middleware, a queryset filter) is not visible here; the
explanation tells the reader to check for it. Findings use ``rule_source="aegis-routes"``,
category ``access_control``; IDOR is CWE-639, mass assignment CWE-915.
"""
from __future__ import annotations

import ast
import logging
import os
import re
from collections.abc import Iterable
from pathlib import Path

from scanner.models.finding import Finding, Severity
from scanner.static_analysis.minified import looks_minified
from scanner.static_analysis.optimization_js import JS_EXTENSIONS, _load_language

log = logging.getLogger(__name__)

RULE_SOURCE = "aegis-routes"
_MAX_FILE_BYTES = 1_000_000
_SKIP_DIRS = {".venv", "venv", "node_modules", "__pycache__", "dist", ".git", "build", "site-packages", "migrations", "tests", "test", "__tests__"}

_SENSITIVE_MODEL = re.compile(
    r"user|account|profile|order|ticket|invoice|payment|message|document|address|customer|member|"
    r"booking|reservation|wallet|card|subscription|note|file|upload|secret|token|session|admin|patient|record",
    re.I,
)
_ADMIN_MODEL = re.compile(r"user|account|admin|member|customer|profile", re.I)
_ID_KEYS = {"id", "_id", "pk", "uuid", "ID", "Id"}
_PICKED = re.compile(
    r"\bpick\(|\bomit\(|allowed|whitelist|allowlist|permit|\bfields\s*:|\battributes\s*:|"
    r"\bselect\s*:|sanitize|_\.pick|only\(|cleaned_data|validated_data|\.validate\(|safeParse|\.parse\(",
    re.I,
)
# Anything that ties the handler to the signed-in user or a permission decision.
_IDENTITY_JS = re.compile(
    r"\b(req|request)\.(user|session|decoded|auth|userId|token|jwt|account|currentUser)\b|res\.locals|ctx\.state|"
    r"ctx\.user|currentUser|\bgetUser\(|authorize|\bcan\(|isOwner|checkOwner|ownerId|\bowner\b|isAdmin|hasRole|"
    r"\bpermission|\bacl\b|\bpolicy\b|\brole\b|\.authorization\b|jwt\.verify|verifyToken|userId|user_id|tenant|403|Forbidden",
    re.I,
)
_IDENTITY_PY = re.compile(
    r"request\.user|current_user|\bg\.user|\bg\.current|session\[|session\.get|owner|\.user\b|user_id|user=|author|tenant|"
    r"permission|has_perm|\bcan_|authorize|PermissionDenied|Forbidden|abort\(\s*40[13]|get_queryset|is_staff|is_superuser|"
    r"\brole\b|admin|staff_member|403|policy|verify_jwt|get_jwt_identity|jwt_required|@login_required.*owner",
    re.I,
)
_JS_ID_ARG = re.compile(r"\b(req|request)\.(params|query|body)\.\w+|\bctx\.(params|query)\.\w+|\b(req|request)\.(params|query)\[")
_JS_READS = {"findById", "findByPk", "findOne", "findUnique", "findUniqueOrThrow", "findFirst", "findFirstOrThrow", "findOneBy", "findBy"}
_JS_WRITES = {
    "findByIdAndUpdate", "findByIdAndDelete", "findByIdAndRemove", "findOneAndUpdate", "findOneAndDelete",
    "findOneAndRemove", "updateOne", "deleteOne", "destroy", "update", "delete", "remove",
}
_JS_FUNCTIONS = {
    "function_declaration", "function_expression", "function", "arrow_function",
    "method_definition", "generator_function", "generator_function_declaration",
}
_JS_MASS_CALLS = {"create", "insertOne", "insertMany", "build", "update", "updateOne", "updateMany", "set",
                  "findByIdAndUpdate", "findOneAndUpdate", "upsert", "bulkCreate"}
_NOT_MODELS = {"Date", "URL", "Buffer", "Map", "Set", "Error", "RegExp", "Promise", "Array", "Object", "FormData",
               "URLSearchParams", "Headers", "WeakMap", "Uint8Array", "Intl", "Response", "Request", "String", "Number"}
_BODY_RE = re.compile(r"^(?:\.\.\.)?\s*\(?\s*(req|request)\.(body|query)\s*\)?$|^ctx\.request\.body$")
_NOT_MODEL_OWNERS = {"axios", "$", "jQuery", "_", "lodash", "Object", "Array", "Promise", "JSON", "res", "response", "app",
                     "router", "fetch", "http", "https", "supertest", "request", "chai"}

# Middleware named like an ownership / role check: a handler registered behind one is guarded.
_GUARD_MIDDLEWARE = re.compile(r"admin|role|permission|owner|authoriz|\bcan[A-Z(]|\bacl\b|policy|isStaff|superuser|require[A-Z]\w*|ensure[A-Z]\w*", re.I)
_ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "all", "use", "route"}

_FIX_IDOR = (
    "Constrain the lookup by the signed-in user as well as the id (for example `{ _id: id, owner: req.user.id }`), "
    "or compare the record's owner to the caller before returning or changing it, and return 404/403 otherwise."
)
_FIX_MA = (
    "Copy only the fields a caller may set: destructure them from the body, use a schema/DTO that lists allowed fields, "
    "or pass an explicit field list. Never copy role, admin, owner or balance fields from request data."
)
_REF_IDOR = "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"
_REF_MA = "https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html"


def _make(path: Path, lines: list[str], line: int, end: int, rule: str, title: str, severity: Severity,
          confidence: float, detail: str) -> Finding:
    idor = rule.startswith("IDOR")
    return Finding(
        file_path=path,
        issue_type=title,
        category="access_control",
        severity=severity,
        confidence=confidence,
        line_start=line,
        line_end=end,
        evidence="\n".join(lines[line - 1 : min(end, line + 2)]).strip()[:300],
        explanation=f"[{rule}] {detail}",
        suggested_fix=_FIX_IDOR if idor else _FIX_MA,
        rule_source=RULE_SOURCE,
        cwe=["CWE-639"] if idor else ["CWE-915"],
        references=[_REF_IDOR if idor else _REF_MA],
    )


# --------------------------------------------------------------------------- Python


def _src(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # noqa: BLE001 - unparse can fail on odd trees; the text is only a hint
        return ""


_PY_REQ_SRC = re.compile(r"request\.(args|GET|json|POST|form|data|query_params|values)\b|get_json\(|await request\.json|request\.get_json")
_PY_ID_PARAM = re.compile(r"^(id|pk|uuid|\w+_id|\w+_pk|\w+_uuid)$")


_HTTP_VERBS = {"get", "post", "put", "patch", "delete"}


def _py_is_view(fn: ast.FunctionDef | ast.AsyncFunctionDef, in_class: bool = False) -> bool:
    params = [a.arg for a in fn.args.args]
    if "request" in params:
        return True
    if in_class and fn.name in _HTTP_VERBS:      # Flask-RESTful / class-based view methods
        return True
    for dec in fn.decorator_list:
        text = _src(dec)
        if re.search(r"\.(route|get|post|put|patch|delete)\(|api_view|app\.(get|post|put|delete|patch)", text):
            return True
    return False


def _kw_keys_ok(keywords: list[ast.keyword]) -> bool | None:
    """True when every keyword filters on an id field only; None when there is a ``**splat``."""
    keys = []
    for k in keywords:
        if k.arg is None:
            return None
        keys.append(k.arg)
    return bool(keys) and all(key.split("__")[0] in _ID_KEYS or key.endswith("_id") and key.split("_")[0] != "user"
                              for key in keys) and not any(key.split("__")[0] in ("user", "owner", "author") for key in keys)


# Code under an admin directory of the scanned project sits behind staff-only routing, so the permission is in the
# URL configuration rather than the handler. "dashboard" or "internal" are left out: they often hold user-facing code.
_STAFF_DIRS = {"admin", "admins", "backoffice", "back-office", "staff"}


def _staff_area(path: Path, target: Path) -> bool:
    """Judged below *target* only: where the project itself is stored says nothing about its routes."""
    try:
        parts = path.resolve().relative_to(target).parts[:-1]
    except (OSError, ValueError):
        return False
    return any(part.lower() in _STAFF_DIRS for part in parts)


def _py_findings(path: Path, text: str, staff: bool = False) -> list[Finding]:
    tree = ast.parse(text)
    lines = text.splitlines()
    out: list[Finding] = []
    seen: set[int] = set()

    def add(f: Finding) -> None:
        if f.line_start not in seen:
            seen.add(f.line_start)
            out.append(f)

    methods = {id(m) for c in ast.walk(tree) if isinstance(c, ast.ClassDef) for m in c.body}
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef) or not _py_is_view(fn, id(fn) in methods):
            continue
        body_text = _src(fn)
        id_params = {a.arg for a in fn.args.args if _PY_ID_PARAM.match(a.arg)}
        guarded = bool(_IDENTITY_PY.search(body_text)) or staff
        writes = bool(re.search(r"\.(delete|save|update)\(|session\.(delete|commit)|db\.session\.commit", body_text))
        picked = bool(_PICKED.search(body_text))
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                _py_mass_call(path, lines, node, picked, add)
                if not guarded:
                    _py_idor_call(path, lines, node, id_params, writes, add)
            elif isinstance(node, ast.For) and not picked:
                _py_mass_loop(path, lines, node, add)
    return out


def _py_mass_call(path, lines, node: ast.Call, picked: bool, add) -> None:
    if picked:
        return
    splats = [k.value for k in node.keywords if k.arg is None and _PY_REQ_SRC.search(_src(k.value))]
    if not splats:
        return
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
    receiver = _src(func.value) if isinstance(func, ast.Attribute) else ""
    model_call = name in ("create", "update_or_create", "get_or_create", "bulk_create") or name[:1].isupper() \
        or (name == "update" and re.search(r"objects|query|filter", receiver))
    if not model_call:
        return
    model = receiver.split(".")[0] if receiver else name
    sev = Severity.HIGH if _ADMIN_MODEL.search(model) else Severity.MEDIUM
    add(_make(path, lines, node.lineno, node.end_lineno or node.lineno, "MA001", "Mass assignment: request body copied into a model",
              sev, 0.6 if sev is Severity.HIGH else 0.55,
              f"`{_src(node)[:80]}` passes every key of the request body to the model, so a caller can set fields "
              "such as `is_admin`, `role` or `owner` that the form never shows."))


def _py_mass_loop(path, lines, node: ast.For, add) -> None:
    if not _PY_REQ_SRC.search(_src(node.iter)):
        return
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "setattr":
            add(_make(path, lines, node.lineno, node.end_lineno or node.lineno, "MA001",
                      "Mass assignment: request body copied into a model", Severity.MEDIUM, 0.55,
                      "A loop copies every key of the request body onto an object with `setattr`, so a caller can set "
                      "fields such as `is_admin` or `role`."))
            return


def _py_idor_call(path, lines, node: ast.Call, id_params: set[str], writes: bool, add) -> None:
    func = node.func
    text = _src(node)
    name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
    receiver = _src(func.value) if isinstance(func, ast.Attribute) else ""
    model = ""

    def id_expr(expr: ast.AST) -> bool:
        s = _src(expr)
        return bool(_PY_REQ_SRC.search(s)) or any(re.search(rf"\b{re.escape(p)}\b", s) for p in id_params)

    hit = False
    if name in ("get_object_or_404", "get_or_404", "first_or_404") and isinstance(func, ast.Name):
        if node.args:
            model = _src(node.args[0])
            if model.startswith("self."):
                return          # self.queryset / self.get_queryset(): the view class decides what the user may see
        ok = _kw_keys_ok(node.keywords)
        hit = bool(ok) and all(id_expr(k.value) for k in node.keywords)
    elif name == "get" and re.search(r"\.objects$|^objects$", receiver):
        model = receiver.rsplit(".objects", 1)[0]
        ok = _kw_keys_ok(node.keywords)
        hit = bool(ok) and all(id_expr(k.value) for k in node.keywords)
    elif name in ("get", "get_or_404") and re.search(r"query$", receiver) and len(node.args) == 1 and not node.keywords:
        model = receiver.rsplit(".query", 1)[0]
        hit = id_expr(node.args[0])
    elif name == "get" and re.search(r"session$", receiver) and len(node.args) == 2:
        model = _src(node.args[0])
        hit = id_expr(node.args[1])
    elif name == "filter_by" and re.search(r"query$", receiver):
        model = receiver.rsplit(".query", 1)[0]
        ok = _kw_keys_ok(node.keywords)
        hit = bool(ok) and all(id_expr(k.value) for k in node.keywords)
    if not hit:
        return
    if not writes and not _SENSITIVE_MODEL.search(model or text):
        return
    add(_make(path, lines, node.lineno, node.end_lineno or node.lineno, "IDOR001",
              "Possible IDOR: record fetched by request id with no ownership check", Severity.MEDIUM, 0.45 if writes else 0.4,
              f"`{text[:80]}` loads a record using only an id from the request, and this handler never refers to the "
              "signed-in user or a permission check. Unless a decorator, middleware or queryset already limits the "
              "record to its owner, any user can read or change another user's data by changing the id."))


# --------------------------------------------------------------------------- JS / TS


def _t(node) -> str:
    return node.text.decode("utf-8", errors="replace") if node is not None else ""


def _no_comments(code: str) -> str:
    """Drop // and /* */ comments so a word in a comment is not mistaken for a check."""
    return re.sub(r"/\*.*?\*/|(?<![:\"'])//[^\n]*", "", code, flags=re.S)


def _walk(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def _own(func):
    stack = list(func.children)
    while stack:
        node = stack.pop()
        if node.type in _JS_FUNCTIONS:
            continue
        yield node
        stack.extend(node.children)


def _object_keys(node) -> set[str]:
    """Property names used anywhere inside an object literal (``where: { id: x }`` yields where and id)."""
    keys: set[str] = set()
    for n in _walk(node):
        if n.type == "pair":
            k = n.child_by_field_name("key")
            keys.add(_t(k).strip("'\""))
        elif n.type in ("shorthand_property_identifier", "spread_element"):
            keys.add(_t(n))
    return keys


def _js_chain_root(fn_node) -> str:
    """Root identifier or first two segments of a call target: ``prisma.user.findUnique`` -> ``prisma.user``."""
    obj = fn_node.child_by_field_name("object") if fn_node is not None else None
    text = _t(obj)
    text = re.sub(r"\(.*?\)", "", text)
    return text


def _js_findings(path: Path, source: bytes, root, guarded_names: frozenset[str] = frozenset(),
                 staff: bool = False) -> list[Finding]:
    text = source.decode("utf-8", errors="replace")
    lines = text.splitlines()
    out: list[Finding] = []
    seen: set[int] = set()

    def add(f: Finding) -> None:
        if f.line_start not in seen:
            seen.add(f.line_start)
            out.append(f)

    for func in (n for n in _walk(root) if n.type in _JS_FUNCTIONS):
        body = _no_comments(_t(func))
        guarded = (bool(_IDENTITY_JS.search(body)) or _js_func_name(func) in guarded_names or _behind_guard_middleware(func)
                   or staff)
        picked = bool(_PICKED.search(body))
        for node in _own(func):
            if node.type == "call_expression":
                fn = node.child_by_field_name("function")
                args = node.child_by_field_name("arguments")
                named = [c for c in args.children if c.is_named] if args is not None else []
                if fn is not None and not picked:
                    _js_mass_call(path, lines, node, fn, named, add)
                if fn is not None and not guarded:
                    _js_idor_call(path, lines, node, fn, named, add)
            elif node.type == "new_expression" and not picked:
                ctor = node.child_by_field_name("constructor")
                args = node.child_by_field_name("arguments")
                named = [c for c in args.children if c.is_named] if args is not None else []
                name = _t(ctor)
                if name[:1].isupper() and name not in _NOT_MODELS and len(named) >= 1 and _BODY_RE.match(_t(named[0]).strip()):
                    _js_mass_add(path, lines, node, name, add)
    return out


def _js_mass_add(path, lines, node, model: str, add) -> None:
    sev = Severity.HIGH if _ADMIN_MODEL.search(model) else Severity.MEDIUM
    add(_make(path, lines, node.start_point[0] + 1, node.end_point[0] + 1, "MA001",
              "Mass assignment: request body copied into a model", sev, 0.6 if sev is Severity.HIGH else 0.55,
              f"`{_t(node)[:80]}` hands the whole request body to the model, so a caller can set fields such as "
              "`isAdmin`, `role` or `owner` that the form never shows."))


def _js_mass_call(path, lines, node, fn, named, add) -> None:
    if fn.type != "member_expression":
        if _t(fn) == "Object.assign":
            return
        return
    prop = _t(fn.child_by_field_name("property"))
    owner = _js_chain_root(fn)
    root = owner.split(".")[0]
    if owner == "Object" and prop == "assign":
        if len(named) >= 2 and named[0].type == "identifier" and any(_BODY_RE.match(_t(a).strip()) for a in named[1:]):
            _js_mass_add(path, lines, node, _t(named[0]), add)
        return
    if prop not in _JS_MASS_CALLS or root in _NOT_MODEL_OWNERS or not owner:
        return
    # `api.topics.create(req, req.body)` hands the request to a service, which picks the fields itself.
    if any(a.type == "identifier" and _t(a) in ("req", "request") for a in named):
        return
    # `pagination.create(page, n, req.query)`: a creator on a lower-case name takes the record first.
    if prop == "create" and not (root[:1].isupper() or root in ("prisma", "db", "models") or owner.startswith("this.")):
        named = named[:1]
    candidates = list(named)
    # { $set: req.body } / { data: req.body } / { ...req.body }
    for a in named:
        if a.type == "object":
            for pair in a.children:
                if pair.type == "pair" and _BODY_RE.match(_t(pair.child_by_field_name("value")).strip()):
                    candidates.append(pair.child_by_field_name("value"))
                elif pair.type == "spread_element" and _BODY_RE.match("..." + _t(pair).lstrip(". ").strip()):
                    candidates.append(pair)
    if any(_BODY_RE.match(_t(c).strip()) or _BODY_RE.match("..." + _t(c).lstrip(". ").strip()) for c in candidates):
        if prop in ("update", "set") and not re.search(r"[A-Z]|\b(user|model|doc|record|item|post|order)\b", owner):
            return
        model = owner.split(".")[-1] if root[:1].islower() and "." in owner else owner
        _js_mass_add(path, lines, node, model, add)


def _js_idor_call(path, lines, node, fn, named, add) -> None:
    if fn.type != "member_expression":
        return
    prop = _t(fn.child_by_field_name("property"))
    if prop not in _JS_READS and prop not in _JS_WRITES:
        return
    owner = _js_chain_root(fn)
    root = owner.split(".")[0]
    if not owner or root in _NOT_MODEL_OWNERS:
        return
    if not (root[:1].isupper() or root in ("prisma", "db", "models", "knex") or owner.startswith("this.")):
        return
    write = prop in _JS_WRITES
    if prop in ("update", "delete", "remove", "destroy") and root[:1].islower() and root not in ("prisma", "db", "models"):
        return
    first = named[0] if named else None
    if first is None:
        return
    if first.type == "object":
        keys = _object_keys(first)
        flat = {k for k in keys if k not in ("where", "filter", "query", "$and", "and")}
        if not flat or not flat <= _ID_KEYS:
            return
        id_text = _t(first)
    elif prop in ("findById", "findByPk", "findByIdAndUpdate", "findByIdAndDelete", "findByIdAndRemove"):
        id_text = _t(first)
    else:
        return
    if not _JS_ID_ARG.search(id_text):
        return
    model = owner.split(".")[-1]
    if not write and not _SENSITIVE_MODEL.search(model):
        return
    add(_make(path, lines, node.start_point[0] + 1, node.end_point[0] + 1, "IDOR001",
              "Possible IDOR: record fetched by request id with no ownership check", Severity.MEDIUM, 0.45 if write else 0.4,
              f"`{_t(node)[:80]}` loads a record using only an id from the request, and this handler never refers to the "
              "signed-in user, an owner field or a permission check. Unless a middleware already limits the record to "
              "its owner, any user can read or change another user's data by changing the id."))


def _route_args(call) -> list | None:
    """Arguments of ``router.get(path, mw, handler)`` / ``router.route(p).put(mw, handler)``, else None."""
    fn = call.child_by_field_name("function")
    if fn is None or fn.type != "member_expression" or _t(fn.child_by_field_name("property")) not in _ROUTE_METHODS:
        return None
    args = call.child_by_field_name("arguments")
    return [c for c in args.children if c.is_named and c.type != "comment"] if args is not None else None


def _guard_in(args: list) -> bool:
    return any(a.type in ("identifier", "member_expression", "call_expression") and _GUARD_MIDDLEWARE.search(_t(a).split("(")[0])
               for a in args)


def _behind_guard_middleware(func) -> bool:
    """An inline handler passed to a route call that also lists an admin / role / owner middleware."""
    parent = func.parent
    if parent is None or parent.type != "arguments" or parent.parent is None:
        return False
    args = _route_args(parent.parent)
    if not args:
        return False
    return _guard_in([a for a in args if a is not func])


def _js_func_name(func) -> str:
    """Name a handler is known by: its declaration, the variable it is assigned to (also through a wrapper such
    as ``asyncHandler(async (req, res) => ...)``), ``exports.name`` or an object key."""
    name = func.child_by_field_name("name")
    if name is not None:
        return _t(name)
    node = func.parent
    if node is not None and node.type == "arguments" and node.parent is not None and node.parent.type == "call_expression":
        node = node.parent.parent
    if node is None:
        return ""
    if node.type == "variable_declarator":
        return _t(node.child_by_field_name("name"))
    if node.type == "assignment_expression":
        left = node.child_by_field_name("left")
        return _t(left.child_by_field_name("property")) if left is not None and left.type == "member_expression" else _t(left)
    if node.type == "pair":
        return _t(node.child_by_field_name("key"))
    return ""


def _guarded_handler_names(root) -> set[str]:
    """Handlers registered by name behind an admin / role / owner middleware anywhere in this file."""
    out: set[str] = set()
    for node in _walk(root):
        if node.type == "call_expression":
            args = _route_args(node)
            if args and _guard_in(args):
                out.update(_t(a) for a in args if a.type == "identifier" and not _GUARD_MIDDLEWARE.search(_t(a)))
    return out


# --------------------------------------------------------------------------- entry points


def analyze_file(path: Path, guarded_names: frozenset[str] = frozenset(), staff: bool = False) -> list[Finding]:
    """Analyze one Python or JS/TS file; returns [] on any failure."""
    suffix = path.suffix.lower()
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return []
        if suffix == ".py":
            return _py_findings(path, path.read_text(encoding="utf-8", errors="replace"), staff)
        lang = _load_language(suffix)
        if lang is None:
            return []
        source = path.read_bytes()
        if looks_minified(source.decode("utf-8", errors="replace")):
            return []
        from tree_sitter import Parser  # noqa: PLC0415
        return _js_findings(path, source, Parser(lang).parse(source).root_node, guarded_names, staff)
    except (OSError, SyntaxError, ValueError, RecursionError) as exc:
        log.debug("route logic check skipped %s: %s", path, exc)
        return []


def _collect_guarded(candidates: list[Path]) -> set[str]:
    """Names of handlers that some route file registers behind an admin / role / owner middleware.

    Routes and controllers usually live in different files, so this is a pass over every JS/TS file first."""
    names: set[str] = set()
    for path in candidates:
        suffix = path.suffix.lower()
        if suffix not in JS_EXTENSIONS or path.name.lower().endswith((".min.js", ".d.ts")):
            continue
        try:
            if not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
                continue
            source = path.read_bytes()
            if not _ROUTE_HINT.search(source):
                continue
            lang = _load_language(suffix)
            if lang is None:
                continue
            from tree_sitter import Parser  # noqa: PLC0415
            names |= _guarded_handler_names(Parser(lang).parse(source).root_node)
        except (OSError, ValueError, RecursionError) as exc:
            log.debug("route guard scan skipped %s: %s", path, exc)
    return names


_ROUTE_HINT = re.compile(rb"\.(get|post|put|patch|delete|all|route)\s*\(")


def run_route_logic(
    target: Path,
    exclude_dirs: Iterable[str] = (),
    files: list[Path] | None = None,
) -> list[Finding]:
    """Check every Python and JS/TS file under *target* (or only *files*, for ``--changed-only``)."""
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
    pool = candidates
    if files is not None:        # --changed-only: the route file that adds the middleware may be unchanged
        pool = []
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = [d for d in dirnames if d not in skip]
            pool.extend(Path(dirpath) / n for n in filenames)
    guarded = frozenset(_collect_guarded(pool))
    found: list[Finding] = []
    for path in candidates:
        suffix = path.suffix.lower()
        if suffix != ".py" and suffix not in JS_EXTENSIONS:
            continue
        if path.name.lower().endswith((".min.js", ".d.ts")) or not path.is_file():
            continue
        try:
            found.extend(analyze_file(path, guarded, _staff_area(path, target)))
        except Exception as exc:  # one bad file must not stop a scan
            log.debug("route logic check failed on %s: %s", path, exc)
    return found
