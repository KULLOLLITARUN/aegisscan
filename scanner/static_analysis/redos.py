"""
ReDoS: find regular expressions that can take exponential or polynomial time on crafted input.

Pure Python, no external tool. Python source is read with ``ast`` and JavaScript/TypeScript regex
literals with tree-sitter; each pattern is parsed with the standard library's regex parser and
checked for three shapes, in decreasing order of danger:

  RDS001  Nested unbounded repeat whose inner part can also match what comes next: ``(a+)+$``,
          ``(\\w+\\.?)+``, ``(.*)*``. Exponential backtracking.
  RDS002  Alternatives that can match the same text inside an unbounded repeat: ``(a|aa)+``,
          ``(.|\\n)*``, ``(\\w|\\d)+``. Exponential backtracking.
  RDS003  Two unbounded repeats in a row over overlapping characters, followed by something that can
          fail: ``\\d+\\d+x``, ``.*.*;``. Polynomial (quadratic or worse) backtracking.

Whether outside input actually reaches the pattern is NOT checked, so findings are medium/low
severity and say so. Atomic groups and possessive quantifiers (Python 3.11+) are treated as safe.
Findings use ``rule_source="aegis-redos"``, CWE-1333.
"""
from __future__ import annotations

import ast
import functools
import logging
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from scanner.models.finding import Finding, Severity

log = logging.getLogger(__name__)

RULE_SOURCE = "aegis-redos"
_MAX_FILE_BYTES = 1_000_000
_MAX_PATTERN = 2000          # longer patterns are not analysed (also bounds the work below)
_MAX_ALTERNATIVES = 64       # cap on flattened branch combinations
_SKIP_DIRS = {".venv", "venv", "node_modules", "__pycache__", "dist", ".git", "build", "site-packages"}
_PY_RE_FUNCS = {"compile", "match", "search", "sub", "subn", "fullmatch", "findall", "finditer", "split"}
_JS_EXTENSIONS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}

try:  # the parser moved in 3.11 and is not public API; without it the check simply does not run
    import re._constants as _c
    import re._parser as _p
except ImportError:  # pragma: no cover
    _p = None
    _c = None

# Characters used to compare sets: ASCII plus a few non-ASCII classes (letter, digit, space, symbol).
_ALPHABET = tuple(chr(i) for i in range(128)) + ("é", "中", "٣", "\u00a0", "€")
_ALL = frozenset(_ALPHABET)


# --------------------------------------------------------------------------- character sets


def _category(cat) -> frozenset[str]:
    name = str(cat).replace("CATEGORY_", "")
    tests = {
        "DIGIT": str.isdigit, "SPACE": str.isspace,
        "WORD": lambda ch: ch.isalnum() or ch == "_",
    }
    base = name.removeprefix("NOT_")
    if base not in tests:
        return _ALL
    inside = frozenset(ch for ch in _ALPHABET if tests[base](ch))
    return _ALL - inside if name.startswith("NOT_") else inside


def _in_set(items) -> frozenset[str]:
    negate = False
    chars: set[str] = set()
    for op, av in items:
        if op is _c.NEGATE:
            negate = True
        elif op is _c.LITERAL:
            chars.add(chr(av))
        elif op is _c.RANGE:
            lo, hi = av
            chars.update(ch for ch in _ALPHABET if lo <= ord(ch) <= hi)
        elif op is _c.CATEGORY:
            chars |= _category(av)
    return _ALL - chars if negate else frozenset(chars)


def _atom_set(op, av) -> frozenset[str] | None:
    """Characters a single-character node can match; None if *op* is not such a node."""
    if op is _c.LITERAL:
        return frozenset({chr(av)}) & _ALL or frozenset({chr(av)})
    if op is _c.NOT_LITERAL:
        return _ALL - {chr(av)}
    if op is _c.ANY:
        return _ALL
    if op is _c.IN:
        return _in_set(av)
    return None


# --------------------------------------------------------------------------- flattened model


@dataclass
class _Item:
    chars: frozenset[str]          # characters this item can consume
    nullable: bool                 # can match the empty string
    unbounded: bool = False        # an unbounded repeat (*, +, {n,})
    lit: str | None = None         # the literal, for a single plain character
    first: frozenset[str] | None = None   # characters the item can START with (defaults to chars)


def _is_unbounded(op, av) -> bool:
    return op in (_c.MAX_REPEAT, _c.MIN_REPEAT) and av[1] == _c.MAXREPEAT


def _safe_op(op) -> bool:
    return op in {getattr(_c, n) for n in ("ATOMIC_GROUP", "POSSESSIVE_REPEAT") if hasattr(_c, n)}


def _span(nodes) -> tuple[frozenset[str], bool]:
    """(all characters the nodes can consume, whether they can match the empty string)."""
    chars: set[str] = set()
    nullable = True
    for op, av in nodes:
        a = _atom_set(op, av)
        if a is not None:
            chars |= a
            nullable = False
        elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT):
            lo, _hi, body = av
            c, n = _span(body)
            chars |= c
            nullable = nullable and (lo == 0 or n)
        elif op is _c.SUBPATTERN:
            c, n = _span(av[3])
            chars |= c
            nullable = nullable and n
        elif op is _c.BRANCH:
            for alt in av[1]:
                chars |= _span(alt)[0]
            nullable = nullable and any(_span(alt)[1] for alt in av[1])
        elif op in (_c.GROUPREF,):
            chars |= _ALL
            nullable = False
        elif _safe_op(op):
            body = av[-1] if op is not _c.ATOMIC_GROUP else av
            c, n = _span(body)
            chars |= c
            nullable = nullable and n
        # AT (anchors), ASSERT, ASSERT_NOT, GROUPREF_EXISTS etc. consume nothing
    return frozenset(chars), nullable


def _flatten(nodes, limit: int = _MAX_ALTERNATIVES) -> list[list[_Item]]:
    """Expand nodes into alternative flat item sequences (sub-patterns inlined, branches enumerated)."""
    results: list[list[_Item]] = [[]]
    for op, av in nodes:
        options: list[list[_Item]]
        a = _atom_set(op, av)
        if a is not None:
            lit = chr(av) if op is _c.LITERAL else None
            options = [[_Item(a, False, False, lit)]]
        elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT):
            lo, _hi, body = av
            chars, nullable = _span(body)
            options = [[_Item(chars, lo == 0 or nullable, _is_unbounded(op, av), None, _first(_flatten(body, limit)))]]
        elif op is _c.SUBPATTERN:
            options = _flatten(av[3], limit)
        elif op is _c.BRANCH:
            options = []
            for alt in av[1]:
                options.extend(_flatten(alt, limit))
        elif op is _c.GROUPREF:
            options = [[_Item(_ALL, False)]]
        elif _safe_op(op):
            chars, nullable = _span(av if op is _c.ATOMIC_GROUP else av[-1])
            options = [[_Item(chars, nullable)]]
        else:
            continue   # anchors and look-arounds consume nothing
        results = [r + o for r in results for o in options][:limit]
    return results


def _first(alts: list[list[_Item]]) -> frozenset[str]:
    out: set[str] = set()
    for seq in alts:
        for it in seq:
            out |= it.chars
            if not it.nullable:
                break
    return frozenset(out)


# --------------------------------------------------------------------------- the checks


@dataclass
class Risk:
    rule: str
    exponential: bool
    detail: str


def _nested(body, node_op) -> str | None:
    """RDS001/RDS002 for one unbounded repeat whose body is *body*."""
    alts = _flatten(body)
    loop_first = _first(alts)
    for seq in alts:
        for i, it in enumerate(seq):
            if not it.unbounded:
                continue
            follow: set[str] = set()
            ends_loop = True
            for nxt in seq[i + 1:]:
                follow |= nxt.chars
                if not nxt.nullable:
                    ends_loop = False
                    break
            if ends_loop:
                follow |= loop_first
            if it.chars & follow:
                return "RDS001"
    # RDS002 on the flattened body: literal alternatives where one is a prefix of another and the rest of the
    # longer one can start a new iteration, e.g. (a|aa)+ (the parser factors the shared prefix out of the branch).
    lits = ["".join(i.lit or "" for i in seq) for seq in alts if seq and all(i.lit is not None and not i.unbounded for i in seq)]
    for x in lits:
        for y in lits:
            if x is not y and y.startswith(x) and (len(y) == len(x) or y[len(x)] in loop_first):
                return "RDS002"
    # RDS002: alternatives that can match the same text, directly inside this repeat
    for op, av in body:
        if op is _c.SUBPATTERN:
            inner = av[3]
        else:
            inner = [(op, av)]
        for op2, av2 in inner:
            if op2 is _c.BRANCH and _ambiguous_alternatives(av2[1]):
                return "RDS002"
    return None


def _ambiguous_alternatives(alts) -> bool:
    singles: list[frozenset[str]] = []
    lits: list[str] = []
    for alt in alts:
        one = _atom_set(*alt[0]) if len(alt) == 1 else None
        if one is not None:
            singles.append(one)
        if alt and all(op is _c.LITERAL for op, _ in alt):
            lits.append("".join(chr(av) for _, av in alt))
    for i in range(len(singles)):
        for j in range(i + 1, len(singles)):
            if singles[i] & singles[j]:
                return True
    for i, a in enumerate(lits):
        for j, b in enumerate(lits):
            if i != j and b.startswith(a):   # equal or one is a prefix of the other
                return True
    return False


def _can_fail(node) -> bool:
    """Can this node make a match attempt fail (so the engine has to backtrack)?"""
    op, av = node
    if op is _c.AT:
        return av in (_c.AT_END, _c.AT_END_STRING)
    if op in (_c.ASSERT, _c.ASSERT_NOT, _c.GROUPREF):
        return True
    return not _span([node])[1]   # anything that must consume at least one character


def _walk(nodes, found: list[str], fails_after: bool) -> None:
    """Collect nested-repeat risks. *fails_after*: something later in the pattern can fail, so a repeat that
    ends the whole pattern (which can never fail, hence never backtracks badly) is not reported."""
    nodes = list(nodes)
    for i, (op, av) in enumerate(nodes):
        after = fails_after or any(_can_fail(n) for n in nodes[i + 1:])
        if op in (_c.MAX_REPEAT, _c.MIN_REPEAT):
            if _is_unbounded(op, av) and after:
                rule = _nested(av[2], op)
                if rule:
                    found.append(rule)
            _walk(av[2], found, after or _is_unbounded(op, av) and any(_can_fail(n) for n in av[2]))
        elif op is _c.SUBPATTERN:
            _walk(av[3], found, after)
        elif op is _c.BRANCH:
            for alt in av[1]:
                _walk(alt, found, after)
        elif _safe_op(op):
            continue   # atomic: backtracking cannot go back into it


def _similar(a: frozenset[str], b: frozenset[str]) -> bool:
    """Mostly the same characters (so the two repeats really compete for them), not just an overlap."""
    union = len(a | b)
    return bool(union) and len(a & b) / union >= 0.5


def _adjacent(nodes, fails_after: bool) -> bool:
    """RDS003 on the top-level sequence: unbounded repeats side by side over mostly the same characters."""
    tail_fails = fails_after or any(_can_fail(n) for n in nodes if n[0] is _c.AT or n[0] in (_c.ASSERT, _c.ASSERT_NOT))
    for seq in _flatten(nodes):
        for i, it in enumerate(seq):
            if not it.unbounded:
                continue
            for j in range(i + 1, len(seq)):
                nxt = seq[j]
                if nxt.unbounded and _similar(it.chars, nxt.first if nxt.first is not None else nxt.chars):
                    # only a problem if something after can fail, so the engine has to backtrack
                    if tail_fails or any(not t.nullable for t in seq[j + 1:]):
                        return True
                if not nxt.nullable:
                    break
    return False


def analyze_regex(pattern: str, flags: int = 0, full: bool = False) -> Risk | None:
    """The most serious ReDoS risk in *pattern*, or None. Unparseable patterns give None.

    *full*: the pattern must match the whole string (``re.fullmatch``), so a trailing repeat can fail too."""
    if _p is None or not pattern or len(pattern) > _MAX_PATTERN:
        return None
    try:
        tree = _p.parse(pattern, flags)
    except (re.error, RecursionError, OverflowError, ValueError):
        return None
    found: list[str] = []
    try:
        _walk(list(tree), found, full)
        if "RDS001" in found:
            return Risk("RDS001", True, "a repeated group contains a repeat that can also match what follows it, "
                                        "so one input can be split between iterations in exponentially many ways")
        if "RDS002" in found:
            return Risk("RDS002", True, "a repeated group has alternatives that can match the same text, "
                                        "so one input can be matched in exponentially many ways")
        if _adjacent(list(tree), full):
            return Risk("RDS003", False, "two unbounded repeats over overlapping characters sit next to each other, "
                                         "so a failed match retries every split between them (quadratic or worse)")
    except RecursionError:
        return None
    return None


def exponential_risk(pattern: str, full: bool = False) -> Risk | None:
    """The risk for *pattern* only when it is exponential (RDS001/RDS002); the taint tracker uses this as a sink test."""
    risk = _cached_risk(pattern, full)
    return risk if risk is not None and risk.exponential else None


@functools.lru_cache(maxsize=2048)
def _cached_risk(pattern: str, full: bool) -> Risk | None:
    return analyze_regex(pattern, 0, full)


def verbose_flags(text: str) -> bool:
    """True when a flags expression turns on re.VERBOSE, which changes how the pattern text is read."""
    return bool(re.search(r"VERBOSE|\bre\.X\b|\bX\b", text))


# --------------------------------------------------------------------------- finding construction


_FIX = ("Rewrite so each part of the input can be matched only one way: avoid a repeat inside a repeat, make "
        "alternatives mutually exclusive, and put a required separator between repeats. In Python 3.11+ use an "
        "atomic group or possessive quantifier; otherwise cap the input length before matching, or use a "
        "linear-time engine such as RE2.")
_REF = "https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS"


def _make(path: Path, lines: list[str], line: int, end: int, pattern: str, risk: Risk) -> Finding:
    shown = pattern if len(pattern) <= 80 else pattern[:77] + "..."
    return Finding(
        file_path=path,
        issue_type="Regular expression denial of service (ReDoS)",
        category="other",
        severity=Severity.MEDIUM if risk.exponential else Severity.LOW,
        confidence=0.6 if risk.exponential else 0.45,
        line_start=line,
        line_end=end,
        evidence="\n".join(lines[line - 1 : min(end, line + 2)]).strip()[:300],
        explanation=f"[{risk.rule}] The pattern `{shown}`: {risk.detail}. A crafted string of a few dozen characters can "
                    "freeze the process. Whether outside input reaches this pattern was not checked.",
        suggested_fix=_FIX,
        rule_source=RULE_SOURCE,
        cwe=["CWE-1333"],
        references=[_REF],
    )


def _py_findings(path: Path, text: str) -> list[Finding]:
    tree = ast.parse(text)
    lines = text.splitlines()
    out: list[Finding] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        owner = node.func.value
        if not (isinstance(owner, ast.Name) and owner.id == "re" and node.func.attr in _PY_RE_FUNCS):
            continue
        if not node.args or not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            continue
        pattern = node.args[0].value
        flag_args = [*node.args[1:], *(k.value for k in node.keywords if k.arg == "flags")]
        if any(verbose_flags(ast.unparse(a)) for a in flag_args):
            continue   # re.VERBOSE: whitespace and comments in the pattern are not part of it
        risk = analyze_regex(pattern, full=node.func.attr == "fullmatch")
        if risk:
            out.append(_make(path, lines, node.lineno, node.end_lineno or node.lineno, pattern, risk))
    return out


_JS_NAMED_GROUP = re.compile(r"\(\?<(?![=!])")


def _js_to_python(pattern: str) -> str:
    return _JS_NAMED_GROUP.sub("(?P<", pattern)


def _js_findings(path: Path, source: bytes) -> list[Finding]:
    from scanner.static_analysis.minified import looks_minified  # noqa: PLC0415
    from scanner.static_analysis.optimization_js import _load_language  # noqa: PLC0415

    lang = _load_language(path.suffix.lower())
    if lang is None or looks_minified(source.decode("utf-8", errors="replace")):
        return []
    from tree_sitter import Parser  # noqa: PLC0415

    root = Parser(lang).parse(source).root_node
    lines = source.decode("utf-8", errors="replace").splitlines()
    out: list[Finding] = []
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "regex":
            pat = node.child_by_field_name("pattern")
            if pat is not None:
                pattern = source[pat.start_byte:pat.end_byte].decode("utf-8", errors="replace")
                risk = analyze_regex(_js_to_python(pattern))
                if risk:
                    out.append(_make(path, lines, node.start_point[0] + 1, node.end_point[0] + 1, pattern, risk))
            continue
        stack.extend(node.children)
    out.sort(key=lambda f: f.line_start)
    return out


def analyze_file(path: Path) -> list[Finding]:
    """ReDoS findings for one Python or JS/TS file; never raises."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return []
        if path.suffix.lower() == ".py":
            return _py_findings(path, path.read_text(encoding="utf-8", errors="replace"))
        return _js_findings(path, path.read_bytes())
    except (OSError, SyntaxError, ValueError, RecursionError) as exc:
        log.debug("ReDoS check skipped %s: %s", path, exc)
        return []
    except Exception as exc:  # defensive: one odd file must not stop the scan
        log.warning("ReDoS check failed on %s: %s", path, exc)
        return []


def run_redos(
    target: Path,
    exclude_dirs: Iterable[str] = (),
    files: list[Path] | None = None,
) -> list[Finding]:
    """Check every Python and JS/TS file under *target* (or only *files*, for ``--changed-only``)."""
    if _p is None:
        return []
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
        suffix = path.suffix.lower()
        if suffix != ".py" and suffix not in _JS_EXTENSIONS:
            continue
        if path.name.lower().endswith((".min.js", ".d.ts")) or not path.is_file():
            continue
        found.extend(analyze_file(path))
    return found
