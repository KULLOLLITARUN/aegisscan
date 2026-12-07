"""
Cross-file taint, step 0: a mechanical "called from another file" proxy (docs/CROSS_FILE_TAINT_DESIGN.md, s. 2).

For each changed region of each listed vulnerable file of a fix pair, find the innermost named function
around it (tree-sitter). The region counts as *called from another file* when a different, non-test
source file of the same repo both imports the defining module and mentions the function's name (for a
method, the function's or its class's name). A pair is *yes* if any region is.

This is a proxy, not a label: it says the changed code is reachable from another file, not that a
tainted value crosses that boundary. It over-counts (a caller may pass only safe values) and
under-counts (dynamic imports, re-exports, framework routing that never names the handler, import
aliases it cannot resolve). Nothing from a scanned repository is executed.

Implementation choices made while writing it (not in the design text, stated in every report):
- An anonymous function (callback, arrow) takes the name of the nearest named function around it.
- A JS/TS import resolves through relative paths and through ``compilerOptions.paths``/``baseUrl`` of the
  nearest tsconfig.json or jsconfig.json; bare package names do not resolve.
- Dynamic ``import()`` is not counted as an import.
"""
from __future__ import annotations

import argparse
import difflib
import json
import posixpath
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Sequence

from scanner.chunking.tree_sitter_chunker import _load_grammar
from scanner.evaluation.v2_tools import _SKIP_DIRS, V2_DIR, load_manifest
from scanner.intelligence.context import is_non_production
from scanner.static_analysis.minified import looks_minified

PY_EXTS = (".py",)
JS_EXTS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
_THIRD_PARTY = frozenset({"third_party", "js_third_party", "thirdparty", "vendors", "bower_components", "lib-cov"})
_MAX_REGION_LINES = 400
_FUNC_TYPES = frozenset({
    "function_definition",                                          # Python
    "function_declaration", "generator_function_declaration", "function_expression", "function",
    "generator_function", "arrow_function", "method_definition",   # JS/TS
})
_CLASS_TYPES = frozenset({"class_definition", "class_declaration", "class", "abstract_class_declaration"})


@dataclass
class Region:
    file: str
    lines: tuple[int, int]
    functions: list[str] = field(default_factory=list)   # "name" or "Class.name"
    yes: bool = False
    evidence: list[dict] = field(default_factory=list)   # {"function", "file", "line"}


@dataclass
class PairResult:
    pair: str
    language: str
    regions: list[Region] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)

    @property
    def yes(self) -> bool:
        return any(r.yes for r in self.regions)


# --------------------------------------------------------------------------- changed regions
def changed_regions(vuln: list[str], fixed: list[str]) -> list[tuple[int, int]]:
    """1-based inclusive line ranges of the vulnerable file that the fix changed or deleted; a pure
    insertion is represented by the line before it (line 1 when it is at the top)."""
    out = []
    for tag, i1, i2, _j1, _j2 in difflib.SequenceMatcher(None, vuln, fixed, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            out.append((i1 + 1, i2))
        elif tag == "insert":
            out.append((max(i1, 1), max(i1, 1)))
    return out


# --------------------------------------------------------------------------- enclosing function
def _language(path: str) -> str | None:
    p = path.lower()
    if p.endswith(PY_EXTS):
        return "Python"
    if p.endswith((".ts", ".mts", ".cts")):
        return "TypeScript"
    if p.endswith(JS_EXTS):
        return "JavaScript"
    return None


def _text(node, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _function_name(node, src: bytes) -> str | None:
    """Name of a function node, from the node itself or from what it is assigned to."""
    name = node.child_by_field_name("name")
    if name is not None:
        return _text(name, src)
    parent = node.parent
    if parent is None:
        return None
    if parent.type == "variable_declarator":
        n = parent.child_by_field_name("name")
        return _text(n, src) if n is not None and n.type == "identifier" else None
    if parent.type == "pair":
        k = parent.child_by_field_name("key")
        return _text(k, src).strip("'\"") if k is not None else None
    if parent.type == "assignment_expression":
        left = parent.child_by_field_name("left")
        if left is not None and left.type == "member_expression":
            prop = left.child_by_field_name("property")
            return _text(prop, src) if prop is not None else None
        if left is not None and left.type == "identifier":
            return _text(left, src)
    return None


def enclosing_functions(source: str, language: str, lines: tuple[int, int]) -> list[str]:
    """Innermost named function (as "name" or "Class.name") around each line of the range, in order."""
    grammar = _load_grammar(language)
    if grammar is None:
        raise RuntimeError(f"tree-sitter grammar for {language} is not available")
    from tree_sitter import Parser  # noqa: PLC0415

    src = source.encode("utf-8")
    tree = Parser(grammar).parse(src)
    text_lines = source.splitlines()
    found: list[str] = []
    start, end = lines
    for ln in range(start, min(end, start + _MAX_REGION_LINES - 1) + 1):
        if ln - 1 >= len(text_lines):
            continue
        # a blank line is looked up too: a pure insertion is anchored on the line before it, often blank
        col = len(text_lines[ln - 1]) - len(text_lines[ln - 1].lstrip()) if text_lines[ln - 1].strip() else 0
        node = tree.root_node.descendant_for_point_range((ln - 1, col), (ln - 1, col))
        name = cls = None
        while node is not None:
            if name is None and node.type in _FUNC_TYPES:
                name = _function_name(node, src)
            elif name is not None and node.type in _CLASS_TYPES:
                c = node.child_by_field_name("name")
                cls = _text(c, src) if c is not None else None
                break
            node = node.parent
        if name:
            label = f"{cls}.{name}" if cls else name
            if label not in found:
                found.append(label)
    return found


# --------------------------------------------------------------------------- repository files
def source_files(root: Path, exts: tuple[str, ...]) -> list[Path]:
    """Production source files of one language family: no tests, examples, docs, vendored or minified code."""
    out = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or not p.name.lower().endswith(exts):
            continue
        parts = {x.lower() for x in p.relative_to(root).parts[:-1]}
        if parts & _SKIP_DIRS or parts & _THIRD_PARTY or is_non_production(p, root) or ".min." in p.name.lower():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if looks_minified(text):
            continue
        out.append(p)
    return out


# --------------------------------------------------------------------------- Python imports
_PY_IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w. \t,]+)$", re.M)
_PY_FROM = re.compile(r"^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n]+)", re.M)


def _py_targets(importer_rel: str, text: str) -> tuple[set[str], set[str]]:
    """(exact repo paths, path suffixes) of the modules a Python file imports."""
    exact: set[str] = set()
    suffix: set[str] = set()

    def mod_paths(dotted: str) -> list[str]:
        base = dotted.replace(".", "/")
        return [base + ".py", base + "/__init__.py"]

    for m in _PY_IMPORT.finditer(text):
        for part in m.group(1).split(","):
            mod = part.strip().split()[0] if part.strip() else ""
            if mod:
                suffix.update(mod_paths(mod))
    for m in _PY_FROM.finditer(text):
        mod, names = m.group(1), m.group(2).strip("() \t\n")
        name_list = [n.strip().split()[0] for n in names.replace("\n", ",").split(",") if n.strip() and n.strip() != "*"]
        dots = len(mod) - len(mod.lstrip("."))
        rest = mod[dots:]
        if dots == 0:
            suffix.update(mod_paths(rest))
            for n in name_list:
                suffix.update(mod_paths(f"{rest}.{n}"))
        else:
            base = posixpath.dirname(importer_rel)
            for _ in range(dots - 1):
                base = posixpath.dirname(base)
            mod_dir = posixpath.join(base, rest.replace(".", "/")) if rest else base
            exact.update([mod_dir + ".py", mod_dir + "/__init__.py"] if rest else [posixpath.join(base, "__init__.py")])
            for n in name_list:
                exact.update([posixpath.join(mod_dir, n) + ".py", posixpath.join(mod_dir, n, "__init__.py")])
    return {posixpath.normpath(e) for e in exact}, suffix


def _py_imports(importer_rel: str, text: str, target_rel: str) -> bool:
    exact, suffix = _py_targets(importer_rel, text)
    return target_rel in exact or any(target_rel == s or target_rel.endswith("/" + s) for s in suffix)


# --------------------------------------------------------------------------- JS/TS imports
_JS_SPEC = re.compile(
    r"""(?:\bimport\s[^'"`;]*?\bfrom\s*|\bimport\s*|\bexport\s[^'"`;]*?\bfrom\s*|\brequire\s*\(\s*)['"]([^'"\n]+)['"]""")


def _strip_json_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"(^|[^:\"'])//[^\n]*", r"\1", text)


def _aliases(root: Path, importer: Path) -> list[tuple[str, str]]:
    """(prefix, repo-relative replacement) pairs from the nearest tsconfig.json/jsconfig.json."""
    d = importer.parent
    while True:
        for name in ("tsconfig.json", "jsconfig.json"):
            cfg = d / name
            if cfg.is_file():
                try:
                    opts = json.loads(_strip_json_comments(cfg.read_text(encoding="utf-8", errors="replace")))
                    opts = opts.get("compilerOptions", {}) or {}
                except (ValueError, AttributeError):
                    return []
                base = (d / opts.get("baseUrl", ".")).resolve()
                out = []
                for pattern, targets in (opts.get("paths") or {}).items():
                    if not targets:
                        continue
                    prefix, repl = pattern.rstrip("*"), targets[0].rstrip("*")
                    try:
                        rel = (base / repl).resolve().relative_to(root.resolve()).as_posix()
                    except ValueError:
                        continue
                    out.append((prefix, rel.rstrip("/") + ("/" if repl.endswith("/") or pattern.endswith("*") else "")))
                return out
        if d == root or d.parent == d:
            return []
        d = d.parent


def _js_candidates(path: str) -> list[str]:
    path = posixpath.normpath(path)
    out = [path] + [path + e for e in JS_EXTS] + [posixpath.join(path, "index" + e) for e in JS_EXTS]
    stem, ext = posixpath.splitext(path)
    if ext in (".js", ".mjs", ".cjs"):   # TypeScript sources imported with a .js extension
        out += [stem + e for e in (".ts", ".tsx", ".mts", ".cts")]
    return out


def _js_imports(root: Path, importer: Path, text: str, target_rel: str) -> bool:
    importer_rel = importer.relative_to(root).as_posix()
    aliases = None
    for m in _JS_SPEC.finditer(text):
        spec = m.group(1)
        if spec.startswith("."):
            resolved = posixpath.join(posixpath.dirname(importer_rel), spec)
        else:
            if aliases is None:
                aliases = _aliases(root, importer)
            hit = next((repl + spec[len(prefix):] for prefix, repl in aliases if prefix and spec.startswith(prefix)), None)
            if hit is None:
                continue
            resolved = hit
        if target_rel in _js_candidates(resolved):
            return True
    return False


# --------------------------------------------------------------------------- the proxy
def _mention_line(text: str, names: Sequence[str]) -> int | None:
    pats = [re.compile(rf"(?<![\w$]){re.escape(n)}(?![\w$])") for n in names if n]
    for i, line in enumerate(text.splitlines(), 1):
        if any(p.search(line) for p in pats):
            return i
    return None


def callers_elsewhere(root: Path, target_rel: str, functions: Sequence[str], files: Sequence[Path]) -> list[dict]:
    """Evidence that another production file imports *target_rel* and names one of *functions*."""
    is_py = target_rel.lower().endswith(PY_EXTS)
    evidence = []
    for f in files:
        rel = f.relative_to(root).as_posix()
        if rel == target_rel:
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        if not (_py_imports(rel, text, target_rel) if is_py else _js_imports(root, f, text, target_rel)):
            continue
        for fn in functions:
            names = fn.split(".") if "." in fn else [fn]   # a method counts by its own or its class's name
            line = _mention_line(text, names)
            if line is not None:
                evidence.append({"function": fn, "file": rel, "line": line})
    return evidence


def analyse_pair(vuln_root: Path, fix_root: Path, files: Sequence[str], pair: str) -> PairResult:
    language = _language(files[0]) or "unknown"
    result = PairResult(pair=pair, language=language)
    cache: dict[tuple[str, ...], list[Path]] = {}
    for rel in files:
        v, f = vuln_root / rel, fix_root / rel
        lang = _language(rel)
        if lang is None or not v.is_file() or not f.is_file():
            result.skipped_files.append(rel)
            continue
        v_text = v.read_text(encoding="utf-8", errors="replace")
        f_text = f.read_text(encoding="utf-8", errors="replace")
        exts = PY_EXTS if lang == "Python" else JS_EXTS
        if exts not in cache:
            cache[exts] = source_files(vuln_root, exts)
        for lines in changed_regions(v_text.splitlines(), f_text.splitlines()):
            region = Region(file=rel, lines=lines, functions=enclosing_functions(v_text, lang, lines))
            if region.functions:
                region.evidence = callers_elsewhere(vuln_root, rel, region.functions, cache[exts])
                region.yes = bool(region.evidence)
            result.regions.append(region)
    return result


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Cross-file taint step 0: the 'called from another file' proxy.")
    p.add_argument("--manifest", type=Path, default=V2_DIR / "MANIFEST.toml")
    p.add_argument("--cache", type=Path, required=True, help="full checkouts (fetch.py --full)")
    p.add_argument("--only", nargs="+", metavar="PAIR", help="pair names (source id without -vuln/-fix)")
    p.add_argument("--out-json", type=Path, required=True)
    a = p.parse_args(argv)
    sources = {s.id: s for s in load_manifest(a.manifest)}
    pairs = a.only or sorted({sid[:-5] for sid in sources if sid.endswith("-vuln")})
    results = []
    for pair in pairs:
        src = sources[f"{pair}-vuln"]
        res = analyse_pair(a.cache / f"{pair}-vuln", a.cache / f"{pair}-fix", src.files, pair)
        print(f"{pair}: {'yes' if res.yes else 'no'} ({len(res.regions)} regions)", flush=True)
        results.append({**asdict(res), "yes": res.yes})
    a.out_json.write_text(json.dumps(results, indent=1), encoding="utf-8")
    yes = sum(1 for r in results if r["yes"])
    print(f"{yes} of {len(results)} pairs: called from another file")
    return 0


if __name__ == "__main__":
    sys.exit(main())
