"""
The libraries a flagged file uses, with the versions the project declares (docs/FIX_PROMPTS_DESIGN.md, item 5).

A fix prompt can then say "this file uses flask 2.3.3", so the agent picks the API that exists in that
version. Only libraries the file itself imports are listed (not every dependency), from the manifest
nearest to the file inside the scanned folder:

* Python: requirements*.txt, pyproject.toml (PEP 621 and Poetry); exact versions from poetry.lock / uv.lock;
* JavaScript / TypeScript: package.json; exact versions from package-lock.json;
* Go: go.mod.

Static only: files are read, never executed; nothing leaves the machine. Only these fixed file names are
opened, only inside the scanned folder (symlinks that leave it are refused), with size limits. A file that
cannot be read or parsed gives no libraries, never an error.
"""
from __future__ import annotations

import ast
import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

MAX_LIBRARIES = 8
_MAX_MANIFEST_BYTES = 2 * 1024 * 1024
_MAX_LOCK_BYTES = 20 * 1024 * 1024
_MAX_SOURCE_BYTES = 2 * 1024 * 1024

_PY = {".py"}
_JS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}
_GO = {".go"}

# Import names that differ from the distribution name on PyPI (common cases only).
_PY_ALIASES = {
    "yaml": "pyyaml", "bs4": "beautifulsoup4", "pil": "pillow", "sklearn": "scikit-learn",
    "cv2": "opencv-python", "jwt": "pyjwt", "dateutil": "python-dateutil", "dotenv": "python-dotenv",
    "crypto": "pycryptodome", "magic": "python-magic", "attr": "attrs", "jose": "python-jose",
    "multipart": "python-multipart", "ldap": "python-ldap", "serial": "pyserial", "zmq": "pyzmq",
    "git": "gitpython", "docx": "python-docx", "OpenSSL": "pyopenssl", "nacl": "pynacl",
}

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([<>=!~][^;#\s]*(?:\s*,\s*[<>=!~][^;#\s]*)*)?")
_JS_IMPORT = re.compile(
    r"""(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|^\s*import\s+)['"]([^'"\s]+)['"]""", re.MULTILINE)
_GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([A-Za-z0-9.\-_~/]+\.[A-Za-z0-9.\-_~/]+)\s+(v[0-9][^\s/]*)", re.MULTILINE)
_GO_IMPORT_BLOCK = re.compile(r"^import\s*\(([^)]*)\)", re.MULTILINE | re.DOTALL)
_GO_IMPORT_LINE = re.compile(r'^import\s+(?:[A-Za-z_.]+\s+)?"([^"]+)"', re.MULTILINE)
_QUOTED = re.compile(r'"([^"]+)"')


@dataclass(frozen=True)
class Libraries:
    manifest: str                     # relative to the scanned folder, e.g. "requirements.txt"
    items: tuple[tuple[str, str], ...]   # (name, version or constraint; "" when none is declared)


def _norm(name: str) -> str:
    """PEP 503 name: lower case, runs of - _ . become one -."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _read(path: Path, root: Path, limit: int) -> str | None:
    """The file's text when it is a regular file inside *root* and under *limit* bytes, else None."""
    try:
        real = path.resolve()
        real.relative_to(root.resolve())
        if not real.is_file() or real.stat().st_size > limit:
            return None
        return real.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None


# ---- what the file imports ---------------------------------------------------------------------

def _python_imports(text: str) -> list[str]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    out: list[str] = []
    for node in ast.walk(tree):
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else (
            [node.module] if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module else [])
        for name in names:
            top = name.split(".")[0]
            if top not in out:
                out.append(top)
    return out


def _js_imports(text: str) -> list[str]:
    out: list[str] = []
    for spec in _JS_IMPORT.findall(text):
        if spec.startswith((".", "/", "node:")):
            continue
        parts = spec.split("/")
        name = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
        if name not in out:
            out.append(name)
    return out


def _go_imports(text: str) -> list[str]:
    out = [m for block in _GO_IMPORT_BLOCK.findall(text) for m in _QUOTED.findall(block)]
    out += _GO_IMPORT_LINE.findall(text)
    return list(dict.fromkeys(out))


# ---- what the project declares -----------------------------------------------------------------

def _python_declared(folder: Path, root: Path) -> tuple[str, dict[str, str]] | None:
    declared: dict[str, str] = {}
    manifest = None
    py = _read(folder / "pyproject.toml", root, _MAX_MANIFEST_BYTES)
    if py is not None:
        try:
            data = tomllib.loads(py)
        except tomllib.TOMLDecodeError:
            data = {}
        deps = (data.get("project") or {}).get("dependencies") or []
        for dep in deps if isinstance(deps, list) else []:
            m = _REQ_LINE.match(dep) if isinstance(dep, str) else None
            if m:
                declared[_norm(m.group(1))] = (m.group(2) or "").replace(" ", "")
        poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
        for name, spec in poetry.items() if isinstance(poetry, dict) else []:
            if name.lower() != "python":
                version = spec if isinstance(spec, str) else (spec.get("version", "") if isinstance(spec, dict) else "")
                declared[_norm(name)] = str(version)
        if declared:
            manifest = "pyproject.toml"
    for req in sorted(folder.glob("requirements*.txt")):
        text = _read(req, root, _MAX_MANIFEST_BYTES)
        if text is None:
            continue
        for line in text.splitlines():
            m = _REQ_LINE.match(line)
            if m and not line.lstrip().startswith(("-", "#")) and "://" not in line:
                declared.setdefault(_norm(m.group(1)), (m.group(2) or "").replace(" ", ""))
        manifest = manifest or req.name
    if not declared or manifest is None:   # a manifest is always named when something was declared
        return None
    for lock in ("poetry.lock", "uv.lock"):
        text = _read(folder / lock, root, _MAX_LOCK_BYTES)
        if text is None:
            continue
        try:
            packages = tomllib.loads(text).get("package") or []
        except tomllib.TOMLDecodeError:
            continue
        for pkg in packages if isinstance(packages, list) else []:
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and _norm(pkg["name"]) in declared:
                declared[_norm(pkg["name"])] = str(pkg.get("version", ""))
        manifest = f"{manifest} + {lock}"
        break
    return manifest, declared


def _js_declared(folder: Path, root: Path) -> tuple[str, dict[str, str]] | None:
    text = _read(folder / "package.json", root, _MAX_MANIFEST_BYTES)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    declared: dict[str, str] = {}
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        section = data.get(key) if isinstance(data, dict) else None
        for name, spec in section.items() if isinstance(section, dict) else []:
            if isinstance(name, str) and isinstance(spec, str):
                declared.setdefault(name, spec)
    if not declared:
        return None
    manifest = "package.json"
    lock = _read(folder / "package-lock.json", root, _MAX_LOCK_BYTES)
    if lock is not None:
        try:
            packages = json.loads(lock).get("packages") or {}
        except (ValueError, AttributeError):
            packages = {}
        found = False
        for name in declared:
            entry = packages.get(f"node_modules/{name}") if isinstance(packages, dict) else None
            if isinstance(entry, dict) and isinstance(entry.get("version"), str):
                declared[name] = entry["version"]
                found = True
        if found:
            manifest = "package.json + package-lock.json"
    return manifest, declared


def _go_declared(folder: Path, root: Path) -> tuple[str, dict[str, str]] | None:
    text = _read(folder / "go.mod", root, _MAX_MANIFEST_BYTES)
    if text is None:
        return None
    declared = dict(_GO_REQUIRE.findall(text))
    return ("go.mod", declared) if declared else None


# ---- matching ----------------------------------------------------------------------------------

def _py_match(imports: list[str], declared: dict[str, str]) -> list[tuple[str, str]]:
    out = []
    for name in imports:
        candidates = [_PY_ALIASES.get(name, _PY_ALIASES.get(name.lower(), "")), _norm(name)]
        hit = next((c for c in candidates if c and c in declared), None)
        if hit is None:   # psycopg2 -> psycopg2-binary and similar
            hit = next((d for d in declared if d.startswith(_norm(name) + "-")), None)
        if hit and (hit, declared[hit]) not in out:
            out.append((hit, declared[hit]))
    return out


def _go_match(imports: list[str], declared: dict[str, str]) -> list[tuple[str, str]]:
    out = []
    for imp in imports:
        hit = max((m for m in declared if imp == m or imp.startswith(m + "/")), key=len, default=None)
        if hit and (hit, declared[hit]) not in out:
            out.append((hit, declared[hit]))
    return out


def _nearest(file: Path, root: Path, reader) -> tuple[Path, tuple[str, dict[str, str]]] | None:
    """Walk up from the file's folder to *root* and return the first folder whose manifest parses."""
    try:
        folder = file.resolve().parent
        top = root.resolve()
        folder.relative_to(top)
    except (OSError, ValueError):
        return None
    while True:
        found = reader(folder, top)
        if found:
            return folder, found
        if folder == top:
            return None
        folder = folder.parent


def libraries_for(file: Path, root: Path) -> Libraries | None:
    """The libraries *file* imports, with the versions declared by the nearest manifest; None when unknown."""
    suffix = file.suffix.lower()
    match: Callable[[list[str], dict[str, str]], list[tuple[str, str]]]
    if suffix in _PY:
        reader, parse, match = _python_declared, _python_imports, _py_match
    elif suffix in _JS:
        reader, parse, match = _js_declared, _js_imports, lambda imps, dec: [(i, dec[i]) for i in imps if i in dec]
    elif suffix in _GO:
        reader, parse, match = _go_declared, _go_imports, _go_match
    else:
        return None
    source = _read(file, root, _MAX_SOURCE_BYTES)
    if source is None:
        return None
    imports = parse(source)
    if not imports:
        return None
    found = _nearest(file, root, reader)
    if found is None:
        return None
    folder, (manifest, declared) = found
    items = match(imports, declared)[:MAX_LIBRARIES]
    if not items:
        return None
    rel = folder.relative_to(root.resolve()).as_posix()
    names = " + ".join(f"{rel}/{m}" if rel != "." else m for m in manifest.split(" + "))
    return Libraries(manifest=names, items=tuple(items))
