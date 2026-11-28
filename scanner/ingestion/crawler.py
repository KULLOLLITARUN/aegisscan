"""
WorkspaceCrawler — walks a directory tree with pathlib and respects .gitignore.

Design rules (plan §2):
- Pure discovery layer: no imports of Semgrep, Groq, security, or optimization.
- No config.py in V0; hardcoded defaults live here as named constants.
- Graceful degradation: PermissionError on any entry is logged and skipped —
  the crawler always returns a valid (possibly partial) result.
- Nested .gitignore: specs accumulate as we descend so each directory's rules
  apply to everything beneath it.
- Symlinks are skipped to prevent cycles and out-of-tree traversal.
"""
from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

import pathspec

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Hardcoded defaults  (no config.py until a real config need exists — V1+)
# ---------------------------------------------------------------------------

#: Directories always excluded regardless of .gitignore rules.
ALWAYS_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git", ".hg", ".svn",
        "node_modules",
        "venv", ".venv", "env",
        "__pycache__",
        "dist", "build",
        ".tox", ".eggs",
        ".mypy_cache", ".pytest_cache", ".ruff_cache",
        ".next", ".nuxt", ".output",
        "vendor", "bower_components",
        ".gradle", "target",        # Java / Rust build output
        "out",
        ".idea", ".vscode",
        "coverage", "htmlcov",
        "site-packages",
    }
)


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------

@dataclass
class CrawlResult:
    """Paths discovered by the crawler plus run statistics."""

    root: Path
    discovered: list[Path] = field(default_factory=list)
    ignored_count: int = 0      # dirs/files excluded (no deep-count inside dirs)

    @property
    def total_seen(self) -> int:
        return len(self.discovered) + self.ignored_count


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

#: A scanner-only ignore file with .gitignore syntax: exclude vendored or third-party code from
#: AegisScan without changing what git tracks.
AEGIS_IGNORE_FILE = ".aegisscanignore"


def _read_patterns(file: Path) -> list[str] | None:
    """The pattern lines of one ignore file, or None when it is missing or unreadable."""
    try:
        # is_file() itself raises PermissionError inside a directory we may not search
        if not file.is_file():
            return None
        text = file.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        log.warning("Could not read %s: %s", file, exc)
        return None
    # Strip blank lines and pure-comment lines for cleaner parsing
    return [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def _load_aegis_ignore(directory: Path) -> pathspec.PathSpec | None:
    """Parse only the scanner-specific .aegisscanignore in *directory*, or None."""
    lines = _read_patterns(directory / AEGIS_IGNORE_FILE)
    return pathspec.PathSpec.from_lines("gitignore", lines) if lines is not None else None


def _load_gitignore(directory: Path) -> pathspec.PathSpec | None:
    """Parse the ignore rules that apply from *directory* down and return a PathSpec, or None.

    Sources, lowest priority first (a later "!pattern" can re-include an earlier match):
      1. .git/info/exclude, git's local-only ignore file (only where *directory* is a repo root)
      2. .gitignore
      3. .aegisscanignore
    """
    sources = [directory / ".gitignore", directory / AEGIS_IGNORE_FILE]
    try:
        if (directory / ".git").is_dir():
            sources.insert(0, directory / ".git" / "info" / "exclude")
    except OSError as exc:
        log.warning("Could not look for .git in %s: %s", directory, exc)

    found = [lines for lines in (_read_patterns(src) for src in sources) if lines is not None]
    if not found:
        return None
    return pathspec.PathSpec.from_lines("gitignore", [ln for lines in found for ln in lines])


def _is_gitignored(
    path: Path,
    specs: list[tuple[Path, pathspec.PathSpec]],
) -> bool:
    """Return True if *path* matches any accumulated .gitignore spec."""
    for spec_root, spec in specs:
        try:
            rel = path.relative_to(spec_root)
        except ValueError:
            continue
        rel_str = rel.as_posix()
        # pathspec expects trailing slash for directories
        if path.is_dir():
            rel_str += "/"
        if spec.match_file(rel_str):
            return True
    return False


def paths_matched_by_ignore_files(
    paths: Iterable[str],
    root: Path,
    load_spec: Callable[[Path], pathspec.PathSpec | None] = _load_gitignore,
) -> set[str]:
    """The *paths* excluded by the ignore files that *load_spec* finds, from *root* down to each file.

    This is how a tool's findings are held to the same rules the crawler applies to discovery:
    Bandit and Semgrep scan the whole folder themselves and know nothing about .gitignore.
    Paths outside *root* are never matched.
    """
    root = root.resolve()
    cache: dict[Path, pathspec.PathSpec | None] = {}
    matched: set[str] = set()
    for p in paths:
        path = Path(p).resolve()
        specs = _specs_along(path, root, cache, load_spec)
        if specs and _is_gitignored(path, specs):
            matched.add(p)
    return matched


def _specs_along(
    path: Path,
    root: Path,
    cache: dict[Path, pathspec.PathSpec | None],
    load_spec: Callable[[Path], pathspec.PathSpec | None],
) -> list[tuple[Path, pathspec.PathSpec]]:
    """The ignore specs of every folder from *root* down to *path*'s folder; [] if *path* is outside *root*."""
    try:
        rel_parts = path.relative_to(root).parts[:-1]
    except ValueError:
        return []
    specs: list[tuple[Path, pathspec.PathSpec]] = []
    directory = root
    for part in ("", *rel_parts):
        directory = directory / part if part else directory
        if directory not in cache:
            cache[directory] = load_spec(directory)
        spec = cache[directory]
        if spec is not None:
            specs.append((directory, spec))
    return specs


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

class WorkspaceCrawler:
    """
    Walks a target directory, returning every non-ignored regular file.

    Usage::

        result = WorkspaceCrawler(Path("./my-repo")).crawl()
        for path in result.discovered:
            info = FileClassifier().classify(path)
    """

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def crawl(self) -> CrawlResult:
        """Walk the tree and return a CrawlResult."""
        result = CrawlResult(root=self.root)
        for item in self._walk(self.root, gitignore_specs=[]):
            if item is None:
                result.ignored_count += 1
            else:
                result.discovered.append(item)
        return result

    # ------------------------------------------------------------------
    # Internal walk — yields Path for discovered files, None for ignored
    # ------------------------------------------------------------------

    def _walk(
        self,
        directory: Path,
        gitignore_specs: list[tuple[Path, pathspec.PathSpec]],
    ) -> Iterator[Path | None]:
        # Accumulate .gitignore rules at this level
        local_spec = _load_gitignore(directory)
        if local_spec is not None:
            gitignore_specs = [*gitignore_specs, (directory, local_spec)]

        try:
            entries = sorted(directory.iterdir())
        except PermissionError as exc:
            log.warning("Permission denied reading directory %s: %s", directory, exc)
            return

        for entry in entries:
            # Skip symlinks to avoid cycles / out-of-tree traversal
            if entry.is_symlink():
                log.debug("Skipping symlink: %s", entry)
                yield None
                continue

            # Hard ignore-list for well-known non-source directories
            if entry.is_dir() and entry.name in ALWAYS_IGNORED_DIRS:
                log.debug("Skipping always-ignored dir: %s", entry)
                yield None
                continue

            # .gitignore rules (nested, accumulated from root downward)
            if _is_gitignored(entry, gitignore_specs):
                log.debug("Gitignored: %s", entry)
                yield None
                continue

            if entry.is_dir():
                yield from self._walk(entry, gitignore_specs)
            elif entry.is_file():
                yield entry
            # Anything else (sockets, devices, etc.) is silently skipped
