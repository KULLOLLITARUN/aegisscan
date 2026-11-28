"""Ignore sources beyond .gitignore: .aegisscanignore and git's local .git/info/exclude.

Vendored or third-party code (a folder of installed skills, say) must be excludable from a scan
without changing what git tracks, and a file git itself ignores locally must not be scanned.
"""
from pathlib import Path

from scanner.ingestion.crawler import AEGIS_IGNORE_FILE, WorkspaceCrawler
from scanner.static_analysis.gitleaks_runner import run_gitleaks


def _names(root: Path) -> set[str]:
    return {p.relative_to(root.resolve()).as_posix() for p in WorkspaceCrawler(root).crawl().discovered}


def _tree(root: Path, *files: str) -> None:
    for name in files:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x = 1\n", encoding="utf-8")


def test_aegisscanignore_excludes_a_folder_and_a_pattern(tmp_path: Path) -> None:
    _tree(tmp_path, "app.py", "vendored/lib.py", "notes.tmp")
    (tmp_path / AEGIS_IGNORE_FILE).write_text("# third-party code\nvendored/\n*.tmp\n", encoding="utf-8")
    assert "app.py" in _names(tmp_path)
    assert "vendored/lib.py" not in _names(tmp_path)
    assert "notes.tmp" not in _names(tmp_path)


def test_ignored_files_are_counted_as_ignored(tmp_path: Path) -> None:
    _tree(tmp_path, "app.py", "vendored/lib.py")
    (tmp_path / AEGIS_IGNORE_FILE).write_text("vendored/\n", encoding="utf-8")
    assert WorkspaceCrawler(tmp_path).crawl().ignored_count >= 1


def test_git_info_exclude_is_honoured_in_a_repo(tmp_path: Path) -> None:
    _tree(tmp_path, "app.py", ".claude/skills/s.py")
    (tmp_path / ".git" / "info").mkdir(parents=True)
    (tmp_path / ".git" / "info" / "exclude").write_text(".claude/skills/\n", encoding="utf-8")
    names = _names(tmp_path)
    assert "app.py" in names
    assert ".claude/skills/s.py" not in names


def test_info_exclude_is_not_read_when_there_is_no_git_folder(tmp_path: Path) -> None:
    # A stray "info/exclude" in a plain folder is just data, not an ignore file.
    _tree(tmp_path, "app.py", "keep/k.py")
    (tmp_path / "info").mkdir()
    (tmp_path / "info" / "exclude").write_text("keep/\n", encoding="utf-8")
    assert "keep/k.py" in _names(tmp_path)


def test_a_nested_aegisscanignore_only_applies_below_its_folder(tmp_path: Path) -> None:
    _tree(tmp_path, "a/skip.py", "a/keep.txt", "b/skip.py")
    (tmp_path / "a" / AEGIS_IGNORE_FILE).write_text("skip.py\n", encoding="utf-8")
    names = _names(tmp_path)
    assert "a/skip.py" not in names
    assert "b/skip.py" in names
    assert "a/keep.txt" in names


def test_aegisscanignore_can_reinclude_something_gitignore_excluded(tmp_path: Path) -> None:
    _tree(tmp_path, "logs/a.log", "logs/important.log")
    (tmp_path / ".gitignore").write_text("*.log\n", encoding="utf-8")
    (tmp_path / AEGIS_IGNORE_FILE).write_text("!important.log\n", encoding="utf-8")
    names = _names(tmp_path)
    assert "logs/important.log" in names
    assert "logs/a.log" not in names


def test_a_repo_without_any_ignore_file_is_unchanged(tmp_path: Path) -> None:
    _tree(tmp_path, "app.py", "pkg/mod.py")
    assert _names(tmp_path) == {"app.py", "pkg/mod.py"}


def test_secrets_in_scanner_excluded_files_are_not_reported(tmp_path: Path) -> None:
    secret = 'jwt_secret = "abcdefghijkl1234"\n'
    (tmp_path / "app.py").write_text(secret, encoding="utf-8")
    (tmp_path / "vendored").mkdir()
    (tmp_path / "vendored" / "lib.py").write_text(secret, encoding="utf-8")
    (tmp_path / AEGIS_IGNORE_FILE).write_text("vendored/\n", encoding="utf-8")
    found = {f.file_path.name for f in run_gitleaks(tmp_path)}
    assert "app.py" in found
    assert "lib.py" not in found
