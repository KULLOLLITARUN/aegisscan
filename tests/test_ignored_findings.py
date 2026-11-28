"""Findings in files the scan excludes are dropped, whichever tool reported them.

Bandit and Semgrep scan the whole folder themselves, so a vendored or gitignored folder used to
produce findings even though the crawler skipped it (this is how third-party code under
.claude/skills/ lowered the project's own score). Committed secrets are the one exception.
"""
import subprocess
from pathlib import Path

from scanner.ingestion.crawler import AEGIS_IGNORE_FILE
from scanner.static_analysis.runner import run_all_tools

VULNERABLE = "import subprocess\nsubprocess.call(user_input, shell=True)\n"  # Bandit B602
SECRET = 'jwt_secret = "abcdefghijkl1234"\n'


def _files_with_findings(root: Path) -> set[str]:
    findings, _tools = run_all_tools(root, privacy="strict")
    return {f.file_path.resolve().relative_to(root.resolve()).as_posix() for f in findings}


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_a_vulnerable_file_is_reported_when_nothing_excludes_it(tmp_path: Path) -> None:
    _write(tmp_path, "vendored/lib.py", VULNERABLE)
    assert "vendored/lib.py" in _files_with_findings(tmp_path)


def test_aegisscanignore_hides_findings_from_every_tool(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", VULNERABLE)
    _write(tmp_path, "vendored/lib.py", VULNERABLE)
    _write(tmp_path, "vendored/keys.py", SECRET)
    (tmp_path / AEGIS_IGNORE_FILE).write_text("vendored/\n", encoding="utf-8")
    flagged = _files_with_findings(tmp_path)
    assert "app.py" in flagged
    assert not any(name.startswith("vendored/") for name in flagged)


def test_gitignored_folder_findings_are_dropped(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", VULNERABLE)
    _write(tmp_path, "generated/out.py", VULNERABLE)
    (tmp_path / ".gitignore").write_text("generated/\n", encoding="utf-8")
    flagged = _files_with_findings(tmp_path)
    assert "app.py" in flagged
    assert "generated/out.py" not in flagged


def test_a_nested_ignore_file_only_covers_its_own_folder(tmp_path: Path) -> None:
    _write(tmp_path, "a/skip.py", VULNERABLE)
    _write(tmp_path, "b/skip.py", VULNERABLE)
    (tmp_path / "a" / AEGIS_IGNORE_FILE).write_text("skip.py\n", encoding="utf-8")
    flagged = _files_with_findings(tmp_path)
    assert "a/skip.py" not in flagged
    assert "b/skip.py" in flagged


def test_a_committed_secret_in_a_gitignored_path_is_still_reported(tmp_path: Path) -> None:
    # Git knows the file is tracked, so it is not "ignored" and the leak must still be reported.
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True, capture_output=True)
    _write(tmp_path, "settings.py", SECRET)
    (tmp_path / ".gitignore").write_text("settings.py\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "-f", "settings.py"], check=True, capture_output=True)
    assert "settings.py" in _files_with_findings(tmp_path)


def test_an_untracked_gitignored_secret_is_not_reported(tmp_path: Path) -> None:
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True, capture_output=True)
    _write(tmp_path, "local.py", SECRET)
    (tmp_path / ".gitignore").write_text("local.py\n", encoding="utf-8")
    assert "local.py" not in _files_with_findings(tmp_path)
