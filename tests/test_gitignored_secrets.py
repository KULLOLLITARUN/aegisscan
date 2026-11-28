"""Secrets in gitignored files (a local .env) are not reported; tracked ones still are."""
import subprocess
from pathlib import Path

from scanner.static_analysis.gitleaks_runner import run_gitleaks

SECRET = 'jwt_secret = "abcdefghijkl1234"\n'


def _git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True)


def test_gitignored_file_skipped_without_git(tmp_path: Path):
    (tmp_path / ".gitignore").write_text("local.env\n")
    (tmp_path / "local.env").write_text(SECRET)
    (tmp_path / "app.py").write_text(SECRET)
    found = {f.file_path.name for f in run_gitleaks(tmp_path)}
    assert "app.py" in found and "local.env" not in found


def test_gitignored_file_skipped_in_git_repo(tmp_path: Path):
    _git(tmp_path, "init", "-q")
    (tmp_path / ".gitignore").write_text("local.env\n")
    (tmp_path / "local.env").write_text(SECRET)
    (tmp_path / "app.py").write_text(SECRET)
    found = {f.file_path.name for f in run_gitleaks(tmp_path)}
    assert "app.py" in found and "local.env" not in found
