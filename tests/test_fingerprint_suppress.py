"""Findings carry a fingerprint, and [[suppress]] in .aegisscan.toml hides one by it (a reason is required)."""
from pathlib import Path

import main
from scanner.config import load_config

CODE = "import subprocess\nsubprocess.call(user_input, shell=True)\n"   # Bandit B602


def _scan(root: Path):
    result, _files, _groups = main.run(root, static_only=True, privacy="strict", record_history=False)
    return result


def test_suppress_entries_need_a_hex_fingerprint_and_a_reason(tmp_path: Path) -> None:
    (tmp_path / ".aegisscan.toml").write_text(
        '[[suppress]]\nfingerprint = "3F9A1C07D2B84E55"\nreason = "  reviewed   by us "\n'
        '[[suppress]]\nfingerprint = "3f9a1c07d2b84e56"\n'                       # no reason
        '[[suppress]]\nfingerprint = "not-a-fingerprint"\nreason = "x"\n',       # bad id
        encoding="utf-8")
    assert load_config(tmp_path).suppressions == (("3f9a1c07d2b84e55", "reviewed by us"),)


def test_findings_have_a_fingerprint_and_suppress_hides_exactly_that_one(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(CODE, encoding="utf-8")
    first = _scan(tmp_path)
    assert first.findings and all(f.fingerprint and len(f.fingerprint) == 16 for f in first.findings)
    target = first.findings[0]
    (tmp_path / ".aegisscan.toml").write_text(
        f'[[suppress]]\nfingerprint = "{target.fingerprint}"\nreason = "test"\n', encoding="utf-8")
    second = _scan(tmp_path)
    assert target.fingerprint not in {f.fingerprint for f in second.findings}
    assert len(second.findings) == len(first.findings) - 1
    assert second.findings_suppressed >= 1


def test_the_fingerprint_is_the_same_on_every_scan(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(CODE, encoding="utf-8")
    assert [f.fingerprint for f in _scan(tmp_path).findings] == [f.fingerprint for f in _scan(tmp_path).findings]
