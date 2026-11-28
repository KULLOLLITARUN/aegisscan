"""Masks and template slots are not secrets; weak real values still are. Masking keeps the quotes.

A report that quotes an earlier finding ("password: '[REDACTED]'") used to be flagged by the
built-in secret scanner as a new hardcoded password.
"""
import re
from pathlib import Path

import pytest

from scanner.static_analysis.gitleaks_runner import (
    _SECRET_PATTERNS,
    _is_placeholder,
    _mask_match,
    _run_python_secret_scanner,
)


@pytest.mark.parametrize(
    "value",
    ["[REDACTED]", "REDACTED", "redacted", " [ Redacted ] ", "'[REDACTED]'", "****", "********", "xxxx", "XXXXXXXX",
     "<password>", "<your-secret-here>", "${DB_PASSWORD}", "{{ db_password }}", "...."],
)
def test_masks_and_template_slots_are_placeholders(value: str) -> None:
    assert _is_placeholder(value)


@pytest.mark.parametrize(
    "value",
    ["", "   ", "changeme", "hunter2hunter2", "password123", "Redacted-but-real-1", "xxx", "**", "abc<def>ghi", "p@ss{word}"],
)
def test_real_or_weak_values_are_not_placeholders(value: str) -> None:
    assert not _is_placeholder(value)


def _scan(tmp_path: Path, text: str) -> list[str]:
    (tmp_path / "doc.py").write_text(text, encoding="utf-8")
    return [f.issue_type for f in _run_python_secret_scanner(tmp_path, None, frozenset())]


def test_a_quoted_mask_is_not_reported_as_a_password(tmp_path: Path) -> None:
    assert _scan(tmp_path, "Possible hardcoded password: '[REDACTED]'\n") == []
    assert _scan(tmp_path, 'api_secret = "<your-secret-here>"\n') == []
    assert _scan(tmp_path, 'password = "${DB_PASSWORD}"\n') == []


def test_a_real_looking_password_is_still_reported(tmp_path: Path) -> None:
    assert _scan(tmp_path, 'password = "changeme1"\n') == ["Hardcoded Password String"]
    assert _scan(tmp_path, 'jwt_secret = "abcdefghijkl1234"\n') == ["Hardcoded Secret / JWT Key"]


def _masked(line: str) -> str:
    for pattern, _name, _severity in _SECRET_PATTERNS:
        match = re.search(pattern, line)
        if match:
            return _mask_match(line, match)
    raise AssertionError(f"no pattern matched {line!r}")


def test_masking_hides_the_value_and_keeps_the_quotes() -> None:
    # The quote-matching regex once held a control character instead of a backreference, so the
    # quoted-string branch never ran and the quotes were lost.
    assert _masked('password = "hunter2hunter2"') == 'password = "[REDACTED]"'
    assert _masked("jwt_secret = 'abcdefghijkl1234'") == "jwt_secret = '[REDACTED]'"
    assert _masked('conn = mysqli("h", "u", "s3cr3tpass")') == 'conn = mysqli("h", "u", "[REDACTED]")'
    assert _masked("Server=a;Password=hunter2hunter2;") == "Server=a;Password=[REDACTED];"


def test_a_secret_value_never_survives_masking() -> None:
    for line, secret in [
        ('password = "hunter2hunter2"', "hunter2hunter2"),
        ('x = "AKIAIOSFODNN7EXAMPLE"', "AKIAIOSFODNN7EXAMPLE"),
        ('conn = mysqli("h", "u", "s3cr3tpass")', "s3cr3tpass"),
    ]:
        assert secret not in _masked(line)
