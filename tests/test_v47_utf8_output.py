"""Redirected or piped output must be UTF-8, not the Windows code page.

`aegisscan <folder> --static-only --json > out.json` wrote cp1252 bytes (0x97 for a dash), so the file
could not be read back as UTF-8.
"""
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import main

TEXT = "café — x"   # both characters exist in cp1252, with bytes that are invalid UTF-8


def _stream(tty: bool = False) -> io.TextIOWrapper:
    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", newline="")
    stream.isatty = lambda: tty
    return stream


@pytest.fixture
def no_io_env(monkeypatch):
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)


@pytest.mark.parametrize("name", ["stdout", "stderr"])
def test_redirected_streams_are_written_as_utf8(name, monkeypatch, no_io_env):
    stream = _stream()
    monkeypatch.setattr(sys, name, stream)
    main._make_console_safe()
    stream.write(TEXT)
    stream.flush()
    assert stream.buffer.getvalue() == TEXT.encode("utf-8")


def test_a_console_keeps_its_own_encoding(monkeypatch, no_io_env):
    stream = _stream(tty=True)
    monkeypatch.setattr(sys, "stdout", stream)
    main._make_console_safe()
    assert stream.encoding == "cp1252" and stream.errors == "replace"


def test_pythonioencoding_is_respected(monkeypatch):
    stream = _stream()
    monkeypatch.setenv("PYTHONIOENCODING", "cp1252")
    monkeypatch.setattr(sys, "stdout", stream)
    main._make_console_safe()
    assert stream.encoding == "cp1252"


def test_redirected_json_from_the_cli_is_utf8(tmp_path):
    target = tmp_path / TEXT
    target.mkdir()
    (target / "notes.txt").write_text("nothing here\n", encoding="utf-8")
    root = Path(__file__).resolve().parent.parent
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    out = tmp_path / "out.json"
    with out.open("wb") as handle:
        subprocess.run([sys.executable, str(root / "main.py"), str(target), "--static-only", "--json"],
                       stdout=handle, stderr=subprocess.PIPE, cwd=root, env=env, check=True)
    data = json.loads(out.read_bytes().decode("utf-8"))
    assert data["target_path"].endswith(TEXT)
