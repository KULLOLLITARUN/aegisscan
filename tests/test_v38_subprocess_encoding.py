"""Tool output must be decoded as UTF-8, not the Windows code page.

Go-based tools (OSV-Scanner, Gitleaks) write raw UTF-8 JSON. Decoding it as cp1252 killed the reader
thread on one non-ASCII character, left stdout as None and crashed the whole scan (found on a real
repository's advisory text).
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from scanner.static_analysis import osv_runner

SCANNER = Path(__file__).resolve().parent.parent / "scanner"


def test_every_text_mode_subprocess_call_names_its_encoding():
    bad = [
        f"{p.relative_to(SCANNER.parent)}:{n}"
        for p in SCANNER.rglob("*.py")
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
        if re.search(r"\btext=True\b", line) and 'encoding="utf-8"' not in line
    ]
    assert not bad, f'add encoding="utf-8", errors="replace" to: {bad}'


def test_osv_passes_utf8_to_the_subprocess_and_survives_a_missing_stdout(monkeypatch, tmp_path):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, stdout=None, stderr="")

    monkeypatch.setattr(osv_runner.subprocess, "run", fake_run)
    assert osv_runner._run("osv-scanner", ["--recursive", str(tmp_path)], tmp_path) == []
    assert seen["encoding"] == "utf-8" and seen["errors"] == "replace"


def test_non_ascii_json_from_a_tool_is_read_correctly(tmp_path):
    script = tmp_path / "emit.py"
    script.write_text('import sys; sys.stdout.buffer.write("{\\"summary\\": \\"na\u00efve \u201cquote\u201d \u9ad8\\"}".encode("utf-8"))',
                      encoding="utf-8")
    proc = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert "na\u00efve" in proc.stdout and "\u9ad8" in proc.stdout
