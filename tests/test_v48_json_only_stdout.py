"""With --json, stdout holds the JSON and nothing else: status messages go to stderr.

`--json` together with --fail-on, --html, --sarif, --fix-prompts or --save-baseline printed their
messages into the same stream, so the redirected file was not valid JSON.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MESSAGES = ("HTML report generated", "Fix prompts written", "SARIF report generated", "Baseline saved", "[CI GATE]")


def _scan(tmp_path, *extra):
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    (target / "notes.txt").write_text("nothing here\n", encoding="utf-8")
    command = [sys.executable, str(ROOT / "main.py"), str(target), "--static-only", "--fail-on", "security:high",
               "--html", str(tmp_path / "r.html"), "--sarif", str(tmp_path / "r.sarif"),
               "--fix-prompts", str(tmp_path / "p.md"), "--save-baseline", str(tmp_path / "b.json"), *extra]
    return subprocess.run(command, capture_output=True, text=True, encoding="utf-8", cwd=ROOT, check=True)


def test_json_stdout_is_only_json_and_the_messages_move_to_stderr(tmp_path):
    done = _scan(tmp_path, "--json")
    assert "findings" in json.loads(done.stdout)
    for message in MESSAGES:
        assert message in done.stderr


def test_without_json_the_messages_stay_on_stdout(tmp_path):
    done = _scan(tmp_path)
    for message in MESSAGES:
        assert message in done.stdout
