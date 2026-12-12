"""SARIF results carry the finding fingerprint in partialFingerprints so code-hosting tools can dedupe by it."""
import json
from pathlib import Path

import main
from scanner.reporting.sarif_report import generate_sarif

CODE = "import subprocess\nsubprocess.call(user_input, shell=True)\n"   # Bandit B602


def _sarif(root: Path, out: Path) -> list[dict]:
    result, _f, _g = main.run(root, static_only=True, privacy="strict", record_history=False)
    generate_sarif(result, out)
    return json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]


def test_every_result_carries_the_finding_fingerprint(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(CODE, encoding="utf-8")
    result, _f, _g = main.run(tmp_path, static_only=True, privacy="strict", record_history=False)
    out = tmp_path.parent / (tmp_path.name + "-a.sarif")
    generate_sarif(result, out)
    results = json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]
    assert results
    assert [r["partialFingerprints"]["aegisscan/v1"] for r in results] == [f.fingerprint for f in result.findings]


def test_the_sarif_fingerprint_is_the_same_on_two_scans(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(CODE, encoding="utf-8")
    one = _sarif(tmp_path, tmp_path.parent / (tmp_path.name + "-1.sarif"))
    two = _sarif(tmp_path, tmp_path.parent / (tmp_path.name + "-2.sarif"))
    assert [r["partialFingerprints"] for r in one] == [r["partialFingerprints"] for r in two]


def test_a_finding_without_a_fingerprint_gets_no_empty_entry() -> None:
    from scanner.models.finding import Finding, Severity
    from scanner.reporting.sarif_report import _result_from_finding
    f = Finding(file_path=Path("main.py"), issue_type="Command Injection", category="injection",
                severity=Severity.HIGH, line_start=1, line_end=1, confidence=0.9, evidence="os.system(x)", explanation="x",
                rule_source="bandit")
    assert "partialFingerprints" not in _result_from_finding(f, Path("."))
