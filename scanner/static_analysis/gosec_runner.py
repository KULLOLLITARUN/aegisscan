"""
gosec runner: Go security analysis (pattern rules and SSA taint analysis), normalised to Finding.

gosec loads the code through the Go toolchain (``go list``), so both ``gosec`` and ``go`` must be on
PATH. Scanned code is untrusted, so the toolchain is locked down: it may not download a different
Go version (GOTOOLCHAIN=local), modules (GOPROXY=off) or use a checksum server (GOSUMDB=off), and it
does not run the C toolchain (CGO_ENABLED=0). ``go list`` reads files and never runs the project's
code. A module whose dependencies are not already in the local module cache is type-checked
partially; gosec then reports what it can, so a project with unfetched dependencies can yield fewer
findings, never wrong ones.

Vetting (2026-12-05): gosec v2.30.0, Apache-2.0, signed release binary (cosign key unchanged since
2022, signature and checksum verified before install), no telemetry. Its optional AI autofix
(``-ai-api-provider``) is never passed.

Audit notes: which rule ids only flag a dangerous API by its presence is fixed here, by what each
rule checks, before any score was looked at (see scanner/static_analysis/audit.py for the idea).
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from collections.abc import Iterable
from pathlib import Path

from scanner.models.cwe import parse_cwe
from scanner.models.finding import Finding, Severity
from scanner.static_analysis import status
from scanner.static_analysis.audit import as_audit

log = logging.getLogger(__name__)

TIMEOUT_S = 600   # the first run on a machine builds Go's standard-library cache (about 2 minutes)

_SEVERITY = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
# Same heuristic mapping as Bandit's; not calibrated for gosec.
_CONFIDENCE = {"HIGH": 0.85, "MEDIUM": 0.65, "LOW": 0.45}

# Not a security finding: unchecked errors. Very frequent, and left out entirely.
EXCLUDED_RULES = ("G104",)

# Rules that flag a dangerous API whose danger depends on where its input comes from, or an import.
# The G7xx rules follow attacker input (taint analysis) and are not audit rules; rules where the
# presence itself is the weakness (weak crypto, TLS settings, hardcoded credentials, permissions,
# zip-slip, server configuration) are not audit rules either.
GOSEC_AUDIT_RULES: frozenset[str] = frozenset({
    "G103",                          # unsafe block
    "G105",                          # math/big Exp
    "G107",                          # URL in an HTTP request is a variable (pattern, not taint)
    "G110",                          # decompression without a size limit
    "G201", "G202",                  # SQL built with format string / concatenation
    "G203",                          # unescaped data in an HTML template
    "G204",                          # command execution with a variable
    "G304",                          # file path is a variable
}) | frozenset(f"G50{n}" for n in range(1, 10))   # import blocklist notes

_CATEGORY: dict[str, str] = {
    "G101": "secrets", "G117": "secrets",
    "G401": "crypto", "G402": "crypto", "G403": "crypto", "G404": "crypto", "G405": "crypto",
    "G406": "crypto", "G407": "crypto", "G123": "crypto",
    "G501": "crypto", "G502": "crypto", "G503": "crypto", "G505": "crypto", "G506": "crypto", "G507": "crypto",
    "G709": "deserialization",
    "G106": "access_control", "G108": "access_control", "G111": "access_control", "G408": "access_control",
}
_INJECTION = {"G107", "G113", "G201", "G202", "G203", "G204", "G304", "G305", "G125"}


def _category(rule: str) -> str:
    if rule in _CATEGORY:
        return _CATEGORY[rule]
    if rule in _INJECTION or rule.startswith("G7"):
        return "injection"
    return "best_practices"


def is_gosec_audit(rule: str) -> bool:
    return rule.strip().upper() in GOSEC_AUDIT_RULES


def locked_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """The environment gosec runs in: no toolchain or module downloads, no cgo, no telemetry."""
    env = dict(os.environ if base is None else base)
    env.update({"GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off", "GOFLAGS": "-mod=mod",
                "CGO_ENABLED": "0", "GOTELEMETRY": "off", "GOWORK": "off"})
    for k in ("GOSEC_AI_API_KEY", "GOSEC_AI_PROVIDER", "GOSEC_AI_BASE_URL"):   # never let autofix switch on
        env.pop(k, None)
    return env


def _has_go(target: Path, files: list[Path] | None) -> bool:
    if files is not None:
        return any(f.suffix.lower() == ".go" for f in files)
    for _root, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "vendor", "testdata"}]
        if any(n.endswith(".go") for n in names):
            return True
    return False


def run_gosec(target: Path, files: list[Path] | None = None, exclude_dirs: Iterable[str] = ()) -> list[Finding]:
    """Run gosec on the Go code under *target* (or only *files*). Returns [] when there is no Go code."""
    target = target.resolve()
    if not _has_go(target, files):
        return []
    gosec, go = shutil.which("gosec"), shutil.which("go")
    if gosec is None or go is None:
        missing = "gosec" if gosec is None else "the Go toolchain (go)"
        log.warning("gosec skipped: %s not found on PATH", missing)
        status.problem("gosec", f"not installed ({missing} not found on PATH)")
        return []

    # No -quiet: with it gosec prints nothing when it finds nothing, which reads as a broken report.
    # Without it the JSON report is always on stdout and progress logs go to stderr.
    cmd = [gosec, "-fmt=json", "-no-fail", "-exclude=" + ",".join(EXCLUDED_RULES)]
    for d in ("vendor", "node_modules", "testdata", *sorted(exclude_dirs)):
        cmd.append(f"-exclude-dir={d}")
    wanted: set[Path] | None = None
    if files is not None:
        go_files = [f.resolve() for f in files if f.suffix.lower() == ".go"]
        wanted = set(go_files)
        cmd += sorted({"./" + (f.parent.relative_to(target).as_posix() or ".") for f in go_files})
    else:
        cmd.append("./...")

    try:
        proc = subprocess.run(cmd, cwd=target, env=locked_env(), capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        log.warning("gosec stopped after %d s", TIMEOUT_S)
        status.problem("gosec", f"timed out after {TIMEOUT_S} s")
        return []
    except OSError as exc:
        status.problem("gosec", f"could not be started ({exc})")
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        log.warning("gosec produced no readable report: %s", proc.stderr.strip()[:200])
        status.problem("gosec", "produced an unreadable report")
        return []

    findings = []
    for item in data.get("Issues") or []:
        try:
            f = _normalize(item)
        except (KeyError, ValueError, TypeError) as exc:
            log.debug("gosec result skipped: %s (%s)", item, exc)
            continue
        if wanted is None or f.file_path.resolve() in wanted:
            findings.append(f)
    if data.get("Golang errors"):
        log.info("gosec: type-checking errors in %d package(s) (missing dependencies); results may be partial",
                 len(data["Golang errors"]))
    log.info("gosec: %d findings in %s", len(findings), target)
    return findings


def _normalize(item: dict) -> Finding:
    rule = str(item["rule_id"]).upper()
    line = str(item.get("line", "1"))
    start, _, end = line.partition("-")
    finding = Finding(
        file_path=Path(item["file"]),
        issue_type=str(item.get("details", rule)).split(":")[0].strip() or rule,
        category=_category(rule),
        severity=_SEVERITY.get(str(item.get("severity", "")).upper(), Severity.INFO),
        confidence=_CONFIDENCE.get(str(item.get("confidence", "")).upper(), 0.45),
        line_start=int(start),
        line_end=int(end or start),
        evidence=str(item.get("code", "")).strip()[:2000],
        explanation=f"{rule}: {item.get('details', '')}",
        rule_source="gosec",
        cwe=parse_cwe((item.get("cwe") or {}).get("id")),
    )
    return as_audit(finding) if is_gosec_audit(rule) else finding
