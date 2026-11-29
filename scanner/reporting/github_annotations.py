"""
GitHub Actions annotations: findings shown inline on a pull request's changed lines.

A step that prints a workflow command such as ``::error file=a.py,line=3::message`` gets an
annotation on that line in the pull request's "Files changed" view. This needs no token, no extra
permission and no third-party action, so it also works for pull requests from forks.

Two safety points:
  * Finding text comes from scanned code, which the author of a pull request controls. Newlines
    are escaped so a finding can never start a second workflow command (``::set-env``, ...).
  * GitHub shows only the first 10 annotations of each level per step, so the worst findings are
    printed first and a summary notice says how many were left out.
"""
from __future__ import annotations

from pathlib import Path

from scanner.models.finding import Finding, Severity
from scanner.models.scan import ScanResult

PER_LEVEL_LIMIT = 10        # GitHub renders at most 10 annotations per level for one step
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "notice",
    Severity.INFO: "notice",
}
_RANK = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}


def _escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(text: str) -> str:
    return _escape_data(text).replace(":", "%3A").replace(",", "%2C")


def _relative(finding: Finding, root: Path) -> str:
    path = Path(finding.file_path)
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return path.as_posix()


def _message(f: Finding) -> str:
    parts = [" ".join(f.explanation.split())[:300] or f.issue_type]
    tags = [*f.cwe, *f.owasp]
    if tags:
        parts.append("(" + ", ".join(tags) + ")")
    if f.suggested_fix:
        parts.append("Fix: " + " ".join(f.suggested_fix.split())[:200])
    return " ".join(parts)


def format_annotations(result: ScanResult, root: Path, limit: int = PER_LEVEL_LIMIT) -> list[str]:
    """Workflow-command lines for *result*'s findings, worst first, capped per level."""
    ordered = sorted(result.findings, key=lambda f: (_RANK[f.severity], str(f.file_path), f.line_start))
    shown: dict[str, int] = {"error": 0, "warning": 0, "notice": 0}
    skipped = 0
    lines: list[str] = []
    for f in ordered:
        level = _LEVEL[f.severity]
        if shown[level] >= limit:
            skipped += 1
            continue
        shown[level] += 1
        props = ",".join([
            f"file={_escape_property(_relative(f, root))}",
            f"line={max(f.line_start, 1)}",
            f"endLine={max(f.line_end, f.line_start, 1)}",
            f"title={_escape_property('AegisScan: ' + f.issue_type[:100])}",
        ])
        lines.append(f"::{level} {props}::{_escape_data(_message(f))}")
    if skipped:
        lines.append(f"::notice title=AegisScan::{skipped} more finding(s) not annotated "
                     f"(GitHub shows {limit} per level). See the full report.")
    return lines
