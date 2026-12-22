"""
aegis-taint: the cross-file taint tracker as a scanner tool (docs/CROSS_FILE_TAINT_DESIGN.md, s. 5).

On by default since 2026-12-09 (the owner's decision, after the pre-registered evaluation in
benchmarks/v2/CROSSFILE_PHASE3.md did not fire its stop condition). ``AEGISSCAN_CROSS_FILE_TAINT=0`` (or
``false``/``no``/``off``) switches it off. Static only: no LLM, no network, nothing from the scanned repository
is executed.

A finding sits at the sink; its explanation lists the request source and every call hop (file:line) so a
reviewer can check the path. A run that exceeds its wall-clock budget is reported as incomplete, never as
clean.
"""
from __future__ import annotations

import logging
import os
from collections.abc import Iterable
from pathlib import Path

from scanner.models.finding import Finding, FlowStep, Severity
from scanner.static_analysis import status
from scanner.taint.js_tracker import CODE, XSS, analyse_js_repo
from scanner.taint.php_tracker import PHP_SUFFIXES, REDIRECT, analyse_php_repo
from scanner.taint.python_tracker import CMD, PATH, REDOS, SQL, SSRF, BudgetExceeded, TaintFinding, analyse_repo

log = logging.getLogger(__name__)

TOOL = "aegis-taint"
ENV_SWITCH = "AEGISSCAN_CROSS_FILE_TAINT"
ENV_BUDGET = "AEGISSCAN_TAINT_TIMEOUT_S"
DEFAULT_BUDGET_S = 300
# The value Semgrep's WARNING findings get. It was 0.70 until 2026-12-22, when all 23 findings on the example benchmark
# were correct. Not higher: that benchmark is small, and custom validation the tracker cannot see still causes false
# positives on real projects.
CONFIDENCE = 0.75
_LABEL = {SQL: "SQL injection", CMD: "OS command injection", PATH: "Path traversal", SSRF: "Server-side request forgery",
          REDOS: "Regular expression denial of service (ReDoS)", CODE: "Code injection", XSS: "Cross-site scripting (XSS)",
          REDIRECT: "Open redirect"}
_SEVERITY = {SQL: Severity.HIGH, CMD: Severity.HIGH, PATH: Severity.MEDIUM, SSRF: Severity.MEDIUM, REDOS: Severity.HIGH, CODE: Severity.HIGH,
             XSS: Severity.MEDIUM, REDIRECT: Severity.MEDIUM}
_CATEGORY = {REDOS: "other", REDIRECT: "redirect"}          # the rest are injections


def enabled() -> bool:
    """On unless the environment switches it off. Any value other than an explicit "off" word keeps it on."""
    return os.environ.get(ENV_SWITCH, "").strip().lower() not in ("0", "false", "no", "off")


def budget_s() -> float:
    try:
        return max(1.0, float(os.environ[ENV_BUDGET]))
    except (KeyError, ValueError):
        return float(DEFAULT_BUDGET_S)


_JS_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}


def _has_python(target: Path, files: list[Path] | None) -> bool:
    if files is not None:
        return any(f.suffix.lower() == ".py" for f in files)
    return next(target.rglob("*.py"), None) is not None


def _has_js(target: Path, files: list[Path] | None) -> bool:
    if files is not None:
        return any(f.suffix.lower() in _JS_SUFFIXES for f in files)
    return any(next(target.rglob(f"*{s}"), None) is not None for s in _JS_SUFFIXES)


def _has_php(target: Path, files: list[Path] | None) -> bool:
    if files is not None:
        return any(f.suffix.lower() in PHP_SUFFIXES for f in files)
    return any(next(target.rglob(f"*{s}"), None) is not None for s in PHP_SUFFIXES)


def _line(path: Path, line: int) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return lines[line - 1].strip()[:2000] if 0 < line <= len(lines) else ""


_MAX_SOURCES_LISTED = 30


def _by_sink(found: list[TaintFinding]) -> list[list[TaintFinding]]:
    """Flows grouped by the line they end at. The scan keeps one finding per line, so a shared output function that
    prints many pages' values must name every page in that one finding."""
    groups: dict[tuple[str, str, int], list[TaintFinding]] = {}
    for f in found:
        groups.setdefault((f.cls, f.sink_file, f.sink_line), []).append(f)
    return list(groups.values())


def _to_finding(target: Path, f: TaintFinding, same_sink: Iterable[TaintFinding] = ()) -> Finding:
    hops = "".join(f" -> call at {s.file}:{s.line}" for s in f.path)
    where = f"through {len(f.path)} call(s)" if f.path else (
        "in the same function" if f.source_file == f.sink_file else "through an included file")
    if f.via:
        where = f"through the object property {f.via}" + (f" and {len(f.path)} call(s)" if f.path else "")
    explanation = (f"{_LABEL[f.cls]}: a request value read at {f.source_file}:{f.source_line} reaches this call "
                   f"{where} with no sanitizer for this weakness on the way. Path: {f.source_file}:{f.source_line}"
                   f"{hops} -> sink at {f.sink_file}:{f.sink_line}. " + (f"{f.detail} A crafted value of a few dozen "
                   f"characters can freeze the process. A length limit checked before matching is not recognised."
                   if f.cls == REDOS else "Only simple checks are recognised, so look for a custom "
                   "allow-list, prefix or host check on this path." + (f" {f.detail}" if f.detail else "")))
    others = sorted({f"{x.source_file}:{x.source_line}" for x in same_sink} - {f"{f.source_file}:{f.source_line}"})
    if others:
        more = len(others) - _MAX_SOURCES_LISTED
        explanation += (f" The same line also receives request values read at: {', '.join(others[:_MAX_SOURCES_LISTED])}"
                        + (f" and {more} more" if more > 0 else "") + f". Fix each of them, or {'check the target' if f.cls == REDIRECT else 'escape'} once at this line.")
    sink = target / f.sink_file
    return Finding(file_path=sink, issue_type=_LABEL[f.cls], category=_CATEGORY.get(f.cls, "injection"), severity=_SEVERITY[f.cls],
                   confidence=CONFIDENCE, line_start=f.sink_line, line_end=f.sink_line,
                   evidence=_line(sink, f.sink_line), explanation=explanation, rule_source=TOOL, cwe=[f.cwe],
                   flow=[FlowStep(file=f.source_file, line=f.source_line, role="source"),
                         *(FlowStep(file=s.file, line=s.line, role="call") for s in f.path),
                         FlowStep(file=f.sink_file, line=f.sink_line, role="sink")])


def run_aegis_taint(target: Path, files: list[Path] | None = None, exclude_dirs: Iterable[str] = ()) -> list[Finding]:
    """Run the Python, JS/TS and PHP trackers on *target*. With *files*, keep findings whose
    sink is one of them (the analysis itself always reads the whole repository: a flow can start anywhere)."""
    target = target.resolve()
    use_py, use_js, use_php = _has_python(target, files), _has_js(target, files), _has_php(target, files)
    if not (use_py or use_js or use_php):
        return []
    found: list[TaintFinding] = []
    try:
        if use_py:
            found.extend(analyse_repo(target, exclude_dirs=exclude_dirs, budget_s=budget_s()))
        if use_js:
            found.extend(analyse_js_repo(target, exclude_dirs=exclude_dirs, budget_s=budget_s()))
        if use_php:
            found.extend(analyse_php_repo(target, exclude_dirs=exclude_dirs, budget_s=budget_s()))
    except BudgetExceeded:
        log.warning("aegis-taint stopped after %.0f s", budget_s())
        status.problem(TOOL, f"ran out of time after {budget_s():.0f} s")
        return []
    except RuntimeError as exc:   # grammar unavailable
        status.problem(TOOL, str(exc))
        return []
    out = [_to_finding(target, flows[0], flows[1:]) for flows in _by_sink(found)]
    if files is not None:
        wanted = {Path(f).resolve() for f in files}
        out = [f for f in out if f.file_path.resolve() in wanted]
    log.info("aegis-taint: %d findings in %s", len(out), target)
    return out
