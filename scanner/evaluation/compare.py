"""
Tool comparison on the labelled benchmark: AegisScan against plain Semgrep and plain Bandit.

Every tool scans the same example directories and is scored by the same ``evaluate()`` against the
same hand-written labels (``examples/benchmark_labels.json``), so the numbers are comparable.

What each column means
  * aegisscan : the full static pipeline (Bandit, Semgrep with the custom rules, Gitleaks, OSV,
                optimizer, then deduplication, context weighting and suppression). No LLM.
  * semgrep   : Semgrep with the same registry rulesets as AegisScan, but without AegisScan's
                custom rules and without any post-processing. Isolates what AegisScan adds.
  * bandit    : Bandit on its own (Python only), no post-processing.

Read the numbers with these limits in mind (they are printed with the report):
  * AegisScan's rules and filters were tuned on this corpus, so its scores here are optimistic.
    A tool that never saw the corpus (the baselines) is at a disadvantage by construction.
  * Bandit only reads Python, so its recall over all labels is capped by the share of Python files.
  * Labels cover security issues; AegisScan's optimizer findings count as false positives in
    labelled files, exactly as in the project's own benchmark.
"""
from __future__ import annotations

import argparse
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from main import run
from scanner.evaluation.benchmark import (
    BenchmarkMetrics,
    LabelManifest,
    _detect_active_sources,
    evaluate,
    load_manifest,
)
from scanner.models.finding import Finding
from scanner.static_analysis.bandit_runner import run_bandit
from scanner.static_analysis.semgrep_runner import run_semgrep

TOOLS = ("aegisscan", "semgrep", "bandit")


@dataclass
class ToolResult:
    tool: str
    seconds: float
    findings: int
    metrics_all: BenchmarkMetrics          # every label counted
    metrics_in_scope: BenchmarkMetrics     # only labels this tool is expected to catch
    note: str = ""


@dataclass
class Comparison:
    results: list[ToolResult] = field(default_factory=list)
    labels_total: int = 0
    files: int = 0
    clean_files: int = 0

    def to_dict(self) -> dict:
        return {
            "labels_total": self.labels_total, "files": self.files, "clean_files": self.clean_files,
            "tools": [
                {
                    "tool": r.tool, "seconds": r.seconds, "findings": r.findings, "note": r.note,
                    "all_labels": r.metrics_all.to_dict(), "in_scope": r.metrics_in_scope.to_dict(),
                }
                for r in self.results
            ],
        }


def _absolute(findings: list[Finding], scan_dir: Path) -> list[Finding]:
    return [
        f.model_copy(update={"file_path": f.file_path if f.file_path.is_absolute() else scan_dir / f.file_path})
        for f in findings
    ]


def _scan_aegisscan(scan_dir: Path) -> tuple[list[Finding], bool]:
    result, _, _ = run(scan_dir, static_only=True, record_history=False)
    return list(result.findings), bool(result.llm_provider)


def _scan_semgrep(scan_dir: Path) -> tuple[list[Finding], bool]:
    return run_semgrep(scan_dir, use_local_rules=False), False


def _scan_bandit(scan_dir: Path) -> tuple[list[Finding], bool]:
    return run_bandit(scan_dir), False


_SCANNERS: dict[str, Callable[[Path], tuple[list[Finding], bool]]] = {
    "aegisscan": _scan_aegisscan,
    "semgrep": _scan_semgrep,
    "bandit": _scan_bandit,
}


def compare(
    tools: tuple[str, ...] = TOOLS,
    examples_dir: Path | None = None,
    manifest: LabelManifest | None = None,
) -> Comparison:
    examples = examples_dir or Path(__file__).resolve().parents[2] / "examples"
    manifest = manifest or load_manifest(examples / "benchmark_labels.json")
    every_source = {s for lab in manifest.labels for s in lab.expected_by}
    out = Comparison(
        labels_total=len(manifest.labels), files=len(manifest.files),
        clean_files=sum(1 for labs in manifest.files.values() if not labs),
    )
    for tool in tools:
        scan = _SCANNERS[tool]
        findings: list[Finding] = []
        started = time.monotonic()
        for directory in manifest.directories:
            scan_dir = examples / directory
            found, _ = scan(scan_dir)
            findings.extend(_absolute(found, scan_dir))
        seconds = round(time.monotonic() - started, 1)
        scope = _detect_active_sources([]) if tool == "aegisscan" else {tool}
        note = "no findings at all: the tool may be missing or have failed" if not findings else ""
        out.results.append(ToolResult(
            tool=tool, seconds=seconds, findings=len(findings),
            metrics_all=evaluate(findings, manifest, examples, every_source),
            metrics_in_scope=evaluate(findings, manifest, examples, scope),
            note=note,
        ))
    return out


_NON_SECURITY = ("performance", "best_practices")     # only an optimizer is built to find these


def _matched_in_scope(r: ToolResult) -> int:
    return r.metrics_in_scope.labels_in_scope - r.metrics_in_scope.false_negatives


def _security_recall(r: ToolResult) -> str:
    cats = r.metrics_all.per_category_recall
    labels = sum(s["labels"] for c, s in cats.items() if c not in _NON_SECURITY)
    matched = sum(s["matched"] for c, s in cats.items() if c not in _NON_SECURITY)
    return f"{matched / labels:.1%} ({matched}/{labels})" if labels else "-"


def render_markdown(c: Comparison) -> str:
    def pct(x: float) -> str:
        return f"{x:.1%}"

    rows = [
        ("Findings in labelled and clean files", lambda r: str(r.findings)),
        ("True positives", lambda r: str(r.metrics_all.true_positives)),
        ("False positives", lambda r: str(r.metrics_all.false_positives)),
        ("Precision", lambda r: pct(r.metrics_all.precision)),
        (f"Recall, all {c.labels_total} labels", lambda r: pct(r.metrics_all.recall_all)),
        ("Recall, labels the tool can catch", lambda r: f"{pct(r.metrics_in_scope.recall)} "
                                                       f"({_matched_in_scope(r)}/{r.metrics_in_scope.labels_in_scope})"),
        ("Recall, security labels only", lambda r: _security_recall(r)),
        ("F1 (all labels)", lambda r: pct(r.metrics_all.f1_score)),
        (f"Clean files flagged (of {c.clean_files})", lambda r: str(r.metrics_all.clean_files_flagged)),
        ("Scan time", lambda r: f"{r.seconds}s"),
    ]
    head = "| | " + " | ".join(r.tool for r in c.results) + " |"
    sep = "|---|" + "---|" * len(c.results)
    lines = [head, sep]
    for label, fn in rows:
        lines.append(f"| {label} | " + " | ".join(fn(r) for r in c.results) + " |")
    cats = sorted({cat for r in c.results for cat in r.metrics_all.per_category_recall})
    if cats:
        lines += ["", "Recall by category (all labels):", "", head, sep]
        for cat in cats:
            cells = []
            for r in c.results:
                s = r.metrics_all.per_category_recall.get(cat)
                cells.append(f"{s['matched']}/{s['labels']}" if s else "-")
            lines.append(f"| {cat} | " + " | ".join(cells) + " |")
    notes = [f"- {r.tool}: {r.note}" for r in c.results if r.note]
    return "\n".join(lines + ([""] + notes if notes else [])) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Compare AegisScan with plain Semgrep and plain Bandit.")
    ap.add_argument("--json", metavar="FILE", help="write full metrics as JSON")
    ap.add_argument("--markdown", metavar="FILE", help="write the table as Markdown")
    ap.add_argument("--tools", nargs="+", choices=TOOLS, default=list(TOOLS))
    args = ap.parse_args()
    result = compare(tuple(args.tools))
    table = render_markdown(result)
    print(table)
    if args.json:
        Path(args.json).write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    if args.markdown:
        Path(args.markdown).write_text(table, encoding="utf-8")


if __name__ == "__main__":
    main()
