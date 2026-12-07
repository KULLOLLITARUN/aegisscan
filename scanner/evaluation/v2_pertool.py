"""
Per-tool precision / recall / FPR against frozen human labels.

Each tool is scored on its own, from only the findings whose ``rule_source`` is that tool, before any
combined figure. Files a tool cannot analyse (Bandit reads only Python) are left out of that tool's
denominators; they are never counted as misses. Failed scans must be excluded by the caller through
``scanned_sources``; this module never treats a missing scan as a negative.
"""
from __future__ import annotations

import argparse
import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path

from scanner.evaluation.v2 import Hit, V2Metrics, evaluate_v2, load_labels
from scanner.evaluation.v2_baseline import _TOOL_EXTS, SECURITY_TOOLS
from scanner.evaluation.v2_tools import V2_DIR


def _applicable(tool: str, key: str) -> bool:
    exts = _TOOL_EXTS[tool]
    return exts is None or Path(key).suffix.lower() in exts


def _in_scope(tool: str, reported: set[str]) -> Callable[[str], bool]:
    """A file is in a tool's scope when the tool reported in it or can read its language."""
    return lambda key: key in reported or _applicable(tool, key)


def score_per_tool(
    hits: Iterable[Hit],
    label_paths: Sequence[Path],
    *,
    tools: Sequence[str] = SECURITY_TOOLS,
    scanned_sources: Mapping[str, set[str]] | set[str] | None = None,
    include_probable: bool = False,
) -> dict[str, V2Metrics]:
    """Score every tool separately, then "combined" (all listed tools' findings, any file any of them reads).

    ``scanned_sources`` is one set for all tools, or a per-tool mapping (a tool whose scan failed on a source
    is then simply absent for that source)."""
    labels = load_labels(label_paths)
    hits = list(hits)
    out: dict[str, V2Metrics] = {}
    for tool in tools:
        src = scanned_sources.get(tool) if isinstance(scanned_sources, Mapping) else scanned_sources
        own = [h for h in hits if h.rule_source == tool]
        reported = {h.file for h in own}        # a tool that reported in a file evidently read it
        out[tool] = evaluate_v2(
            own, labels, include_probable=include_probable, scanned_sources=src,
            file_filter=_in_scope(tool, reported))
    union = set().union(*(_TOOL_EXTS[t] or {""} for t in tools))
    any_ext = any(_TOOL_EXTS[t] is None for t in tools)
    reported_any = {h.file for h in hits if h.rule_source in tools}
    out["combined"] = evaluate_v2(
        [h for h in hits if h.rule_source in tools], labels, include_probable=include_probable,
        scanned_sources=scanned_sources if not isinstance(scanned_sources, Mapping)
        else set().union(*scanned_sources.values()),
        file_filter=lambda key: any_ext or key in reported_any or Path(key).suffix.lower() in union)
    return out


def render_per_tool(results: Mapping[str, V2Metrics]) -> str:
    """One table, tools side by side. Disclosures come first and are never dropped."""
    first = next(iter(results.values()))
    lines = ["# Per-tool results against frozen labels", ""]
    if first.disclosures:
        lines += ["> **Read with these limits:**"] + [f"> - {d}" for d in first.disclosures] + [""]

    def r(x) -> str:
        return "n/a" if x.value is None else f"{x.value:.1%} ({x.num}/{x.den})"

    lines += ["| Tool | Recall (TPR) | FPR | Precision | Labels in scope (vuln / clean) | Unsure excluded |",
              "|---|---|---|---|---|---|"]
    for tool, m in results.items():
        lines.append(f"| {tool} | {r(m.tpr)} | {r(m.fpr)} | {r(m.precision)} | "
                     f"{m.tp + m.fn} / {m.fp_locations + m.tn} | {m.excluded_unsure} |")
    lines += ["", "Files a tool cannot read are outside its denominators, not misses. "
                  "`combined` is reported after, and never replaces, the per-tool rows."]
    return "\n".join(lines) + "\n"


def hits_from_run(run_dir: Path) -> tuple[list[Hit], dict[str, set[str]]]:
    """Read a baseline run's raw per-tool findings, and which sources each tool scanned cleanly.

    A source whose scan failed, or where a tool reported an issue (timeout, missing, unreadable report), is left
    out for that tool. It is never treated as "found nothing"."""
    hits: list[Hit] = []
    scanned: dict[str, set[str]] = {t: set() for t in SECURITY_TOOLS}
    for f in sorted((run_dir / "raw").glob("*.json")):
        rec = json.loads(f.read_text(encoding="utf-8"))
        if rec.get("status") != "ok":
            continue
        sid = rec["source"]
        for tool in SECURITY_TOOLS:
            if tool not in rec.get("tool_issues", {}):
                scanned[tool].add(sid)
        for r in rec.get("raw", []):
            if r.get("tool") in SECURITY_TOOLS:
                hits.append(Hit(f"{sid}/{r['file']}", r["line_start"], r["line_end"], tuple(r.get("cwe", ())),
                                r.get("category", ""), r.get("confidence", 0.5), r["tool"]))
    return hits, scanned


def main_pertool(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Score a baseline run per tool against FROZEN human labels.")
    p.add_argument("--labels", type=Path, nargs="+", default=[V2_DIR / "labels"])
    p.add_argument("--run-dir", type=Path, required=True, help="a baseline run folder holding raw/*.json")
    p.add_argument("--out-md", type=Path)
    p.add_argument("--out-json", type=Path)
    p.add_argument("--include-probable", action="store_true", help="sensitivity check: count probable labels too")
    a = p.parse_args(argv)
    labels = load_labels(a.labels)
    if not labels.freezes:
        print("error: no frozen label bundle found; refusing to score against unfrozen labels")
        return 2
    hits, scanned = hits_from_run(a.run_dir)
    res = score_per_tool(hits, a.labels, scanned_sources=scanned, include_probable=a.include_probable)
    text = render_per_tool(res)
    print(text)
    if a.out_md:
        a.out_md.write_text(text, encoding="utf-8")
    if a.out_json:
        a.out_json.write_text(json.dumps({t: m.to_dict() for t, m in res.items()}, indent=2), encoding="utf-8")
    return 0
