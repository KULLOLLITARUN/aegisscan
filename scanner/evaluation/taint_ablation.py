"""
Cross-file taint, depth ablation (docs/CROSS_FILE_TAINT_DESIGN.md s. 6.6): the tracker alone at several depth
limits on the dev Python pairs, scored with the benchmark's own fix-region check. All depths are published; the
default (4) is not changed because one depth scores better.

    python -m scanner.evaluation.taint_ablation --cache <checkouts> --out <file.md> [--depths 1 2 4 6]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Sequence

from scanner.evaluation.v2_baseline import pair_analysis
from scanner.evaluation.v2_tools import V2_DIR, load_manifest
from scanner.taint.python_tracker import analyse_repo

TOOL = "aegis-taint"


def _rows(root: Path, depth: int) -> list[dict]:
    return [{"file": f.sink_file, "line_start": f.sink_line, "line_end": f.sink_line, "tool": TOOL,
             "category": "injection", "severity": "high", "confidence": 0.7, "cwe": [f.cwe], "issue": f.cls,
             "audit": False, "source": f"{f.source_file}:{f.source_line}", "hops": len(f.path)}
            for f in analyse_repo(root, max_depth=depth)]


def run(cache: Path, manifest: Path, depths: Sequence[int], split: str = "dev") -> dict:
    sources = [s for s in load_manifest(manifest) if s.split == split]
    py_pairs = [s for s in sources if s.id.endswith("-vuln") and s.files and s.files[0].endswith(".py")]
    ids = [x for s in py_pairs for x in (s.id, s.id[: -len("-vuln")] + "-fix")]
    keep = [s for s in sources if s.id in ids]
    out: dict = {"cache": str(cache), "pairs": [s.id[: -len("-vuln")] for s in py_pairs], "depths": {}}
    for depth in depths:
        t0 = time.monotonic()
        recs = {}
        for sid in ids:
            rec: dict[str, Any] = {"status": "ok", "tool_issues": {}, "tools_run": [TOOL], "raw": [], "combined": [],
                   "seconds": 0.0, "code_files": 0, "code_lines": 0}
            if not (cache / sid).is_dir():
                # Never scored as a miss (design s. 6.8): pair_analysis skips a pair with a failed side.
                rec["status"] = "failed"
            else:
                try:
                    rec["raw"] = rec["combined"] = _rows(cache / sid, depth)
                except RuntimeError as exc:   # e.g. grammar unavailable: incomplete, as in the scanner tool
                    rec["tool_issues"] = {TOOL: str(exc)}
            recs[sid] = rec
        analysed = pair_analysis(cache, keep, recs)
        pairs = analysed["pairs"]
        out["depths"][depth] = {
            "seconds": round(time.monotonic() - t0, 1),
            "findings_vuln_side": sum(len(recs[s.id]["raw"]) for s in py_pairs),
            "skipped": analysed["skipped"],
            "per_pair": {p["pair"]: p["tools"][TOOL] for p in pairs},
            "hits": sorted(p["pair"] for p in pairs
                           if p["tools"][TOOL].get("state") == "scored" and p["tools"][TOOL]["hit"]),
            "findings": {sid: recs[sid]["raw"] for sid in ids},
        }
    return out


def render(results: dict[str, dict]) -> str:
    lines = ["| Checkouts | Depth | Python pairs scored | Fix-region hits | Hit, gone in fixed code | Findings (vulnerable side) | Seconds |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for label, r in results.items():
        for depth, d in r["depths"].items():
            scored = [t for t in d["per_pair"].values() if t["state"] == "scored"]
            lines.append(f"| {label} | {depth} | {len(scored)} | {sum(t['hit'] for t in scored)} "
                         f"({', '.join(d['hits']) or '-'}) | {sum(t['silenced'] for t in scored)} | "
                         f"{d['findings_vuln_side']} | {d['seconds']} |")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Depth ablation of the cross-file taint tracker on the dev Python pairs.")
    p.add_argument("--manifest", type=Path, default=V2_DIR / "MANIFEST.toml")
    p.add_argument("--cache", action="append", required=True, help="label=path; repeat for sparse and full")
    p.add_argument("--depths", type=int, nargs="+", default=[1, 2, 4, 6])
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--out-json", type=Path)
    a = p.parse_args(argv)
    results = {}
    for item in a.cache:
        label, _, path = item.partition("=")
        if not label or not path:
            p.error(f"--cache wants label=path, got {item!r}")
        results[label] = run(Path(path), a.manifest, a.depths)
        print(f"{label}: done", flush=True)
    a.out.write_text(render(results), encoding="utf-8")
    if a.out_json:
        a.out_json.write_text(json.dumps(results, indent=1, default=str), encoding="utf-8")
    print(render(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
