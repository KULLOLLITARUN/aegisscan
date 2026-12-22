"""Score the PHP taint tracker on the pairs of MANIFEST.toml. Fetch them first, in full:

    python benchmarks/v2/tools/fetch.py --manifest benchmarks/v2/php_pairs/MANIFEST.toml --split dev --full --cache <folder>
    python benchmarks/v2/php_pairs/measure.py --cache <folder> --out <report.json>

Nothing from the repositories is executed. For the held-out split only totals are printed or saved."""
from __future__ import annotations

import argparse
import difflib
import json
import sys
import time
import tomllib
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from scanner.evaluation.v2 import wilson  # noqa: E402
from scanner.evaluation.v2_baseline import (  # noqa: E402
    REGION_TOLERANCE,
    cwe_family,
    diff_regions,
    enclosing_span,
    function_spans,
)
from scanner.taint.php_tracker import analyse_php_repo  # noqa: E402
from scanner.taint.python_tracker import BudgetExceeded, TaintFinding  # noqa: E402

HERE = Path(__file__).resolve().parent
MEASURES = ("region", "function", "removed")


def _moved(vuln: Path, fix: Path, rel: str) -> list[tuple[int, int, int, int]]:
    """Where each block of lines went: (first, last) before the fix and (first, last) after it."""
    if not (vuln / rel).is_file() or not (fix / rel).is_file():
        return []
    old, new = ((root / rel).read_text(encoding="utf-8", errors="replace").splitlines() for root in (vuln, fix))
    if old == new:
        return [(1, len(old), 1, len(new))]
    return [(i1 + 1, i2, j1 + 1, j2) for _tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes()]


def _still_there(f: TaintFinding, after: list[TaintFinding], blocks: list[tuple[int, int, int, int]]) -> bool:
    """The same sink is still reported. Editing the line does not make a finding disappear, so lines are matched by place."""
    for i1, i2, j1, j2 in blocks:
        if i1 <= f.sink_line <= i2:
            same = f.sink_line - i1 + j1 if i2 - i1 == j2 - j1 else None
            return any(g.cls == f.cls and g.sink_file == f.sink_file and (g.sink_line == same if same else j1 <= g.sink_line <= j2)
                       for g in after)
    return False


def _scan(root: Path, budget: float) -> tuple[list[TaintFinding] | None, float]:
    started = time.monotonic()
    try:
        return analyse_php_repo(root, budget_s=budget), time.monotonic() - started
    except BudgetExceeded:
        return None, time.monotonic() - started


def score(job: tuple[dict, str, float]) -> dict:
    """One pair. *region*: a finding within three lines of a changed line. *function*: a finding of the advisory's weakness
    in a changed function. *removed*: a flow of that weakness, anywhere, that the fix makes disappear."""
    source, cache, budget = job
    vuln, fix = Path(cache) / f"{source['pair']}-vuln", Path(cache) / f"{source['pair']}-fix"
    (before, took), (after, _t) = _scan(vuln, budget), _scan(fix, budget)
    row = {"pair": source["pair"], "kind": source["kind"], "seconds": round(took, 1), "out_of_time": before is None or after is None}
    if before is None or after is None:
        return row | {m: False for m in MEASURES}
    family = cwe_family(source["cwes"])
    changed = [(rel, r.vuln) for rel in source["files"] if (vuln / rel).is_file() and (fix / rel).is_file()
               for r in diff_regions(vuln / rel, fix / rel)]
    spans = {rel: function_spans(vuln / rel) for rel, _r in changed}
    functions = [(rel, enclosing_span(spans[rel], r, REGION_TOLERANCE)) for rel, r in changed]
    suspects = [f for f in before if f.cwe in family]
    blocks = {rel: _moved(vuln, fix, rel) for rel in {f.sink_file for f in suspects}}
    removed = [f for f in suspects if not _still_there(f, after, blocks[f.sink_file])]
    return row | {
        "findings": len({(f.cls, f.sink_file, f.sink_line) for f in before}),       # as reported: one per line
        "findings_after": len({(f.cls, f.sink_file, f.sink_line) for f in after}),
        "region": any(f.sink_file == rel and lo - REGION_TOLERANCE <= f.sink_line <= hi + REGION_TOLERANCE for f in before for rel, (lo, hi) in changed),
        "function": any(f.cwe in family and f.sink_file == rel and lo <= f.sink_line <= hi for f in before for rel, (lo, hi) in functions),
        "removed": bool(removed), "flows": [f"{f.cls} {f.source_file}:{f.source_line} -> {f.sink_file}:{f.sink_line}" for f in removed][:5]}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--cache", type=Path, required=True)
    p.add_argument("--split", choices=("dev", "heldout"), default="dev")
    p.add_argument("--budget", type=float, default=300.0, help="seconds per side, as in a normal scan")
    p.add_argument("--jobs", type=int, default=6)
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    sources = [s for s in tomllib.loads((HERE / "MANIFEST.toml").read_text(encoding="utf-8"))["sources"]
               if s["split"] == a.split and s["role"] == "vulnerable"]
    missing = [s["pair"] for s in sources if not all((a.cache / f"{s['pair']}-{side}").is_dir() for side in ("vuln", "fix"))]
    if missing:
        p.error(f"{len(missing)} pair(s) are not in the cache: fetch them first")
    with ProcessPoolExecutor(a.jobs) as pool:
        rows = list(pool.map(score, [(s, str(a.cache), a.budget) for s in sources]))
    kinds = Counter(r["kind"] for r in rows)
    totals = {k: {"pairs": n, **{m: sum(r[m] for r in rows if r["kind"] == k) for m in MEASURES}} for k, n in kinds.items()}
    totals["all"] = {"pairs": len(rows), **{m: sum(r[m] for r in rows) for m in MEASURES}}
    report = {"split": a.split, "totals": totals, "out_of_time": sum(r["out_of_time"] for r in rows),
              "ci95": {m: wilson(totals["all"][m], len(rows)) for m in MEASURES}}
    if a.split == "dev":
        report["pairs"] = rows
        for r in rows:
            marks = " ".join(m if r[m] else "-" * len(m) for m in MEASURES)
            print(f"{r['kind']:13}{r['pair']:44}{marks}  {r.get('findings', 'out of time')} -> {r.get('findings_after', '')}  {r['seconds']}s")
    for k, t in totals.items():
        print(k, t)
    print("95% interval", report["ci95"], "out of time:", report["out_of_time"])
    if a.out:
        a.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
