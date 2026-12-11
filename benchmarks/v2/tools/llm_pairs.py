"""Score the LLM auditor on the v2 dev fix pairs with the label-free fix-region check.

Run from the repository root (needs GROQ_API_KEY; sends the fix-region files' code, redacted with
--privacy standard, to Groq):

    python benchmarks/v2/tools/llm_pairs.py run --mode default --out benchmarks/v2/runs/llm-pairs/default
    python benchmarks/v2/tools/llm_pairs.py tally --llm benchmarks/v2/runs/llm-pairs/default --static benchmarks/v2/runs/run11/raw

Per pair side only the fix-region files are analysed: a finding elsewhere can never be a region hit, so for hit
scoring this equals a full scan. The static tools run on those files only; they feed the trigger and the prompt.

Modes: ``default`` is the product's trigger (a static finding or a risky pattern on the chunk); ``deep`` sends
every eligible chunk of the fix-region files, an upper bound (the model is pointed at the right file).

LLM findings are scored as the auditor returns them (after its own confidence cut), before the pipeline's later
post-processing (context weighting, noise caps), which can lower or drop some. No patches are generated.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

from scanner.evaluation import v2_baseline as vb  # noqa: E402
from scanner.evaluation.v2_tools import V2_DIR, Source, load_manifest  # noqa: E402


SPLIT = "dev"  # set by --split (dev or heldout)


def _dev_pairs() -> tuple[list[Source], dict[str, Source]]:
    srcs = [s for s in load_manifest(V2_DIR / "MANIFEST.toml") if s.split == SPLIT]
    return srcs, {s.id: s for s in srcs}


def run(mode: str, out: Path, cache: Path, only: list[str] | None) -> int:
    from scanner.chunking.dispatcher import chunk_file
    from scanner.ingestion.classifier import FileClassifier
    from scanner.llm.auditor import LLMAuditor
    from scanner.llm.trigger import TriggerEngine
    from scanner.providers.manager import ProviderManager
    from scanner.static_analysis import status
    from scanner.static_analysis.runner import run_all_tools

    load_dotenv(ROOT / ".env")
    srcs, by_id = _dev_pairs()
    vulns = [s for s in srcs if s.id.endswith("-vuln") and (not only or s.id[:-5] in only)]
    out.mkdir(parents=True, exist_ok=True)
    deep = mode == "deep"
    trig, clf = TriggerEngine(), FileClassifier()
    for v in vulns:
        fix = by_id[v.id[:-5] + "-fix"]
        rels = [r for r in v.files if (cache / v.id / r).is_file() and (cache / fix.id / r).is_file()]
        for s in (v, fix):
            out_file = out / f"{s.id}.json"
            if out_file.exists():
                continue
            base = (cache / s.id).resolve()
            with status.collect() as issues:
                static, _ = run_all_tools(base, only_files=[base / r for r in rels], privacy="standard")
            chunks = []
            for r in rels:
                fi = clf.classify(base / r)
                chunks.extend(chunk_file(fi))
            sent = sum(trig.should_analyze(c, static, deep=deep) for c in chunks)
            print(f"{s.id}: {len(chunks)} chunks, {sent} to the LLM", flush=True)
            pm = ProviderManager()
            if not pm.is_available:
                print("no Groq provider available (GROQ_API_KEY)", file=sys.stderr)
                return 2
            aud = LLMAuditor(pm, privacy_mode="standard", generate_patches=False, root=base)
            t0 = time.monotonic()
            found = aud.analyze_chunks(chunks, static, deep=deep)
            rows = [r for r in (vb._row(x, base) for x in found) if r]
            rec = {"source": s.id, "mode": mode, "chunks": len(chunks), "sent": sent, "llm": rows,
                   "static_issues": dict(issues), "seconds": round(time.monotonic() - t0, 1),
                   "json": [aud.json_valid_count, aud.json_repaired_count, aud.json_failed_count],
                   "model": pm.default_model,
                   # Evidence-backed auditor only (older runs lack these keys)
                   "dropped": dict(getattr(aud, "dropped", {})), "context_rounds": getattr(aud, "context_rounds", 0)}
            out_file.write_text(json.dumps(rec, indent=1), encoding="utf-8")
            print(f"  -> {len(rows)} LLM findings in {rec['seconds']} s, json valid/repaired/failed {rec['json']}", flush=True)
    return 0


def tally(llm_dir: Path, static_dir: Path, cache: Path) -> int:
    srcs, _ = _dev_pairs()
    pair_srcs = [s for s in srcs if s.id.endswith(("-vuln", "-fix"))]
    llm = {s.id: json.loads((llm_dir / f"{s.id}.json").read_text(encoding="utf-8"))
           for s in pair_srcs if (llm_dir / f"{s.id}.json").is_file()}
    have = {s.id[:-5] for s in pair_srcs if s.id.endswith("-vuln") and s.id in llm and s.id[:-5] + "-fix" in llm}
    pair_srcs = [s for s in pair_srcs if s.id.rsplit("-", 1)[0] in have]
    static = {s.id: json.loads((static_dir / f"{s.id}.json").read_text(encoding="utf-8")) for s in pair_srcs}
    alone = {i: {"source": i, "status": "ok", "raw": [], "combined": llm[i]["llm"], "tool_issues": {}, "tool_gave_up": {}}
             for i in llm}
    both = {}
    for i in llm:
        r = copy.deepcopy(static[i])
        r["combined"] = r["combined"] + llm[i]["llm"]
        both[i] = r

    def score(recs: dict) -> tuple[dict, dict]:
        pa = vb.pair_analysis(cache, pair_srcs, recs)
        return ({p["pair"]: p["tools"]["combined"] for p in pa["pairs"]},
                {p["pair"]: p["tools"]["combined_vuln"] for p in pa["pairs"]})

    s_c, s_v = score(static)
    a_c, _ = score(alone)
    b_c, b_v = score(both)

    def cell(t: dict) -> str:
        if t["state"] != "scored":
            return t["state"]
        return ("hit, gone" if t["silenced"] else "hit") if t["hit"] else "-"

    def fcell(t: dict) -> str:
        if t["state"] != "scored" or t.get("func_cwe_hit") is None:
            return "n/a"
        return ("hit, gone" if t["func_cwe_silenced"] else "hit") if t["func_cwe_hit"] else "-"

    def count(d: dict, key: str = "hit", gone: str = "silenced") -> str:
        sc = [t for t in d.values() if t["state"] == "scored" and t.get(key) is not None]
        return f"{sum(t[key] for t in sc)} of {len(sc)} (gone in fixed code: {sum(t[gone] for t in sc)})"

    print(f"Pairs with LLM results on both sides: {len(have)}\n")
    print("| Scope | Line window (+/-3) | Same function, CWE family |")
    print("|---|---|---|")
    for name, d in (("static (stored run)", s_c), ("static, without audit notes", s_v), ("LLM alone", a_c),
                    ("static + LLM", b_c), ("static + LLM, without audit notes", b_v)):
        print(f"| {name} | {count(d)} | {count(d, 'func_cwe_hit', 'func_cwe_silenced')} |")
    print("\n| Pair | Static | LLM alone | Static + LLM | Static + LLM, same function + CWE family "
          "| LLM findings (vulnerable / fixed side) | Chunks sent (both sides) |")
    print("|---|---|---|---|---|---|---:|")
    for pair in sorted(a_c):
        v, f = llm[pair + "-vuln"], llm[pair + "-fix"]
        print(f"| {pair} | {cell(s_c[pair])} | {cell(a_c[pair])} | {cell(b_c[pair])} | {fcell(b_c[pair])} "
              f"| {len(v['llm'])} / {len(f['llm'])} | {v['sent'] + f['sent']} |")
    recs = list(llm.values())
    js = [sum(r["json"][k] for r in recs) for k in range(3)]
    fixed_side = sum(len(r["llm"]) for r in recs if r["source"].endswith("-fix"))
    print(f"\nLLM findings: {sum(len(r['llm']) for r in recs)} ({fixed_side} on the fixed side). "
          f"Chunks sent: {sum(r['sent'] for r in recs)}, with no chunk sent on both sides of "
          f"{sum(1 for p in have if llm[p + '-vuln']['sent'] == 0 and llm[p + '-fix']['sent'] == 0)} pairs. "
          f"JSON valid / repaired / failed: {js}. LLM seconds: {sum(r['seconds'] for r in recs):.0f}. "
          f"Models: {', '.join(sorted({r['model'] for r in recs}))}.")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--mode", choices=("default", "deep"), required=True)
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--cache", type=Path, default=V2_DIR / ".cache")
    r.add_argument("--only", nargs="*", help="pair ids (without -vuln/-fix)")
    r.add_argument("--split", choices=("dev", "heldout"), default="dev")
    t = sub.add_parser("tally")
    t.add_argument("--llm", type=Path, required=True)
    t.add_argument("--static", type=Path, required=True, help="raw folder of a stored static baseline run")
    t.add_argument("--cache", type=Path, default=V2_DIR / ".cache")
    t.add_argument("--split", choices=("dev", "heldout"), default="dev")
    a = p.parse_args(argv)
    global SPLIT
    SPLIT = a.split
    if a.cmd == "run":
        return run(a.mode, a.out, a.cache, a.only)
    return tally(a.llm, a.static, a.cache)


if __name__ == "__main__":
    raise SystemExit(main())
