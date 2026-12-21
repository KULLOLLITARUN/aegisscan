"""
Benchmark v2 baseline run: every pinned source, every static tool, recorded for reproduction.

What this measures, and what it does not
----------------------------------------
Precision, recall and false-positive rate need *human labels* (docs/BENCHMARK_SPEC.md section 4).
When none are frozen, this module does not invent them. It records instead:

  1. Raw findings of every static tool on every pinned source, with timing and tool failures.
  2. For each vulnerability/fix pair, a label-free measure taken from the advisory patch itself:
     did a tool flag the lines the fix changed (``region hit``), and did that flag disappear in
     the fixed code (``silenced``)? This is a *detection rate on known fixed bugs*, not recall
     over all bugs, and a hit does not prove the finding names the right weakness.
  3. Everything needed to repeat the run: tool versions, ruleset hashes, manifest hash.

Nothing here changes a detection rule. The scan is the same ``run_all_tools`` +
``deduplicate`` + ``correlate`` the CLI runs with ``--static-only``.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from scanner.evaluation.v2 import language_of, wilson
from scanner.evaluation.v2_tools import V2_DIR, Source, load_manifest, tool_versions

SECURITY_TOOLS = ("bandit", "semgrep", "gosec", "aegis-taint", "gitleaks")   # tools whose findings are code weaknesses
ALL_TOOLS = ("bandit", "semgrep", "gosec", "aegis-taint", "gitleaks", "osv", "aegis-opt",
             "aegis-workflow", "aegis-redos", "aegis-proto", "aegis-routes", "aegis-supplychain")
# Tools that run only when switched on. A record that lists the tools it ran but not this one marks the tool
# "not_run" for that pair (shown as "off"), never as a miss. Records without a tools_run list are scored as before.
OPTIONAL_TOOLS = frozenset({"aegis-taint"})
_NOT_SECURITY_CATEGORIES = {"performance", "dependencies"}
_CODE_EXTS = {".py", ".js", ".jsx", ".mjs", ".ts", ".tsx", ".java", ".go", ".php", ".cs"}
SEMGREP_PACKS = ("python", "javascript", "owasp-top-ten", "security-audit", "nodejsscan")
REGION_TOLERANCE = 3
# Which listed files a tool can analyse at all. A pair a tool cannot read is "not applicable" to it: it is left out of
# that tool's denominator, never counted as a miss. Semgrep's applicability is the set of languages the configured packs
# and local rules cover (python, javascript/typescript, java, go, php, c#).
_TOOL_EXTS: dict[str, set[str] | None] = {
    "bandit": {".py"},
    "gosec": {".go"},
    "aegis-taint": {".py"},
    "semgrep": _CODE_EXTS,
    "gitleaks": None,          # any text file
    "combined": None,
    "combined_vuln": None,
}
_TOOL_ISSUE_KEYS = {"bandit": ("bandit",), "semgrep": ("semgrep",), "gosec": ("gosec",), "aegis-taint": ("aegis-taint",),
                    "gitleaks": ("gitleaks",),
                    "combined": ("bandit", "semgrep", "gosec", "aegis-taint", "gitleaks"),
                    "combined_vuln": ("bandit", "semgrep", "gosec", "aegis-taint", "gitleaks")}
# Detection scopes: each tool alone, the merged output, and the merged output without audit notes
# (rules that flag a dangerous API by its presence, scanner/static_analysis/audit.py).
DETECTION_SCOPES = (*SECURITY_TOOLS, "combined", "combined_vuln")
LANGUAGE_SCOPES = ("combined", "combined_vuln")
SPLITS = ("dev", "heldout")
HELDOUT_PAIRS_LOG = V2_DIR / "HELDOUT_PAIRS_LOG.md"


def _scope_rows(rec: dict, scope: str) -> list[dict]:
    if scope == "combined":
        return rec["combined"]
    if scope == "combined_vuln":
        return [r for r in rec["combined"] if not r.get("audit")]
    return rec["raw"]


def _applies(tool: str, files: Sequence[str]) -> bool:
    exts = _TOOL_EXTS[tool]
    return exts is None or any(Path(f).suffix.lower() in exts for f in files)


# --------------------------------------------------------------------------- environment
def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git(args: list[str], cwd: Path) -> str:
    r = subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=cwd)
    return r.stdout.strip()


def snapshot_semgrep_packs(out_dir: Path) -> dict[str, dict]:
    """Download the registry packs Semgrep is configured with and hash them.

    The scan itself still pulls the packs live (that is what the product does). The hashes show whether
    two runs used the same rules: if they differ, a changed result may be rule drift, not a code change.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    info: dict[str, dict] = {}
    for pack in SEMGREP_PACKS:
        try:
            with urllib.request.urlopen(f"https://semgrep.dev/c/p/{pack}", timeout=90) as r:   # noqa: S310
                body = r.read()
            (out_dir / f"{pack}.yml").write_bytes(body)
            info[pack] = {"sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}
        except Exception as exc:   # noqa: BLE001 - recorded, not fatal
            info[pack] = {"error": f"{type(exc).__name__}: {exc}"}
    return info


def cache_is_ignored(cache: Path) -> bool:
    """True when the enclosing git repository ignores the cache. OSV-Scanner then skips every manifest in it."""
    probe = cache / "probe"
    r = subprocess.run(["git", "check-ignore", "-q", str(probe)], capture_output=True, cwd=cache if cache.is_dir() else None)
    return r.returncode == 0


def environment(manifest: Path, run_dir: Path, cache: Path) -> dict:
    root = V2_DIR.parents[1]
    rules_dir = root / "scanner" / "static_analysis" / "rules"
    dirty = [ln for ln in _git(["status", "--porcelain"], root).splitlines()]
    return {
        "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "os": platform.platform(),
        "machine": platform.machine(),
        "tools": tool_versions(),
        "aegisscan_commit": _git(["rev-parse", "HEAD"], root),
        "aegisscan_branch": _git(["rev-parse", "--abbrev-ref", "HEAD"], root),
        "working_tree_changes": dirty,
        "manifest_sha256": _sha256(manifest),
        "local_semgrep_rules": {p.name: _sha256(p) for p in sorted(rules_dir.glob("*_security.yml"))},
        "semgrep_registry_packs": snapshot_semgrep_packs(run_dir / "semgrep_packs"),
        "network_dependencies": "Semgrep downloads registry packs at scan time; OSV-Scanner queries api.osv.dev.",
        "mode": "static-only, privacy=standard, no LLM",
        "cache_path": str(cache),
        "cache_inside_gitignored_folder": cache_is_ignored(cache),
    }


# --------------------------------------------------------------------------- scanning
def _loc(base: Path) -> tuple[int, int]:
    """(code files, code lines) under *base*, counting the extensions the benchmark labels."""
    files = lines = 0
    for p in base.rglob("*"):
        if p.is_file() and p.suffix.lower() in _CODE_EXTS and ".git" not in p.parts:
            files += 1
            try:
                lines += len(p.read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                pass
    return files, lines


def _row(f, base: Path) -> dict | None:
    p = f.file_path if f.file_path.is_absolute() else base / f.file_path
    try:
        rel = p.resolve().relative_to(base).as_posix()
    except (ValueError, OSError):
        return None
    return {"file": rel, "line_start": f.line_start, "line_end": f.line_end, "tool": f.rule_source,
            "category": str(f.category), "severity": f.severity.value, "confidence": f.confidence,
            "cwe": list(f.cwe), "issue": f.issue_type, "audit": f.audit}


def scan_source(cache: Path, src: Source) -> dict:
    """Scan one checkout with every static tool. Never raises: a failure is part of the record."""
    from scanner.intelligence.correlator import correlate
    from scanner.intelligence.deduplicator import deduplicate
    from scanner.static_analysis import status
    from scanner.static_analysis.runner import run_all_tools

    base = (cache / src.id).resolve()
    code_files, code_lines = _loc(base)
    rec: dict = {"source": src.id, "commit": src.commit, "code_files": code_files, "code_lines": code_lines,
                 "status": "ok", "tool_issues": {}, "tools_run": [], "raw": [], "combined": [], "seconds": 0.0}
    t0 = time.monotonic()
    try:
        with status.collect() as issues:
            findings, tools_run = run_all_tools(base, privacy="standard")
            gave_up = status.files_only()
            # What each tool reported per file (diagnosis only): explains results that vanish between runs.
            rec["tool_file_errors"] = status.file_errors()
        # A tool that only gave up on some files (a Semgrep rule timeout) is not incomplete for the whole
        # checkout: pair_analysis counts it incomplete only when one of those files is a fix-region file.
        rec["tool_issues"] = {tool: why for tool, why in issues.items() if tool not in gave_up}
        rec["tool_gave_up"] = gave_up
        rec["tool_notes"] = {tool: issues[tool] for tool in gave_up if tool in issues}
        rec["tools_run"] = list(tools_run)
        rec["raw"] = [r for r in (_row(f, base) for f in findings) if r]
        deduped, _ = deduplicate(findings)
        combined, _ = correlate(deduped)
        rec["combined"] = [r for r in (_row(f, base) for f in combined) if r]
        if rec["tool_issues"]:
            rec["status"] = "partial"
    except Exception as exc:   # noqa: BLE001
        rec["status"] = "failed"
        rec["error"] = f"{type(exc).__name__}: {exc}"
    rec["seconds"] = round(time.monotonic() - t0, 1)
    return rec


# --------------------------------------------------------------------------- fix regions
@dataclass(frozen=True)
class Region:
    vuln: tuple[int, int]
    fixed: tuple[int, int]
    size: int


def _read(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def diff_regions(vuln_file: Path, fixed_file: Path) -> list[Region]:
    """Every changed hunk between the vulnerable and the fixed file (1-based, inclusive).

    A pure insertion has no lines on the vulnerable side, so it is the line before and after the insertion point.
    """
    old, new = _read(vuln_file), _read(fixed_file)
    out: list[Region] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if " ".join(" ".join(old[i1:i2]).split()) == " ".join(" ".join(new[j1:j2]).split()):
            continue   # re-indented or re-wrapped only: not a change to what the code does
        v = (i1 + 1, i2) if i2 > i1 else (max(1, i1), min(len(old), i1 + 1) or 1)
        f = (j1 + 1, j2) if j2 > j1 else (max(1, j1), min(len(new), j1 + 1) or 1)
        out.append(Region(v, f, (i2 - i1) + (j2 - j1)))
    return out


def _hits_region(rows: Sequence[dict], rel: str, region: tuple[int, int], tol: int, tool: str | None) -> bool:
    lo, hi = region[0] - tol, region[1] + tol
    for r in rows:
        if r["file"] != rel or (tool is not None and r["tool"] != tool):
            continue
        if r["category"] in _NOT_SECURITY_CATEGORIES:
            continue
        if r["line_start"] <= hi and r["line_end"] >= lo:
            return True
    return False


def _gave_up_on_region(scope: str, recs: Sequence[dict], region_files: set[str]) -> bool:
    """True when a tool of *scope* dropped the results of one of the pair's fix-region files (either side).
    Records from before this was tracked have no ``tool_gave_up`` and score as they always did."""
    return any(set(rec.get("tool_gave_up", {}).get(k, ())) & region_files
               for rec in recs for k in _TOOL_ISSUE_KEYS[scope])


# --------------------------------------------------------------------------- second column: same function, CWE family
# A wider second column, shown next to the line-window rate and never replacing it (owner's decision, 2026-12-09).
# Everything below was fixed before any run was scored with it; change it only for a reason that is not a score.
# Groups: OWASP BenchmarkPython's CWE_FAMILY (scanner/evaluation/owasp_python.py) plus the MITRE child ids that
# GitHub advisories use for the same weakness. A CWE in no group is its own family.
_CWE_GROUPS: tuple[frozenset[str], ...] = tuple(frozenset(f"CWE-{n}" for n in g) for g in (
    (22, *range(23, 37), 73),          # path traversal: CWE-22 and its relative/absolute traversal children
    (77, 78, 88),                      # command and argument injection
    (94, 95),                          # code / eval injection
    (79, 80, 83, 86, 87),              # cross-site scripting
    (327, 328, 916),                   # weak hash or cipher
    (330, 338),                        # weak randomness
    (611, 776),                        # XXE / entity expansion
    (614, 1004),                       # cookie flags
))
_FUNCTION_SYMBOLS = frozenset({"function", "method"})


def cwe_family(cwes: Sequence[str]) -> frozenset[str]:
    """The advisory's CWE ids plus every id in a group with one of them."""
    out: set[str] = set()
    for c in cwes:
        out |= next((g for g in _CWE_GROUPS if c in g), frozenset({c}))
    return frozenset(out)


def function_spans(path: Path) -> list[tuple[int, int]]:
    """Line ranges of every function and method tree-sitter finds in *path* (nested ones included)."""
    from scanner.chunking.dispatcher import chunk_file
    from scanner.ingestion.classifier import FileClassifier
    try:
        chunks = chunk_file(FileClassifier().classify(path))
    except Exception:   # noqa: BLE001 - no grammar or unreadable: the caller falls back to the line window
        return []
    return [(c.line_start, c.line_end) for c in chunks if c.symbol_type in _FUNCTION_SYMBOLS]


def enclosing_span(spans: Sequence[tuple[int, int]], region: tuple[int, int], tol: int) -> tuple[int, int]:
    """The innermost functions overlapping *region*, as one line range. Outside any function: the region
    widened by *tol*, the same window the first column uses."""
    lo, hi = region
    over = [s for s in spans if s[0] <= hi and s[1] >= lo]
    inner = [s for s in over if not any(o != s and s[0] <= o[0] and o[1] <= s[1] for o in over)]
    if not inner:
        return (lo - tol, hi + tol)
    return (min(s[0] for s in inner), max(s[1] for s in inner))


def _hits_function(rows: Sequence[dict], rel: str, span: tuple[int, int], family: frozenset[str], tool: str | None) -> bool:
    for r in rows:
        if r["file"] != rel or (tool is not None and r["tool"] != tool) or r["category"] in _NOT_SECURITY_CATEGORIES:
            continue
        if r["line_start"] <= span[1] and r["line_end"] >= span[0] and family & set(r.get("cwe") or ()):
            return True
    return False


def pair_analysis(cache: Path, sources: Sequence[Source], recs: dict[str, dict]) -> dict:
    """Per pair, per tool: did the tool flag the fix's changed lines in the vulnerable code, and not in the fixed code."""
    by_id = {s.id: s for s in sources}
    pairs: list[dict] = []
    skipped: list[dict] = []
    for s in sources:
        if not s.id.endswith("-vuln"):
            continue
        fix = by_id.get(s.id[: -len("-vuln")] + "-fix")
        if fix is None:
            skipped.append({"pair": s.id, "reason": "skipped: no matching -fix source in manifest"})
            continue
        vrec, frec = recs.get(s.id), recs.get(fix.id)
        if not vrec or not frec or vrec["status"] == "failed" or frec["status"] == "failed":
            skipped.append({"pair": s.id, "reason": "skipped: a side failed to scan"})
            continue
        regions: list[tuple[str, Region]] = []
        file_lines = 0
        in_region_lines = 0
        for rel in s.files:
            vf, ff = cache / s.id / rel, cache / fix.id / rel
            if not (vf.is_file() and ff.is_file()):
                skipped.append({"pair": s.id, "reason": f"file {rel} left out (missing on one side, e.g. added by the fix); the pair's other files are still scored"})
                continue
            n = len(_read(vf))
            rs = diff_regions(vf, ff)
            file_lines += n
            in_region_lines += len({ln for r in rs for ln in range(r.vuln[0], r.vuln[1] + 1)})
            regions += [(rel, r) for r in rs]
        if not regions:
            skipped.append({"pair": s.id, "reason": "skipped: no changed lines found in the listed files"})
            continue
        entry: dict = {"pair": s.id[: -len("-vuln")], "language": language_of(s.files[0]) if s.files else "other",
                       "regions": len(regions), "region_line_share": round(in_region_lines / max(1, file_lines), 3),
                       "cwes": list(s.cwes), "tools": {}}
        family = cwe_family(s.cwes)
        vspans = {rel: function_spans(cache / s.id / rel) for rel in {rel for rel, _ in regions}}
        fspans = {rel: function_spans(cache / fix.id / rel) for rel in vspans}
        # Per hunk: (file, function around the vulnerable lines, function around the matching fixed lines).
        funcs = [(rel, enclosing_span(vspans[rel], r.vuln, REGION_TOLERANCE), enclosing_span(fspans[rel], r.fixed, REGION_TOLERANCE))
                 for rel, r in regions]
        for scope in DETECTION_SCOPES:
            vrows, frows = _scope_rows(vrec, scope), _scope_rows(frec, scope)
            tool = None if scope in ("combined", "combined_vuln") else scope
            if not _applies(scope, s.files):
                entry["tools"][scope] = {"state": "not_applicable"}
                continue
            if scope in OPTIONAL_TOOLS and any("tools_run" in rec and scope not in rec["tools_run"]
                                               and scope not in rec["tool_issues"] for rec in (vrec, frec)):
                entry["tools"][scope] = {"state": "not_run"}
                continue
            if any(k in rec["tool_issues"] for rec in (vrec, frec) for k in _TOOL_ISSUE_KEYS[scope]) \
                    or _gave_up_on_region(scope, (vrec, frec), {rel for rel, _ in regions}):
                entry["tools"][scope] = {"state": "tool_incomplete"}
                continue
            hit = [(rel, r) for rel, r in regions if _hits_region(vrows, rel, r.vuln, REGION_TOLERANCE, tool)]
            strict = [(rel, r) for rel, r in regions if _hits_region(vrows, rel, r.vuln, 0, tool)]
            silenced = [(rel, r) for rel, r in hit if not _hits_region(frows, rel, r.fixed, REGION_TOLERANCE, tool)]
            entry["tools"][scope] = {"state": "scored", "hit": bool(hit), "hit_strict": bool(strict), "silenced": bool(silenced),
                                      "regions_hit": len(hit), "regions_silenced": len(silenced)}
            if family:   # second column; None when the advisory names no CWE
                fhit = [(rel, fs) for rel, vs, fs in funcs if _hits_function(vrows, rel, vs, family, tool)]
                fsil = [x for x in fhit if not _hits_function(frows, x[0], x[1], family, tool)]
                entry["tools"][scope].update(func_cwe_hit=bool(fhit), func_cwe_silenced=bool(fsil))
            else:
                entry["tools"][scope].update(func_cwe_hit=None, func_cwe_silenced=None)
        pairs.append(entry)
    return {"pairs": pairs, "skipped": skipped, "tolerance_lines": REGION_TOLERANCE}


# --------------------------------------------------------------------------- summary
def _security(rows: Sequence[dict]) -> list[dict]:
    return [r for r in rows if r["category"] not in _NOT_SECURITY_CATEGORIES]


def summarise(sources: Sequence[Source], recs: dict[str, dict], pairs: dict) -> dict:
    per_tool: dict[str, dict] = {}
    for tool in (*ALL_TOOLS, "combined"):
        by_sev: Counter = Counter()
        n = 0
        for rec in recs.values():
            rows = rec["combined"] if tool == "combined" else [r for r in rec["raw"] if r["tool"] == tool]
            n += len(rows)
            by_sev.update(r["severity"] for r in rows)
        per_tool[tool] = {"findings": n, "by_severity": dict(by_sev)}
    detection: dict[str, dict] = {}
    pl = pairs["pairs"]
    for scope in DETECTION_SCOPES:
        sc = [p["tools"][scope] for p in pl if p["tools"][scope]["state"] == "scored"]
        n = len(sc)
        hits = sum(t["hit"] for t in sc)
        strict = sum(t["hit_strict"] for t in sc)
        sil = sum(t["silenced"] for t in sc)
        ci = [round(x, 3) for x in wilson(hits, n)] if n else None
        fc = [t for t in sc if t.get("func_cwe_hit") is not None]
        fhits = sum(t["func_cwe_hit"] for t in fc)
        detection[scope] = {"func_cwe_pairs": len(fc), "func_cwe_hit": fhits,
                            "func_cwe_silenced": sum(t["func_cwe_silenced"] for t in fc),
                            "func_cwe_ci95": [round(x, 3) for x in wilson(fhits, len(fc))] if fc else None,
                            "pairs": n,
                            "not_applicable": sum(p["tools"][scope]["state"] == "not_applicable" for p in pl),
                            "tool_incomplete": sum(p["tools"][scope]["state"] == "tool_incomplete" for p in pl),
                            "not_run": sum(p["tools"][scope]["state"] == "not_run" for p in pl), "region_hit": hits, "region_hit_strict": strict, "silenced": sil,
                            "hit_rate": round(hits / n, 3) if n else None,
                            "hit_ci95": ci}
    by_language: dict[str, dict] = {}
    for lang in sorted({p.get("language", "other") for p in pl}):
        by_language[lang] = {}
        for scope in LANGUAGE_SCOPES:
            sc = [p["tools"][scope] for p in pl if p.get("language", "other") == lang and p["tools"][scope]["state"] == "scored"]
            n, hits = len(sc), sum(t["hit"] for t in sc)
            by_language[lang][scope] = {"pairs": n, "region_hit": hits, "hit_rate": round(hits / n, 3) if n else None,
                                        "hit_ci95": [round(x, 3) for x in wilson(hits, n)] if n else None}
    concentration: dict[str, list[dict]] = {}
    for tool in ALL_TOOLS:
        c: Counter = Counter()
        for sid, rec in recs.items():
            for r in rec["raw"]:
                if r["tool"] == tool:
                    c[(sid, r["file"])] += 1
        total = sum(c.values())
        concentration[tool] = [{"source": k[0], "file": k[1], "findings": v, "share": round(v / total, 3)} for k, v in c.most_common(3)] if total else []
    return {"per_tool": per_tool, "pair_detection": detection, "by_language": by_language, "concentration": concentration,
            "scan_status": dict(Counter(r["status"] for r in recs.values())),
            "total_seconds": round(sum(r["seconds"] for r in recs.values()), 1)}


# --------------------------------------------------------------------------- reproducibility
def _key(r: dict) -> tuple:
    return (r["tool"], r["file"], r["line_start"], r["line_end"], r["issue"])


def compare_runs(recs: dict[str, dict], other_raw: Path) -> dict:
    """Finding-by-finding difference between this run and an earlier run's raw files (same sources, same tools)."""
    out: dict = {"sources_compared": 0, "identical_sources": 0, "differences": []}
    for sid, rec in recs.items():
        f = other_raw / f"{sid}.json"
        if not f.is_file():
            continue
        old = json.loads(f.read_text(encoding="utf-8"))
        out["sources_compared"] += 1
        a, b = Counter(map(_key, rec["raw"])), Counter(map(_key, old["raw"]))
        only_new, only_old = a - b, b - a
        if not only_new and not only_old:
            out["identical_sources"] += 1
            continue
        by_tool: Counter = Counter()
        for k, v in (only_new + only_old).items():
            by_tool[k[0]] += v
        out["differences"].append({"source": sid, "only_in_this_run": sum(only_new.values()), "only_in_earlier_run": sum(only_old.values()),
                                   "by_tool": dict(by_tool)})
    return out


# --------------------------------------------------------------------------- report
def render_markdown(env: dict, sources: Sequence[Source], recs: dict[str, dict], pairs: dict, summ: dict, repro: dict | None = None) -> str:
    L: list[str] = []
    a = L.append
    split = env.get("split", "dev")
    n_src = len(sources)
    n_pairs = sum(s.id.endswith("-vuln") for s in sources)
    n_apps = sum(not s.id.endswith(("-vuln", "-fix")) for s in sources)
    a("# AegisScan v2 baseline (static mode)" + (" - held-out pairs" if split == "heldout" else "") + "\n")
    if split == "heldout":
        a("> **Held-out set.** These pairs were chosen by fixed rules before any scan and are never used to choose a rule change. "
          "Every scoring is logged in `benchmarks/v2/HELDOUT_PAIRS_LOG.md`.\n")
    a(f"Recorded {env['date_utc']} on `{env['aegisscan_branch']}` at commit `{env['aegisscan_commit'][:10]}`. "
      f"Mode: {env['mode']}. No detection rule was changed to produce these numbers.\n")
    if env.get("cache_inside_gitignored_folder"):
        a("> **WARNING: the sources were scanned inside a folder the repository's .gitignore excludes.** OSV-Scanner then skips every dependency manifest, "
          "so its row below reads 0 for a reason that has nothing to do with the code. Do not quote the OSV or combined dependency figures from this run.\n")
    a("## 1. What this baseline is, and is not\n")
    a("- **Precision, recall and false-positive rate against human labels are NOT reported.** Human labelling was dropped (2026-12-05: "
      "no independent labeller), and AI-written labels are not used as ground truth (they were the weakness of the earlier held-out check).")
    a(f"- What *is* measured: (a) raw output of every tool on all {n_src} pinned checkouts, (b) a label-free **fix-region detection rate** from the {n_pairs} advisory patches, (c) tool failures and timing.")
    a("- A **fix-region hit** means a tool reported a security finding on, or within "
      f"{pairs['tolerance_lines']} lines of, a line the fix commit changed. It is a detection rate on {n_pairs} known, since-fixed bugs. It is not recall over all bugs, "
      "it does not check that the finding names the right weakness, and a fix may also change lines unrelated to the vulnerability.")
    a("- Findings on code the fix did not touch are **unlabelled**, not false positives. Without labels they cannot be called either.\n")
    a("## 2. How changed lines are mapped to findings\n")
    a("1. For each file the manifest lists for a pair, the vulnerable and fixed versions are compared line by line (`difflib.SequenceMatcher`). Each differing block is a *hunk*. "
      "A hunk that differs only in whitespace is ignored.")
    a("2. The vulnerable-side region of a hunk is the lines it replaces or deletes. A pure insertion has no vulnerable lines, so its region is the line before and the line after the insertion point.")
    a(f"3. A tool's finding is a **region hit** when its line range overlaps a vulnerable-side region widened by {pairs['tolerance_lines']} lines on each side (so a finding reported on a call a few lines above the changed line still counts). "
      "The *exact lines only* column uses no widening.")
    a("4. **Line shifts.** Once earlier hunks add or remove lines, the fixed file's line numbers differ from the vulnerable file's, so fixed-side regions are not found by reusing vulnerable-side numbers. "
      "Each hunk carries its own fixed-side range from the same diff, and 'gone in fixed code' looks for a same-tool finding at that range (same widening). Moved code appears as a deletion plus an insertion, so a finding that merely followed moved code can read as 'gone'.")
    a("5. Only security findings count (not `performance` or `dependencies`). `combined` uses the pipeline output after deduplication and correlation; a single tool uses that tool's raw findings.")
    a("6. Known weaknesses: a hit near a changed line is not proof the finding is about the fixed bug; a fix that also refactors makes regions large (see the *share* column); and a correct finding more than the tolerance away from the changed line is missed.")
    a("7. **Second column: same function, CWE family.** Shown next to the line-window hit, never replacing it. A finding counts when it sits anywhere in the innermost function or method "
      "(tree-sitter) that overlaps a changed hunk, **and** one of its CWE ids is in the family of the advisory's CWEs (`cwes` in the manifest, from the GitHub advisory). "
      "A hunk outside any function uses the same +/-3 line window. A finding with no CWE never counts. Families are fixed groups in `scanner/evaluation/v2_baseline.py` (`_CWE_GROUPS`): "
      "OWASP BenchmarkPython's groups plus MITRE child ids (path traversal 22-36 and 73; command 77, 78, 88; code 94, 95; XSS 79, 80, 83, 86, 87); any other CWE is its own family. "
      "It catches a correct report a few lines above a check the fix added, and it rejects an unrelated finding that happens to be near a changed line. "
      "'Gone in fixed code' for this column means no same-tool finding of the family remains in the matching function of the fixed file.\n")
    a("### Counting rules for cases that are not misses\n")
    a("- **Unsupported language:** a pair whose listed files a tool cannot analyse (Bandit reads Python only; Semgrep is limited to the languages its packs and local rules cover) is `n/a` for that tool and left out of its denominator. It is not a false negative.")
    a("- **Failed or incomplete scan:** if a tool timed out, was missing, or produced an unreadable report on either side of a pair, the pair is `incomplete` for that tool and left out. A failed source scan removes the pair from every row and is listed in section 6. A tool that only gave up on some files (a Semgrep rule timeout, memory or stack limit, a rule cut off after too many matches, or an engine failure on the file) makes the pair incomplete for that tool only when one of those files is a fix-region file; the files are listed in section 6.")
    a("- **Unreviewed findings:** a finding in code the fix did not touch is neither a false positive nor a true positive. It stays unlabelled until a person reviews it.\n")
    a(f"## 3. Fix-region detection on the {n_pairs} vulnerability/fix pairs\n")
    d = summ["pair_detection"]
    a("| Scope | Pairs scored | Not applicable | Tool incomplete | Region hit (+/-3 lines) | Hit rate (95% Wilson) | Hit, exact lines only | Hit and gone in fixed code "
      "| Same function, CWE family (95% Wilson) | Same function, CWE family, gone in fixed code |")
    a("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for scope in DETECTION_SCOPES:
        x = d[scope]
        if not x["pairs"] and x.get("not_run"):
            a(f"| {scope} | off: not run in this baseline | | | | | | | | |")
            continue
        ci = f"{x['hit_rate']:.0%} ({x['hit_ci95'][0]:.0%}-{x['hit_ci95'][1]:.0%})" if x["hit_rate"] is not None else "n/a"
        fn = x.get("func_cwe_pairs", 0)
        fcell = (f"{x['func_cwe_hit']} of {fn} ({x['func_cwe_ci95'][0]:.0%}-{x['func_cwe_ci95'][1]:.0%})" if fn else "n/a")
        a(f"| {scope} | {x['pairs']} | {x['not_applicable']} | {x['tool_incomplete']} | {x['region_hit']} | {ci} | {x['region_hit_strict']} | {x['silenced']} "
          f"| {fcell} | {x.get('func_cwe_silenced', 0) if fn else 'n/a'} |")
    a("\n`Hit and gone in fixed code` counts pairs where the tool flagged the vulnerable lines and no same-tool finding remains at the matching fixed lines. "
      "That is the strongest label-free evidence that a finding was about the fixed bug. Gitleaks and OSV are not expected to find these bugs (secrets and known-CVE dependencies). "
      "`combined_vuln` is `combined` without audit notes (a dangerous API flagged by its presence, `scanner/static_analysis/audit.py`): "
      "the gap between the two rows is how many real bugs were caught only by audit rules.\n")
    a("### By language\n")
    a("Language of the pair's first listed file. Small groups: read the interval, not the rate.\n")
    a("| Language | Pairs | combined hit | combined (95% Wilson) | combined_vuln hit | combined_vuln (95% Wilson) |")
    a("|---|---:|---:|---:|---:|---:|")
    for lang, x in summ.get("by_language", {}).items():
        c, v = x["combined"], x["combined_vuln"]

        def rate(y: dict) -> str:
            return f"{y['hit_rate']:.0%} ({y['hit_ci95'][0]:.0%}-{y['hit_ci95'][1]:.0%})" if y["hit_rate"] is not None else "n/a"
        a(f"| {lang} | {c['pairs']} | {c['region_hit']} | {rate(c)} | {v['region_hit']} | {rate(v)} |")
    a("")
    a("### Per pair\n")
    a("| Pair | Advisory CWE | Changed hunks | Share of listed-file lines inside a hunk | " + " | ".join(DETECTION_SCOPES) + " | combined, same function + CWE family |")
    a("|---|---|---:|---:|" + ":--:|" * (len(DETECTION_SCOPES) + 1))

    def mark(t: dict) -> str:
        if t["state"] == "not_applicable":
            return "n/a"
        if t["state"] == "tool_incomplete":
            return "incomplete"
        if t["state"] == "not_run":
            return "off"
        return "hit, fixed" if t["silenced"] else ("hit" if t["hit"] else "-")
    def mark_func(t: dict) -> str:
        if t["state"] != "scored":
            return mark(t)
        if t.get("func_cwe_hit") is None:
            return "no CWE"
        return "hit, fixed" if t["func_cwe_silenced"] else ("hit" if t["func_cwe_hit"] else "-")
    for p in pairs["pairs"]:
        t = p["tools"]
        a(f"| {p['pair']} | {', '.join(p.get('cwes', [])) or '-'} | {p['regions']} | {p['region_line_share']:.0%} | "
          + " | ".join(mark(t[s]) for s in DETECTION_SCOPES if s in t) + f" | {mark_func(t['combined'])} |")
    a("\nA high share means the fix rewrote much of the listed files, so a hit there is weaker evidence.\n")
    a(f"## 4. Findings per tool (all {n_src} checkouts)\n")
    a("| Tool | Findings | Critical | High | Medium | Low | Info |")
    a("|---|---:|---:|---:|---:|---:|---:|")
    for tool, x in summ["per_tool"].items():
        s = x["by_severity"]
        a(f"| {tool} | {x['findings']} | {s.get('critical', 0)} | {s.get('high', 0)} | {s.get('medium', 0)} | {s.get('low', 0)} | {s.get('info', 0)} |")
    a("\n`combined` is the pipeline output after deduplication and correlation; it is not the sum of the rows above it.\n")
    a("### Where each tool's findings come from\n")
    a("Totals can be dominated by one file. These are the three largest single-file contributions per tool. They are observations about concentration, not verdicts: nothing here is labelled a false positive.\n")
    a("| Tool | Largest contributors (source: file, findings, share of the tool's total) |")
    a("|---|---|")
    for tool, items in summ["concentration"].items():
        a(f"| {tool} | " + ("; ".join(f"{i['source']}: `{i['file']}` ({i['findings']}, {i['share']:.0%})" for i in items) or "no findings") + " |")
    a("")
    a("## 5. Per source\n")
    a("| Source | Role | Code files | Code lines | Status | Seconds | " + " | ".join(ALL_TOOLS) + " | combined |")
    a("|---|---|---:|---:|---|---:|" + "---:|" * (len(ALL_TOOLS) + 1))
    for s in sources:
        r = recs.get(s.id)
        if not r:
            a(f"| {s.id} | - | - | - | not scanned | - | " + " | ".join("-" for _ in ALL_TOOLS) + " | - |")
            continue
        cnt = Counter(x["tool"] for x in r["raw"])
        role = "vulnerable" if s.id.endswith("-vuln") else "fixed" if s.id.endswith("-fix") else "app"
        a(f"| {s.id} | {role} | {r['code_files']} | {r['code_lines']} | {r['status']} | {r['seconds']} | "
          + " | ".join(str(cnt.get(t, 0)) for t in ALL_TOOLS) + f" | {len(r['combined'])} |")
    a("")
    a("## 6. Failed, partial and skipped\n")
    bad = [(sid, r) for sid, r in recs.items() if r["status"] != "ok"]
    gave_up = [(sid, r) for sid, r in recs.items() if r.get("tool_gave_up")]
    if not bad and not gave_up and not pairs["skipped"]:
        a("None. Every tool ran to completion on every source and every pair was analysed.\n")
    for sid, r in bad:
        a(f"- **{sid}**: {r['status']}. " + ("; ".join(f"{t}: {why}" for t, why in r["tool_issues"].items()) or r.get("error", "")))
    for sid, r in gave_up:
        # Not a failed scan: the pair is incomplete for that tool only if one of these is a fix-region file.
        a(f"- **{sid}**: " + "; ".join(f"{t} gave up on {', '.join(files)}" for t, files in r["tool_gave_up"].items()))
    for sk in pairs["skipped"]:
        a(f"- pair {sk['pair']}: {sk['reason']}")
    a("")
    a("## 7. Environment and reproduction\n")
    a("| | |")
    a("|---|---|")
    a(f"| OS | {env['os']} ({env['machine']}) |")
    for k, v in env["tools"].items():
        a(f"| {k} | {v} |")
    a(f"| Manifest sha256 | `{env['manifest_sha256']}` |")
    for name, h in env["local_semgrep_rules"].items():
        a(f"| local rules `{name}` | `{h[:16]}...` |")
    for pack, info in env["semgrep_registry_packs"].items():
        a(f"| Semgrep pack `p/{pack}` | " + (f"`{info['sha256'][:16]}...` ({info['bytes']} bytes)" if "sha256" in info else info["error"]) + " |")
    if env["working_tree_changes"]:
        a(f"| Uncommitted changes at run time | {len(env['working_tree_changes'])} path(s), listed in results.json |")
    a("\nTo repeat: fetch the sources (`python benchmarks/v2/tools/fetch.py`), copy or fetch them to a folder **outside** any git repository that ignores it, then "
      "`python benchmarks/v2/tools/baseline.py --cache <that folder>`. Compare with an earlier run using `--compare-run <earlier run folder>`.\n")
    a("## 8. Reproducibility\n")
    if repro is None:
        a("No earlier run was supplied (`--compare-run`), so repeatability is not yet shown.\n")
    else:
        a(f"Compared with an earlier run of the same sources: {repro['identical_sources']} of {repro['sources_compared']} sources produced exactly the same findings "
          "(same tool, file, line range and issue).\n")
        for d in repro["differences"]:
            a(f"- {d['source']}: {d['only_in_this_run']} only in this run, {d['only_in_earlier_run']} only in the earlier run ({d['by_tool']})")
        a("")
    a("## 9. Limitations\n")
    for t in (
        "No human labels, so no precision, recall or false-positive rate. The fix-region rate above is a different quantity and must not be quoted as either.",
        "Pair checkouts are sparse: only the directories of each advisory's listed files were fetched. Cross-file flows that leave those directories cannot be seen, so these pairs under-test cross-file analysis.",
        f"{n_pairs} pairs is a small sample: the Wilson interval on a hit rate is wide, and the advisories skew to the languages that have GitHub advisories with a clean fix commit.",
        "Region hits count any security finding near a changed line. They do not check the CWE, and a nearby but unrelated finding would count. "
        "The second column checks the CWE family but accepts any line of the enclosing function, so a long function makes it easier to hit; "
        "and an advisory whose CWE differs from the one a tool reports for the same bug (for example code injection, CWE-94, reported as command injection, CWE-78) is a miss there.",
        "Semgrep is not deterministic. Three consecutive Semgrep runs on the same folder (calibre-web-h65g-vuln, rules and versions unchanged) returned 85, 89 and 93 findings, "
        "with individual findings appearing and disappearing between runs. Differences between two baseline runs in section 8 other than OSV are of this kind. "
        "Treat small Semgrep differences (a few findings in a file) as noise, and repeat a run several times before claiming that a rule change moved a number.",
        "Section 8 shows OSV differing between run 1 and run 2 because run 1 scanned inside a gitignored folder (OSV skipped every manifest). Run 1 is kept only as evidence of that and is not the baseline.",
        "Semgrep registry packs are downloaded at scan time and OSV is queried live. Both drift; the pack hashes above show whether a rerun used the same rules.",
        *([f"The {n_apps} application sources (dvna, nodegoat, pygoat, ...) deliberately contain many bugs but have no labels yet, so only finding counts are given for them."] if n_apps else []),
        "Scores in `ScanResult` are not part of this baseline.",
    ):
        a(f"- {t}")
    return "\n".join(L) + "\n"


def log_heldout_pairs(env: dict, summ: dict, path: Path = HELDOUT_PAIRS_LOG) -> None:
    """Append one line per held-out scoring, so how often the held-out pairs were looked at is on record."""
    if not path.exists():
        path.write_text("# Held-out real-code pairs: scorings\n\n"
                        "Every baseline run with `--split heldout` is appended here automatically. The held-out pairs are scored "
                        "rarely and never used to choose a rule change.\n\n"
                        "| Scored at | Branch | Commit | Pairs scored | combined hit | combined (95% Wilson) | combined_vuln hit | combined_vuln (95% Wilson) |\n"
                        "|---|---|---|---:|---:|---:|---:|---:|\n", encoding="utf-8")
    d = summ["pair_detection"]

    def cell(x: dict) -> str:
        return f"{x['hit_rate']:.0%} ({x['hit_ci95'][0]:.0%}-{x['hit_ci95'][1]:.0%})" if x["hit_rate"] is not None else "n/a"
    c, v = d["combined"], d["combined_vuln"]
    with path.open("a", encoding="utf-8") as fh:
        fh.write(f"| {datetime.now(timezone.utc).isoformat(timespec='seconds')} | `{env['aegisscan_branch']}` | `{env['aegisscan_commit'][:10]}` | "
                 f"{c['pairs']} | {c['region_hit']} | {cell(c)} | {v['region_hit']} | {cell(v)} |\n")


# --------------------------------------------------------------------------- main
def main_baseline(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Scan every pinned v2 source with every static tool and record the baseline.")
    p.add_argument("--manifest", type=Path, default=V2_DIR / "MANIFEST.toml")
    p.add_argument("--cache", type=Path, default=V2_DIR / ".cache")
    p.add_argument("--run-dir", type=Path, default=None, help="where raw per-source results go (default: benchmarks/v2/runs/<utc timestamp>)")
    p.add_argument("--only", nargs="*", help="scan only these source ids (smoke test)")
    p.add_argument("--resume", action="store_true", help="reuse per-source results already in --run-dir")
    p.add_argument("--compare-run", type=Path, default=None, help="an earlier run folder, to list findings that differ")
    p.add_argument("--out-json", type=Path, default=None)
    p.add_argument("--out-md", type=Path, default=None, help="default: BASELINE.md (dev) or BASELINE_HELDOUT.md (heldout)")
    p.add_argument("--split", choices=SPLITS, default="dev",
                   help="which manifest split to scan (default dev). heldout is scored rarely and every run is logged")
    taint_flag = p.add_mutually_exclusive_group()
    taint_flag.add_argument("--cross-file-taint", action="store_true",
                            help="force the cross-file taint tracker (aegis-taint) on (it is on by default)")
    taint_flag.add_argument("--no-cross-file-taint", action="store_true",
                            help="switch the tracker off, to compare with runs from before it was on by default")
    a = p.parse_args(argv)
    from scanner.taint.runner import ENV_SWITCH, enabled
    if a.cross_file_taint or a.no_cross_file_taint:
        os.environ[ENV_SWITCH] = "0" if a.no_cross_file_taint else "1"
    tracker_on = enabled()
    out_md = a.out_md or V2_DIR / ("BASELINE_HELDOUT.md" if a.split == "heldout" else "BASELINE.md")

    sources = [s for s in load_manifest(a.manifest) if s.split == a.split]
    run_dir = a.run_dir or V2_DIR / "runs" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    (run_dir / "raw").mkdir(parents=True, exist_ok=True)
    out_json = a.out_json or run_dir / "results.json"

    env_path = run_dir / "environment.json"
    if a.resume and env_path.is_file():
        env = json.loads(env_path.read_text(encoding="utf-8"))
    else:
        env = environment(a.manifest, run_dir, a.cache.resolve()) | {"split": a.split}
        if tracker_on:
            env["mode"] = env.get("mode", "") + ", cross-file taint tracker on (aegis-taint)"
        # Scan-time limits change what Semgrep reports, so a run states the ones it used.
        for var, label in (("AEGISSCAN_SEMGREP_RULE_TIMEOUT_S", "Semgrep per-rule timeout"),
                           ("AEGISSCAN_SEMGREP_TIMEOUT_S", "Semgrep run timeout")):
            if os.environ.get(var, "").strip():
                env["mode"] += f", {label} {os.environ[var].strip()} s ({var})"
        env_path.write_text(json.dumps(env, indent=1), encoding="utf-8")

    if a.resume and ("cross-file taint" in env.get("mode", "")) != tracker_on:
        raise SystemExit(f"{run_dir} was recorded with the tracker {'off' if tracker_on else 'on'}; resume it with "
                         + ("--no-cross-file-taint" if tracker_on else "the tracker on (the default)"))
    if env.get("split", "dev") != a.split:
        raise SystemExit(f"{run_dir} was a {env.get('split', 'dev')} run; --resume it with that --split")
    todo = [s for s in sources if not a.only or s.id in a.only]
    recs: dict[str, dict] = {}
    for i, s in enumerate(todo, 1):
        f = run_dir / "raw" / f"{s.id}.json"
        if a.resume and f.is_file():
            recs[s.id] = json.loads(f.read_text(encoding="utf-8"))
            print(f"[{i}/{len(todo)}] {s.id}: reused", flush=True)
            continue
        rec = scan_source(a.cache, s)
        f.write_text(json.dumps(rec), encoding="utf-8")
        recs[s.id] = rec
        print(f"[{i}/{len(todo)}] {s.id}: {rec['status']} {rec['seconds']}s raw={len(rec['raw'])} combined={len(rec['combined'])}"
              + (f" issues={rec['tool_issues']}" if rec["tool_issues"] else ""), flush=True)

    pairs = pair_analysis(a.cache, sources, recs)
    summ = summarise(todo, recs, pairs)
    repro = compare_runs(recs, a.compare_run / "raw") if a.compare_run else None
    if env.get("cache_inside_gitignored_folder"):
        print("WARNING: --cache is inside a gitignored folder; OSV-Scanner will skip every manifest. Use a folder outside the repository.", flush=True)
    out_json.write_text(json.dumps({"environment": env, "pairs": pairs, "summary": summ, "reproducibility": repro,
                                    "sources": {k: {x: v for x, v in r.items() if x not in ("raw", "combined")} | {"raw_findings": len(r["raw"]), "combined_findings": len(r["combined"])}
                                                for k, r in recs.items()}}, indent=1), encoding="utf-8")
    out_md.write_text(render_markdown(env, todo, recs, pairs, summ, repro), encoding="utf-8")
    if a.split == "heldout" and not a.only:
        log_heldout_pairs(env, summ, HELDOUT_PAIRS_LOG)
        print(f"Logged this held-out scoring in {HELDOUT_PAIRS_LOG}")
    print(f"Wrote {out_json} and {out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main_baseline())
