"""
OWASP BenchmarkPython scorecard: a synthetic suite with a published answer key.

What this measures, and what it does not
----------------------------------------
BenchmarkPython (https://github.com/OWASP-Benchmark/BenchmarkPython, GPL-3.0, v0.1) is 1,230 small
Flask route files, one test case each. Each case is either a real vulnerability or a safe look-alike,
and ``expectedresults-0.1.csv`` says which, with the CWE. Because the suite ships its own answers,
it gives a true-positive rate *and* a false-positive rate with no labelling by us.

It is synthetic: generated code, one weakness per file, single-file data flow. A good score shows
the scanner separates real from look-alike cases of these 14 weakness types in this style of code.
It does not show how the scanner does on real projects (that is the fix-pair baseline in
benchmarks/v2/BASELINE.md). Report the two side by side, never merged.

Scoring follows OWASP Benchmark's own method: a test case is *flagged* when the tool reports, in that
test file, a finding whose CWE matches the expected CWE. Per category: TPR = flagged real cases / real
cases, FPR = flagged safe cases / safe cases, score = TPR - FPR (Youden index; 0 = no better than
guessing). The overall figure is the unweighted mean of the per-category TPR and FPR, as OWASP does.

Two matching rules, fixed before the first scan so they cannot be tuned to the result:
  strict  the finding names exactly the expected CWE.
  family  the expected CWE or a close relative from ``CWE_FAMILY`` (MITRE child/variant ids, e.g.
          CWE-327 "broken or risky crypto algorithm" for the expected CWE-328 "weak hash").

The code is fetched into benchmarks/v2/.cache (git-ignored) and never committed or executed.
"""
from __future__ import annotations

import argparse
import json
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner.evaluation.v2 import wilson
from scanner.evaluation.v2_tools import V2_DIR, Source, _fetch_into, tool_versions
from scanner.models.cwe import parse_cwe

SOURCE_ID = "owasp-benchmark-python"
URL = "https://github.com/OWASP-Benchmark/BenchmarkPython"
COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"      # main on 2026-05-19, "v0.1"
LICENSE = "GPL-3.0"
ANSWER_KEY = "expectedresults-0.1.csv"
TEST_DIR = "testcode"
RUNS_DIR = V2_DIR / "runs" / "owasp-python"
TOOLS = ("bandit", "semgrep", "combined")

# Related CWE ids accepted under the "family" rule. Written before any scan; change it only with a
# reason that does not come from a score.
CWE_FAMILY: dict[str, frozenset[str]] = {
    "CWE-22": frozenset({"CWE-22", "CWE-23", "CWE-36", "CWE-73"}),     # path traversal
    "CWE-78": frozenset({"CWE-78", "CWE-77"}),                         # OS / generic command injection
    "CWE-79": frozenset({"CWE-79", "CWE-80"}),                         # XSS
    "CWE-89": frozenset({"CWE-89"}),
    "CWE-90": frozenset({"CWE-90"}),
    "CWE-94": frozenset({"CWE-94", "CWE-95"}),                         # code / eval injection
    "CWE-328": frozenset({"CWE-328", "CWE-327", "CWE-916"}),           # weak hash
    "CWE-330": frozenset({"CWE-330", "CWE-338"}),                      # weak randomness
    "CWE-501": frozenset({"CWE-501"}),
    "CWE-502": frozenset({"CWE-502"}),
    "CWE-601": frozenset({"CWE-601"}),
    "CWE-611": frozenset({"CWE-611", "CWE-776"}),                      # XXE / entity expansion
    "CWE-614": frozenset({"CWE-614", "CWE-1004"}),                     # cookie without Secure / HttpOnly
    "CWE-643": frozenset({"CWE-643"}),
}


@dataclass(frozen=True)
class Case:
    name: str
    category: str
    real: bool
    cwe: str          # "CWE-22"

    @property
    def file(self) -> str:
        return f"{TEST_DIR}/{self.name}.py"


def load_answer_key(path: Path) -> list[Case]:
    """Parse ``expectedresults-*.csv``: lines "name,category,true|false,cwe"; '#' lines are comments."""
    cases: list[Case] = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 4 or parts[2].lower() not in ("true", "false"):
            raise ValueError(f"{path.name} line {n}: expected 'name,category,true|false,cwe', got {line!r}")
        cwe = parse_cwe(parts[3])
        if not cwe:
            raise ValueError(f"{path.name} line {n}: no CWE in {parts[3]!r}")
        cases.append(Case(parts[0], parts[1], parts[2].lower() == "true", cwe[0]))
    names = [c.name for c in cases]
    if len(names) != len(set(names)):
        raise ValueError(f"{path.name}: duplicate test names")
    return cases


def accepted(expected: str, rule: str) -> frozenset[str]:
    if rule == "strict":
        return frozenset({expected})
    if rule == "family":
        return CWE_FAMILY.get(expected, frozenset({expected}))
    raise ValueError(f"unknown rule {rule!r}")


def cwes_by_file(rows: Iterable[Mapping]) -> dict[str, set[str]]:
    """file -> every CWE any finding in that file names."""
    out: dict[str, set[str]] = {}
    for r in rows:
        out.setdefault(str(r["file"]), set()).update(parse_cwe(r.get("cwe")))
    return out


@dataclass
class Tally:
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0

    @property
    def tpr(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def fpr(self) -> float | None:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else None

    def to_dict(self) -> dict:
        tpr, fpr = self.tpr, self.fpr
        return {"tp": self.tp, "fn": self.fn, "fp": self.fp, "tn": self.tn, "tpr": tpr, "fpr": fpr,
                "score": None if tpr is None or fpr is None else tpr - fpr,
                "tpr_ci": wilson(self.tp, self.tp + self.fn), "fpr_ci": wilson(self.fp, self.fp + self.tn)}


def score(cases: Sequence[Case], rows: Iterable[Mapping], rule: str) -> dict:
    """Per-category tallies plus OWASP's overall average (unweighted mean of category TPR and FPR)."""
    found = cwes_by_file(rows)
    cats: dict[str, Tally] = {}
    for c in cases:
        t = cats.setdefault(c.category, Tally())
        hit = bool(found.get(c.file, set()) & accepted(c.cwe, rule))
        if c.real:
            t.tp += hit
            t.fn += not hit
        else:
            t.fp += hit
            t.tn += not hit
    per = {k: cats[k].to_dict() for k in sorted(cats)}
    tprs = [v["tpr"] for v in per.values() if v["tpr"] is not None]
    fprs = [v["fpr"] for v in per.values() if v["fpr"] is not None]
    avg_tpr = sum(tprs) / len(tprs) if tprs else None
    avg_fpr = sum(fprs) / len(fprs) if fprs else None
    overall = {"tpr": avg_tpr, "fpr": avg_fpr,
               "score": None if avg_tpr is None or avg_fpr is None else avg_tpr - avg_fpr}
    return {"rule": rule, "categories": per, "overall": overall}


# --------------------------------------------------------------------------- fetch and scan
def fetch(cache: Path) -> Path:
    """Fetch exactly COMMIT into cache/SOURCE_ID. Idempotent. Never runs repository code."""
    import shutil

    dest = cache / SOURCE_ID
    if (dest / ".git").exists():
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=dest, capture_output=True, text=True,
                              encoding="utf-8", errors="replace").stdout.strip()
        if head == COMMIT:
            return dest
        shutil.rmtree(dest)
    _fetch_into(dest, URL, COMMIT, ())
    return dest


def scan(cache: Path) -> dict:
    """Static-only scan of the checkout, the same tools and merging the CLI uses."""
    from scanner.evaluation.v2_baseline import scan_source

    src = Source(id=SOURCE_ID, url=URL, commit=COMMIT, license=LICENSE, split="dev")
    return scan_source(cache, src)


def rows_for(rec: Mapping, tool: str) -> list[dict]:
    if tool == "combined":
        return list(rec.get("combined", []))
    return [r for r in rec.get("raw", []) if r.get("tool") == tool]


def scorecard(cases: Sequence[Case], rec: Mapping) -> dict:
    return {tool: {rule: score(cases, rows_for(rec, tool), rule) for rule in ("strict", "family")}
            for tool in TOOLS}


# --------------------------------------------------------------------------- report
def _pct(x: float | None) -> str:
    return "-" if x is None else f"{x * 100:.0f}%"


def _signed(x: float | None) -> str:
    return "-" if x is None else f"{x * 100:+.0f}"


def render_markdown(cases: Sequence[Case], rec: Mapping, card: Mapping, env: Mapping) -> str:
    real = sum(c.real for c in cases)
    out = [
        "# OWASP BenchmarkPython scorecard (static mode)",
        "",
        f"Recorded {env['recorded']} on `{env['branch']}` at commit `{env['commit']}`. Suite: "
        f"[BenchmarkPython]({URL}) v0.1 at `{COMMIT[:10]}` ({LICENSE}, fetched, not committed). "
        f"Mode: static-only, no LLM. Scan status: {rec.get('status')}, {rec.get('seconds')} s.",
        "",
        "## What this is, and is not",
        "",
        f"- {len(cases)} synthetic test cases with a published answer key: {real} real vulnerabilities and "
        f"{len(cases) - real} safe look-alikes, in {len({c.category for c in cases})} categories. "
        "No labelling by us.",
        "- A case is flagged when the tool reports the expected CWE in that test file. Score = TPR - FPR "
        "(0 = no better than guessing, 100 = perfect). Overall = unweighted mean over categories, as OWASP does.",
        "- *strict*: exact CWE. *family*: the expected CWE or a close relative fixed in "
        "`scanner/evaluation/owasp_python.py` before the first scan (e.g. CWE-327 for weak hash CWE-328).",
        "- Synthetic, single-file code. This is **not** detection quality on real projects; read it next to "
        "the fix-pair baseline in `benchmarks/v2/BASELINE.md`, never merged with it.",
        "- A finding that names no CWE, or a different one, does not count. Tools are scored on what they "
        "report, so a correct warning with a wrong or missing CWE is a miss here.",
        "",
        "## Overall",
        "",
        "| Tool | Rule | TPR | FPR | Score |",
        "|---|---|---:|---:|---:|",
    ]
    for tool in TOOLS:
        for rule in ("strict", "family"):
            o = card[tool][rule]["overall"]
            out.append(f"| {tool} | {rule} | {_pct(o['tpr'])} | {_pct(o['fpr'])} | {_signed(o['score'])} |")
    out += ["", "## Per category (combined, family rule)", "",
            "| Category | CWE | Real | Safe | TP | FP | TPR (95% CI) | FPR (95% CI) | Score |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    cwe_of = {c.category: c.cwe for c in cases}
    for cat, v in card["combined"]["family"]["categories"].items():
        lo, hi = v["tpr_ci"]
        flo, fhi = v["fpr_ci"]
        out.append(f"| {cat} | {cwe_of[cat]} | {v['tp'] + v['fn']} | {v['fp'] + v['tn']} | {v['tp']} | {v['fp']} | "
                   f"{_pct(v['tpr'])} ({_pct(lo)}-{_pct(hi)}) | {_pct(v['fpr'])} ({_pct(flo)}-{_pct(fhi)}) | "
                   f"{_signed(v['score'])} |")
    out += ["", "## Per category and tool (family rule, score)", "",
            "| Category | " + " | ".join(TOOLS) + " |", "|---|" + "---:|" * len(TOOLS)]
    for cat in card["combined"]["family"]["categories"]:
        out.append(f"| {cat} | " + " | ".join(_signed(card[t]["family"]["categories"][cat]["score"])
                                                for t in TOOLS) + " |")
    issues = rec.get("tool_issues") or {}
    out += ["", "## Reproduce", "",
            "```",
            "python benchmarks/v2/tools/owasp_python.py --scan --out benchmarks/v2/OWASP_PYTHON.md",
            "```",
            "",
            "Tools: " + ", ".join(v if str(v).lower().startswith(k.lower()) else f"{k} {v}"
                                  for k, v in env["tools"].items()) + ".",
            f"Tool issues: {json.dumps(issues) if issues else 'none'}.", ""]
    return "\n".join(out)


def _git_out(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Score AegisScan (static mode) on OWASP BenchmarkPython.")
    p.add_argument("--cache", type=Path, default=V2_DIR / ".cache")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--scan", action="store_true", help="fetch the pinned suite, scan it and save the run")
    g.add_argument("--from-run", type=Path, metavar="RUN.json", help="re-score a saved run without scanning")
    p.add_argument("--out", type=Path, help="write the Markdown scorecard here")
    args = p.parse_args(argv)

    if args.scan:
        base = fetch(args.cache)
        rec = scan(args.cache)
        env: dict[str, Any] = {"recorded": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "branch": _git_out("rev-parse", "--abbrev-ref", "HEAD"),
               "commit": _git_out("rev-parse", "--short=10", "HEAD"), "tools": tool_versions()}
        RUNS_DIR.mkdir(parents=True, exist_ok=True)
        run_file = RUNS_DIR / f"run-{env['recorded'].replace(':', '')}.json"
        run_file.write_text(json.dumps({"env": env, "rec": rec}, indent=1), encoding="utf-8")
        print(f"run saved: {run_file}")
    else:
        data = json.loads(args.from_run.read_text(encoding="utf-8"))
        env, rec = data["env"], data["rec"]
        base = args.cache / SOURCE_ID
    cases = load_answer_key(base / ANSWER_KEY)
    card = scorecard(cases, rec)
    md = render_markdown(cases, rec, card, env)
    if args.out:
        args.out.write_text(md, encoding="utf-8")
        print(f"scorecard written: {args.out}")
    else:
        print(md)
    return 0 if rec.get("status") != "failed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
