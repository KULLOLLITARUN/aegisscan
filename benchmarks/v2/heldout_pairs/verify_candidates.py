"""Verify pair candidates by fetching each fix commit and its parent (git data only; nothing is executed).
Usage: python -I verify_candidates.py <candidates.json> <work dir> <out.json> <per-ecosystem quota>"""
import json
import os
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

CANDS, WORK, OUT, QUOTA = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4])
SEED = 20261205
CODE = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java", ".php", ".cs"}
NOT_CODE = re.compile(r"(^|/)(tests?|__tests__|spec|specs|testdata|fixtures?|docs?|examples?)/|"
                      r"(_test\.go|\.test\.[jt]sx?|\.spec\.[jt]sx?|Test\.java|Tests?\.cs|_test\.py|test_[^/]*\.py)$",
                      re.IGNORECASE)
LICENCES = [("AGPL-3.0", r"GNU AFFERO GENERAL PUBLIC LICENSE"), ("LGPL", r"GNU LESSER GENERAL PUBLIC LICENSE"),
            ("GPL-3.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 3"), ("GPL-2.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 2"),
            ("Apache-2.0", r"Apache License,?\s+Version 2\.0"), ("MPL-2.0", r"Mozilla Public License,? (v\. |Version )2\.0"),
            ("MIT", r"Permission is hereby granted, free of charge"), ("ISC", r"Permission to use, copy, modify, and/or distribute"),
            ("BSD", r"Redistribution and use in source and binary forms"), ("Unlicense", r"This is free and unencumbered software")]
COPYLEFT = {"AGPL-3.0", "GPL-3.0", "GPL-2.0", "LGPL"}
ENV = {**os.environ, "GIT_CEILING_DIRECTORIES": str(WORK.parent), "GIT_TERMINAL_PROMPT": "0"}


def git(cwd, *args, timeout=180):
    r = subprocess.run(["git", "-c", "core.hooksPath=", *args], cwd=cwd, capture_output=True, timeout=timeout,
                       text=True, encoding="utf-8", errors="replace", env=ENV)
    if r.returncode:
        raise RuntimeError(r.stderr.strip()[:200])
    return r.stdout


def _rm(path):
    """Delete a git work folder on Windows, where git makes its object files read-only."""
    import stat

    def onerror(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    if path.exists():
        shutil.rmtree(path, onerror=onerror)


def check(c):
    d = WORK / c["ghsa"]
    _rm(d)
    d.mkdir(parents=True)
    git(d, "init", "-q")
    git(d, "remote", "add", "origin", f"https://github.com/{c['owner']}/{c['repo']}")
    git(d, "fetch", "-q", "--depth", "2", "--filter=blob:none", "origin", c["fix"])
    parents = git(d, "rev-list", "--parents", "-n", "1", c["fix"]).split()[1:]
    if len(parents) != 1:
        return None, f"{len(parents)} parents"
    files = [f for f in git(d, "diff-tree", "--no-commit-id", "-r", "--name-only", c["fix"]).splitlines() if f]
    code = [f for f in files if Path(f).suffix.lower() in CODE and not NOT_CODE.search(f)]
    if not 1 <= len(code) <= 2:
        return None, f"{len(code)} code files changed"
    licence = None
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING", "license", "LICENSE-MIT"):
        try:
            text = git(d, "show", f"{c['fix']}:{name}", timeout=60)
        except RuntimeError:
            continue
        licence = next((lic for lic, pat in LICENCES if re.search(pat, text, re.IGNORECASE)), None)
        if licence:
            break
    if not licence:
        return None, "licence not recognised"
    return {**c, "parent": parents[0], "files": code, "license": licence,
            "redistributable": licence not in COPYLEFT}, "ok"


def check_and_clean(c):
    try:
        return check(c)
    finally:
        _rm(WORK / c["ghsa"])


cands = json.loads(CANDS.read_text(encoding="utf-8"))
by_eco = {}
for c in cands:
    by_eco.setdefault(c["ecosystem"], []).append(c)
rng = random.Random(SEED)
results = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {"kept": [], "rejected": []}
done = {r["ghsa"] for r in results["kept"]} | {r["ghsa"] for r in results["rejected"]}
for eco in sorted(by_eco):
    pool = sorted(by_eco[eco], key=lambda c: c["ghsa"])
    rng.shuffle(pool)
    for c in pool:
        if sum(k["ecosystem"] == eco for k in results["kept"]) >= QUOTA:
            break
        if c["ghsa"] in done:
            continue
        try:
            kept, why = check_and_clean(c)
        except Exception as exc:   # noqa: BLE001
            kept, why = None, f"fetch failed: {exc}"[:200]
        if kept:
            results["kept"].append(kept)
        else:
            results["rejected"].append({"ghsa": c["ghsa"], "ecosystem": eco, "why": why})
        OUT.write_text(json.dumps(results, indent=1), encoding="utf-8")
        print(f"{eco:9} {c['ghsa']} {c['owner']}/{c['repo']}: {why}", flush=True)
print({e: sum(k["ecosystem"] == e for k in results["kept"]) for e in by_eco})
