"""Choose PHP vulnerability/fix pairs from the OSV export of Packagist, by the fixed rules in README.md.

Git data only: nothing from the export or the repositories is executed.
Usage: python -I select_pairs.py <packagist all.zip> <main MANIFEST.toml> <work dir> <out dir>"""
import json
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import tomllib
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ZIP, MANIFEST, WORK, OUT = (Path(a) for a in sys.argv[1:5])
SEED = 20261222
SINCE = "2023-01-01"
WORKERS = 6
# The first kind that matches an advisory's CWEs decides its quota, so the rarer kinds come first.
KINDS = {"sql": ({"CWE-89"}, 12), "command_code": ({"CWE-77", "CWE-78", "CWE-94", "CWE-95"}, 10),
         "path": ({"CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-98"}, 12), "ssrf": ({"CWE-918"}, 6),
         "redirect": ({"CWE-601"}, 6), "xss": ({"CWE-79", "CWE-80"}, 18)}
# Applications the PHP rules were tuned on.
TUNED_ON = {("bookstackapp", "bookstack"), ("kanboard", "kanboard"), ("monicahq", "monica"), ("digininja", "dvwa")}
COMMIT = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{40})/?$")
PHP = {".php", ".phtml", ".inc"}
CODE = PHP | {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java", ".cs", ".vue", ".twig", ".tpl", ".latte"}
NOT_CODE = re.compile(r"(^|/)(tests?|__tests__|spec|specs|testdata|fixtures?|docs?|examples?)/|Test\.php$|\.(test|spec)\.[jt]sx?$", re.I)
PLAIN = re.compile(r"[\w./-]+")
LICENCES = [("AGPL-3.0", r"GNU AFFERO GENERAL PUBLIC LICENSE"), ("LGPL", r"GNU LESSER GENERAL PUBLIC LICENSE"),
            ("GPL-3.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 3"), ("GPL-2.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 2"),
            ("Apache-2.0", r"Apache License,?\s+Version 2\.0"), ("MPL-2.0", r"Mozilla Public License,? (v\. |Version )2\.0"),
            ("MIT", r"Permission is hereby granted, free of charge"), ("BSD", r"Redistribution and use in source and binary forms")]
COPYLEFT = {"AGPL-3.0", "GPL-3.0", "GPL-2.0", "LGPL"}
ENV = {**os.environ, "GIT_CEILING_DIRECTORIES": str(WORK.resolve().parent), "GIT_TERMINAL_PROMPT": "0"}


def candidates() -> tuple[dict[str, list[dict]], Counter]:
    known = set(TUNED_ON)
    for s in tomllib.loads(MANIFEST.read_text(encoding="utf-8"))["sources"]:
        m = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+)", s["url"])
        if m:
            known.add((m.group(1).lower(), m.group(2).lower().removesuffix(".git")))
    why: Counter = Counter()
    found = []
    with zipfile.ZipFile(ZIP) as z:
        for name in sorted(z.namelist()):
            rec = json.loads(z.read(name)) if name.startswith("GHSA-") else {}
            info = rec.get("database_specific") or {}
            cwes = set(info.get("cwe_ids") or [])
            kind = next((k for k, (ids, _n) in KINDS.items() if ids & cwes), "")
            commits = {m.groups() for ref in rec.get("references", []) if (m := COMMIT.match(ref.get("url", "")))}
            reason = ("not a GitHub advisory" if not rec else "withdrawn" if rec.get("withdrawn") else
                      "not reviewed" if not info.get("github_reviewed") else "too old" if rec.get("published", "") < SINCE else
                      "other weakness" if not kind else "not exactly one fix commit" if len(commits) != 1 else "")
            if not reason:
                owner, repo, sha = commits.pop()
                if (owner.lower(), repo.lower()) in known:
                    reason = "repository already used"
                else:
                    found.append({"ghsa": rec["id"], "kind": kind, "severity": info.get("severity"), "cwes": sorted(cwes),
                                  "owner": owner, "repo": repo, "fix": sha})
            why[reason or "candidate"] += 1
    random.Random(SEED).shuffle(found)
    pools: dict[str, list[dict]] = {k: [] for k in KINDS}
    seen = set()
    for kind in KINDS:                                      # one advisory per repository, the rarer kinds choose first
        for c in found:
            key = (c["owner"].lower(), c["repo"].lower())
            if c["kind"] == kind and key not in seen:
                seen.add(key)
                pools[kind].append(c)
    return pools, why


def git(cwd: Path, *args: str) -> str:
    r = subprocess.run(["git", "-c", "core.hooksPath=", *args], cwd=cwd, capture_output=True, timeout=120, text=True,
                       encoding="utf-8", errors="replace", env=ENV)
    if r.returncode:
        raise RuntimeError(r.stderr.strip()[:200])
    return r.stdout


def remove(path: Path) -> None:
    def writable(func, p, _exc):                            # git makes its object files read-only
        os.chmod(p, stat.S_IWRITE)
        func(p)
    if path.exists():
        shutil.rmtree(path, onexc=writable)


def check(c: dict) -> tuple[dict | None, str]:
    d = WORK / c["ghsa"]
    remove(d)
    d.mkdir(parents=True)
    try:
        git(d, "init", "-q")
        git(d, "remote", "add", "origin", f"https://github.com/{c['owner']}/{c['repo']}")
        git(d, "fetch", "-q", "--depth", "2", "--filter=blob:none", "origin", c["fix"])
        parents = git(d, "rev-list", "--parents", "-n", "1", c["fix"]).split()[1:]
        if len(parents) != 1:
            return None, f"{len(parents)} parents"
        changed = git(d, "diff-tree", "--no-commit-id", "-r", "--diff-filter=M", "--name-only", c["fix"]).splitlines()
        code = [f for f in changed if Path(f).suffix.lower() in CODE and not NOT_CODE.search(f)]
        if not 1 <= len(code) <= 2:
            return None, "changes 0 or more than 2 code files"
        if any(Path(f).suffix.lower() not in PHP for f in code):
            return None, "changes code that is not PHP"
        if not all(PLAIN.fullmatch(f) for f in code):
            return None, "unusual file name"
        for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING", "license", "license.txt", "COPYING.txt", "LICENSE.TXT"):
            try:
                text = git(d, "show", f"{c['fix']}:{name}")
            except RuntimeError:
                continue
            licence = next((lic for lic, pat in LICENCES if re.search(pat, text, re.I)), None)
            if licence:
                return {**c, "parent": parents[0], "files": code, "license": licence}, "kept"
        return None, "licence not recognised"
    except Exception as exc:   # noqa: BLE001 - deleted repository, timeout: recorded and skipped
        return None, f"fetch failed: {exc}"[:160]
    finally:
        remove(d)


def choose(pools: dict[str, list[dict]]) -> tuple[list[dict], list[dict]]:
    kept, rejected = [], []
    with ThreadPoolExecutor(WORKERS) as workers:
        for kind, pool in pools.items():
            mine: list[dict] = []
            for at in range(0, len(pool), WORKERS):
                if len(mine) >= KINDS[kind][1]:
                    break
                batch = pool[at:at + WORKERS]
                for c, (good, why) in zip(batch, workers.map(check, batch), strict=True):
                    if good and len(mine) < KINDS[kind][1]:
                        mine.append(good)
                    elif not good:
                        rejected.append({"ghsa": c["ghsa"], "kind": kind, "why": why})
            for i, c in enumerate(mine):                    # the pool is shuffled: every second pair is held out
                c["split"] = "heldout" if i % 2 else "dev"
            print(f"{kind}: {len(mine)} of {len(pool)} candidates", flush=True)
            kept += mine
    return kept, rejected


def manifest(kept: list[dict]) -> str:
    out = ["# PHP vulnerability/fix pairs, written by select_pairs.py. The rules are in README.md.",
           '# split = "heldout": never scan or open these to choose a rule change.', ""]
    for c in kept:
        pair = re.sub(r"[^a-z0-9_-]+", "-", c["repo"].lower()).strip("-") + "-" + c["ghsa"].split("-")[1]
        for side, commit in (("vuln", c["parent"]), ("fix", c["fix"])):
            out += ["[[sources]]", f'id = "{pair}-{side}"', f'url = "https://github.com/{c["owner"]}/{c["repo"]}"', f'commit = "{commit}"',
                    f'license = "{c["license"]}"', f'split = "{c["split"]}"',
                    f'redistributable = {str(c["license"] not in COPYLEFT).lower()}', f'advisory = "{c["ghsa"]}"', f'kind = "{c["kind"]}"',
                    f'cwes = {json.dumps(c["cwes"])}', f'role = "{"vulnerable" if side == "vuln" else "fixed"}"', f'pair = "{pair}"',
                    f'files = {json.dumps(c["files"])}', ""]
    return "\n".join(out)


if __name__ == "__main__":
    WORK.mkdir(parents=True, exist_ok=True)
    by_kind, reasons = candidates()
    print(dict(reasons), {k: len(v) for k, v in by_kind.items()}, flush=True)
    pairs, dropped = choose(by_kind)
    record = {"seed": SEED, "since": SINCE, "advisories": dict(reasons), "candidates": {k: len(v) for k, v in by_kind.items()},
              "kept": {k: sum(c["kind"] == k for c in pairs) for k in KINDS}, "rejected": dropped}
    (OUT / "selection.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8", newline="\n")
    (OUT / "MANIFEST.toml").write_text(manifest(pairs), encoding="utf-8", newline="\n")
    print(Counter(r["why"].split(":")[0] for r in dropped), Counter(c["split"] for c in pairs))
