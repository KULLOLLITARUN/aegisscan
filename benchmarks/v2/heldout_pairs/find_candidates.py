"""Find candidate vulnerability/fix pairs in OSV bulk exports (data only; nothing from the zips is executed).
Usage: python -I find_candidates.py <osv_dl dir> <MANIFEST.toml> <out.json>"""
import json
import re
import sys
import tomllib
import zipfile
from collections import Counter
from pathlib import Path

DL, MANIFEST, OUT = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
TARGET_CWES = {"CWE-22", "CWE-23", "CWE-73", "CWE-77", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-95",
               "CWE-502", "CWE-601", "CWE-611", "CWE-918", "CWE-1321"}
COMMIT = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{40})/?$")
SINCE = "2025-01-01"

known = set()
for s in tomllib.loads(MANIFEST.read_text(encoding="utf-8")).get("sources", []):
    m = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+)", s.get("url", ""))
    if m:
        known.add((m.group(1).lower(), m.group(2).lower().removesuffix(".git")))

out, why = [], Counter()
for eco_zip in sorted(DL.glob("*.zip")):
    eco = eco_zip.stem
    with zipfile.ZipFile(eco_zip) as z:
        for name in z.namelist():
            if not name.startswith("GHSA-"):
                why["not GHSA"] += 1
                continue
            rec = json.loads(z.read(name))
            ds = rec.get("database_specific") or {}
            if rec.get("withdrawn"):
                why["withdrawn"] += 1
                continue
            if not ds.get("github_reviewed"):
                why["not reviewed"] += 1
                continue
            if str(ds.get("severity", "")).upper() not in ("HIGH", "CRITICAL"):
                why["severity"] += 1
                continue
            if rec.get("published", "") < SINCE:
                why["too old"] += 1
                continue
            cwes = set(ds.get("cwe_ids") or [])
            if not cwes & TARGET_CWES:
                why["cwe"] += 1
                continue
            commits = {(m.group(1), m.group(2), m.group(3))
                       for ref in rec.get("references", []) if (m := COMMIT.match(ref.get("url", "")))}
            if len(commits) != 1:
                why["not exactly one fix commit"] += 1
                continue
            owner, repo, sha = commits.pop()
            if (owner.lower(), repo.lower()) in known:
                why["repo already in manifest"] += 1
                continue
            out.append({"ghsa": rec["id"], "ecosystem": eco, "published": rec["published"][:10],
                        "severity": ds["severity"], "cwes": sorted(cwes), "owner": owner, "repo": repo, "fix": sha,
                        "summary": (rec.get("summary") or "")[:120]})
            known.add((owner.lower(), repo.lower()))        # one advisory per repository
OUT.write_text(json.dumps(out, indent=1), encoding="utf-8")
print(dict(why))
print(Counter(c["ecosystem"] for c in out))
