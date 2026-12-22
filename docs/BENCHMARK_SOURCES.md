# Benchmark v2: draft source list

Status: sections 1-4 were the first draft; the dev sources and the 28 dev pairs from it are in `benchmarks/v2/MANIFEST.toml`. Human labelling was dropped (2026-12-05: no independent labeller), so the real-code held-out set is now the 75 fix pairs of section 5, not the labelled apps of section 3.

Licences and default-branch commits below were read from GitHub on 2026-12-01 (licence from the repository API, commit from `git ls-remote HEAD`). Re-check both before pinning: a repository can change its licence, and `HEAD` moves. A licence of `NOASSERTION` or `NONE` means GitHub could not detect one, not that none exists.

Fetching only clones and reads files. Nothing from these repositories is installed or executed, and they are deliberately vulnerable, so keep them out of any build or CI step.

## 1. Already seen by AegisScan: dev set only

A source the scanner was tuned on or inspected cannot be held-out. The README and held-out notes mention these:

| Source | Language | Licence | Why it is dev-only |
|---|---|---|---|
| fportantier/vulpy | Python | MIT | Used for the earlier held-out check (AI-labelled) |
| we45/Vulnerable-Flask-App | Python | none detected | Same check. No licence: fetch only, never commit the code |
| digininja/DVWA | PHP | GPL-3.0 | README names its cross-file XSS and file-inclusion misses |
| expressjs/express | JavaScript | MIT | README records a false positive found there |

## 2. Proposed dev set (not yet used)

| Source | Language | Licence | Notes | Commit to pin (HEAD on 2026-12-01) |
|---|---|---|---|---|
| appsecco/dvna | JavaScript | MIT | Node app with SQLi, XSS, command injection, SSRF-style bugs. Last push 2024 | `9ba473add536f66ac9007966acb2a775dd31277a` |
| OWASP/NodeGoat | JavaScript | Apache-2.0 | OWASP Top 10 for Node. Last push 2024 | `c5cb68a7084e4ae7dcc60e6a98768720a81841e8` |
| adeyosemanputra/pygoat | Python | MIT | Django app, OWASP-style. Active | `2aa4cc14f251e4a780e94e200aed6b36a5b15c21` |
| anxolerd/dvpwa | Python | MIT | aiohttp app; a different framework from Flask | `4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756` |
| stamparm/DSVW | Python | Unlicense | Single-file app (small, many bug classes) | `9ca3c9acf3defa0a6148d40e5f5cebeb5dcbb908` |
| snoopysecurity/dvws-node | JavaScript | GPL-3.0 | Web-service flavoured (XXE, NoSQL injection, JWT, SSRF) | `4221c04f132960a0ccca4bf5aa5f3a9f53172778` |

## 3. Proposed held-out set (choose and label before any scan)

> Superseded (2026-12-05): these need human labels, which this project cannot provide. The held-out set in use is the 75 fix pairs in section 5. Kept for the record; if a labeller becomes available, the rules below still apply.

Pick these, pin them, label them, and only then run the scanner. Do not scan them to "see what's there".

| Source | Language | Licence | Notes | Commit to pin |
|---|---|---|---|---|
| juice-shop/juice-shop | TypeScript | MIT | Large and varied. Label a subset of modules (`scope: partial`); the repository also contains intentionally-planted-and-hinted code, so expect many "answer given away" comments (use the `leak` flag) | `bbcf269708853b5b0456566e66f812e9104117cc` |
| OWASP/railsgoat | Ruby (+ HTML) | MIT | Ruby is not a supported language; skip unless the language set widens | not pinned |
| WebGoat/WebGoat | Java | `NOASSERTION` from the API | Java lessons. Check its LICENSE file by hand (it is believed to be GPL-2.0) before pinning | `4e98f1cbbf896fdd06edcc9930515ebe0ade7c69` (unverified licence) |
| OWASP-Benchmark/BenchmarkJava | Java | GPL-2.0 | Thousands of synthetic one-file cases. Use a **random sample**, not all of it; it is synthetic, so it must not dominate the held-out set | not pinned |

Suggested language balance for the first labelling round (about 450 locations, spec section 3): Python and JavaScript/TypeScript first, then a small Java and PHP slice. Go and C# have no verified candidates here yet; see section 6.

## 4. Realistic negatives: mature, well-reviewed code

Positives from deliberate-vulnerability apps are easier than real bugs, and clean regions are what make FPR measurable. Sample from well-maintained projects and label what you find honestly (most will be `not_vulnerable`; a real finding is possible and fine).

| Source | Language | Licence | Use | Commit to pin |
|---|---|---|---|---|
| pallets/flask | Python | BSD-3-Clause | Dev negatives: request handling, file serving, sessions | not pinned |
| psf/requests | Python | Apache-2.0 | Held-out negatives: URL handling, auth, redirects (SSRF-looking code that is safe) | not pinned |
| gin-gonic/gin | Go | MIT | First Go coverage; held-out | not pinned |
| expressjs/express | JavaScript | MIT | Already seen (section 1): dev only | not pinned |

Choose a release tag, resolve it to its full commit sha with `git ls-remote`, and pin that sha (the manifest rejects tags and branches).

## 5. Real vulnerabilities with fixes

Fix-commit pairs give realistic positives and a matched clean negative (the same file after the fix). They are scored with the label-free fix-region check (`scanner/evaluation/v2_baseline.py`), so they need no human labels.

**Dev pairs (28).** Chosen by hand from GitHub advisories in an earlier pass and listed in `MANIFEST.toml` with `split = "dev"`. AegisScan's numbers on them have been looked at while changing rules, so they are tuned-on.

**Held-out pairs (75, added 2026-12-05).** Chosen by fixed rules, written down before any scan, and never used to choose a rule change. The scripts and the full selection record are committed in `benchmarks/v2/heldout_pairs/`:

1. `find_candidates.py` reads the OSV bulk exports for PyPI, npm, Go, Packagist and Maven (data only, nothing executed). It keeps an advisory when all of these hold: it is a GitHub-reviewed GHSA, not withdrawn; severity HIGH or CRITICAL; published on or after 2025-01-01; at least one CWE in {22, 23, 73, 77, 78, 79, 89, 94, 95, 502, 601, 611, 918, 1321}; exactly one GitHub fix-commit reference; one advisory per repository; repository not already in the manifest. Result: 639 candidates (`candidates.json`).
2. `verify_candidates.py` shuffles each ecosystem's candidates with a fixed seed (20261205) and checks them in that order until 15 per ecosystem are kept. It fetches the fix commit and its parent with git (no repository code is run) and keeps a candidate only if the fix has exactly one parent, changes 1 or 2 code files in a scanned language (tests, docs, examples and fixtures not counted), and has a licence file it recognises. 148 candidates were checked: 75 kept, 73 rejected (licence not recognised 13, 9 with two parents, 51 changing 0 or more than 2 code files). Every decision and reason is in `selection.json`.
3. Each kept advisory becomes two sources: `<repo>-<first 4 of the GHSA id>-vuln` at the fix's parent and `-fix` at the fix, with the code files the fix changed as `files` (sparse checkout of their folders).

Notes on the held-out pairs:
- The licence is a pattern match on the repository's LICENSE file, a best guess and not a legal review. 12 pairs are copyleft (AGPL, GPL, LGPL) and marked `redistributable = false`. Their code is fetched for scanning only and never committed.
- The CWE filter needs only one listed CWE in the set, so some advisories also carry others (e.g. CWE-20). A few fixes are not a change at a classic sink (a trust check in pyjwt, argument checks in an SDK); the fix-region check will likely miss those. They stay in: dropping pairs that look hard to catch would bias the sample.
- Score them with `python benchmarks/v2/tools/baseline.py --split heldout --cache <folder>`. Every held-out scoring is appended to `benchmarks/v2/HELDOUT_PAIRS_LOG.md`. Judge rule changes on the dev pairs and the OWASP tune half; score the held-out pairs rarely.

## 6. Gaps and decisions for you

- **Go, C# and PHP depth:** only gin (Go) and DVWA (PHP, dev) are listed. 59 PHP vulnerability/fix pairs, half of them held out, are kept separately in `benchmarks/v2/php_pairs/`. A C# candidate (for example an intentionally vulnerable ASP.NET app) and a second PHP one need to be found and licence-checked.
- **Held-out size:** held-out needs about 150 labelled locations. Juice Shop, WebGoat and a BenchmarkJava sample can supply them, but they lean towards deliberately vulnerable code, so the real-world part rests on sections 4 and 5.
- **GPL sources** (DVWA, dvws-node, BenchmarkJava, probably WebGoat): fine to read and label; do not commit their code (`redistributable = false`). Labels (line numbers and CWE) are committed, not code.
- **No-licence source** (Vulnerable-Flask-App): keep fetch-only, record the licence as `none-declared`.
- **Labeller workload:** 450 locations at a few minutes each is the bottleneck; section 2 alone has enough material for the dev set.

## 7. Draft manifest entries (dev only, ready to paste once approved)

```toml
[[sources]]
id = "dvna"
url = "https://github.com/appsecco/dvna"
commit = "9ba473add536f66ac9007966acb2a775dd31277a"
license = "MIT"
split = "dev"
redistributable = true

[[sources]]
id = "nodegoat"
url = "https://github.com/OWASP/NodeGoat"
commit = "c5cb68a7084e4ae7dcc60e6a98768720a81841e8"
license = "Apache-2.0"
split = "dev"
redistributable = true

[[sources]]
id = "pygoat"
url = "https://github.com/adeyosemanputra/pygoat"
commit = "2aa4cc14f251e4a780e94e200aed6b36a5b15c21"
license = "MIT"
split = "dev"
redistributable = true

[[sources]]
id = "dvpwa"
url = "https://github.com/anxolerd/dvpwa"
commit = "4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756"
license = "MIT"
split = "dev"
redistributable = true

[[sources]]
id = "dsvw"
url = "https://github.com/stamparm/DSVW"
commit = "9ca3c9acf3defa0a6148d40e5f5cebeb5dcbb908"
license = "Unlicense"
split = "dev"
redistributable = true

[[sources]]
id = "dvws-node"
url = "https://github.com/snoopysecurity/dvws-node"
commit = "4221c04f132960a0ccca4bf5aa5f3a9f53172778"
license = "GPL-3.0"
split = "dev"
redistributable = false

[[sources]]
id = "vulpy"
url = "https://github.com/fportantier/vulpy"
commit = "5249cc8b05a1c37f6b2f757b1cf16a509c327122"
license = "MIT"
split = "dev"
redistributable = true

[[sources]]
id = "vulnerable-flask-app"
url = "https://github.com/we45/Vulnerable-Flask-App"
commit = "b6a4f97afd466e83e1f60781494252dec1c37039"
license = "none-declared"
split = "dev"
redistributable = false
```

No held-out entries are drafted on purpose: choose them yourself, pin them, and keep them unscanned until labelled.
