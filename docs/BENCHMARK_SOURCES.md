# Benchmark v2: draft source list

Status: draft for your review. Nothing here is in `benchmarks/v2/MANIFEST.toml` yet.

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

## 5. Real vulnerabilities with fixes (the missing piece)

Fix-commit pairs give realistic positives and a matched clean negative (the same file after the fix). I could not obtain a verified list in this pass: the advisory lookup returned nothing usable, and I would rather leave this empty than invent commit hashes.

Selection procedure, to run before labelling:
1. From the GitHub Advisory Database, filter reviewed advisories by ecosystem (pip, npm, Maven, Go, Packagist), CWE (89, 78, 22, 79, 502, 918) and severity high or critical.
2. Keep an advisory only if its references include a single fix commit, the change is confined to one or two files, and the repository's licence allows reading it.
3. Pin two commits per case: the parent of the fix (vulnerable) and the fix (clean). Record the advisory id in the `note` of each label.
4. Prefer advisories published **after** the scanner's rules and benchmark were last changed, so they cannot have been tuned on.
5. Aim for 20 to 40 pairs across languages.

## 6. Gaps and decisions for you

- **Go, C# and PHP depth:** only gin (Go) and DVWA (PHP, dev) are listed. A C# candidate (for example an intentionally vulnerable ASP.NET app) and a second PHP one need to be found and licence-checked.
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
