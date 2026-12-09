# Benchmark v2: held-out shortlist (draft)

Status: superseded (2026-12-05). These candidates needed human labels, and no labelling is planned. The held-out set in use is the 75 fix pairs in [BENCHMARK_SOURCES.md](BENCHMARK_SOURCES.md) section 5. Kept for the record. Nothing here is pinned, fetched or scanned. Nothing is in `benchmarks/v2/MANIFEST.toml`.

Rules this list follows (from [BENCHMARK_SPEC.md](BENCHMARK_SPEC.md)):
- The held-out set is **chosen and labelled before any scanner run on it**, and is not opened during development. Metadata in this file (licence, activity, size) was read from the GitHub API on 2026-12-03. No file from any candidate was fetched, read or scanned.
- Held-out results are never used to choose a rule change. Each scoring run on it is counted in `BASELINE.md`.
- A source the scanner was tuned on or inspected is dev-only. Those are listed in [BENCHMARK_SOURCES.md](BENCHMARK_SOURCES.md) section 1 (vulpy, Vulnerable-Flask-App, DVWA, express). The 8 app sources and the 28 advisory-pair repositories already in the manifest are dev, so none of them may appear below.
- Target size: at least 150 `certain` human labels, at least 40% clean regions (so at least 60 clean, at most 90 vulnerable), no AI-drafted labels. Languages below 30 labels are reported as "too few to judge".

## 1. Candidates

Licence and activity are as the GitHub API reported on 2026-12-03. Re-check before pinning: `HEAD` moves, and `NOASSERTION` or no licence means GitHub could not detect one.

| Candidate | Language | Licence | Kind | Last push | Verdict for the shortlist |
|---|---|---|---|---|---|
| juice-shop/juice-shop | TypeScript | MIT | Deliberately vulnerable | 2026-11-30 | **Include**, labelled as a subset of modules (`scope: partial`). The repo contains hint comments that give answers away, so use the `leak` flag. 315 MB: fetch only the chosen directories |
| OWASP-Benchmark/BenchmarkJava | Java | GPL-2.0 | Synthetic, one file per case | 2026-11-30 | **Include a random sample**, drawn with a seed recorded in advance, so it cannot dominate. GPL: read and label, do not commit the code (`redistributable = false`) |
| WebGoat/WebGoat | Java | NOASSERTION | Deliberately vulnerable lessons | 2026-12-03 | **Include only after** the LICENSE file is read by hand. Treat as GPL-style (fetch-only) until then |
| psf/requests | Python | Apache-2.0 | Mature, well reviewed | 2026-11-02 | **Include** as realistic negatives (URL handling, auth, redirects). Most locations will be clean, and a real finding is possible and fine |
| gin-gonic/gin | Go | MIT | Mature, well reviewed | 2026-11-28 | **Include** as the first Go coverage and as negatives |
| Contrast-Security-OSS/go-test-bench | Go | MIT | Deliberately vulnerable | 2026-07-02 | **Candidate** for Go positives. The API reports under 1 MB, so check it has enough code before choosing |
| webpwnized/mutillidae | PHP | GPL-3.0 | Deliberately vulnerable | 2026-09-24 | **Candidate** for PHP positives. GPL: fetch-only |
| 0c34/govwa | Go | none detected | Deliberately vulnerable | 2025-02-20 | Second Go option only if go-test-bench is too small. No licence: fetch-only, record `none-declared` |
| OWASP/railsgoat | Ruby | MIT | Deliberately vulnerable | 2026-09-08 | **Exclude.** Ruby is not a supported language, so findings would be unsupported-language, not misses |
| OWASP/WebGoat.NET | C# | none detected | Deliberately vulnerable | 2015-08-20 | **Exclude.** No licence and nothing pushed since 2015 |

Gaps this list does not fill:
- **C#:** no acceptable candidate found. The only one checked is excluded above. Either find one (licence-checked, recently maintained) or report C# as not covered.
- **PHP depth:** one candidate. PHP will likely have too few labels to judge.
- **Mature JavaScript or TypeScript negatives:** express is dev-seen. A different mature project is needed, and none has been checked yet. This is a decision for the owner.

## 2. Proposed label budget (to fill the 150, adjust after choosing)

| Language | Positives (vulnerable) | Clean | Total | Source of locations |
|---|---:|---:|---:|---|
| JavaScript/TypeScript | 25 | 15 | 40 | juice-shop subset, plus a mature JS project if one is added |
| Python | 10 | 25 | 35 | requests (clean), and the real-vulnerability pairs in section 3 |
| Java | 20 | 5 | 25 | BenchmarkJava sample, WebGoat |
| Go | 10 | 10 | 20 | go-test-bench, gin |
| PHP | 10 | 5 | 15 | mutillidae |
| Real-vulnerability pairs (any language) | 15 | 0 | 15 | section 3 |
| **Total** | **90** | **60** | **150** | |

Go and PHP come out under 30 labels and would be reported as "too few to judge". That is stated up front instead of padded with weak labels. The clean share is exactly 40%, so any shortfall in clean labels breaks the spec. Aim higher on clean (requests and gin are the cheapest source).

## 3. Real vulnerabilities (the part deliberately vulnerable apps cannot give)

Deliberately vulnerable apps are easier than real bugs. Real advisory pairs give a vulnerable and a fixed version of the same file. The selection procedure is the one in [BENCHMARK_SOURCES.md](BENCHMARK_SOURCES.md) section 5, with two extra rules for held-out:

1. **Disjoint repositories.** No repository used for the 28 dev pairs may be reused, so a held-out pair never shares code or style with a dev pair.
2. **Published after the scanner's rules last changed**, so no rule was tuned on the bug. The date to compare against is the last commit touching `scanner/static_analysis/rules/`, which the owner confirms before the search.

No pairs are listed here. The earlier source file left them out on purpose, and picking them needs the advisory search to be run and a person to approve each one.

## 4. Order of work (nothing before step 1 touches code)

1. **Owner chooses** from section 1, and settles the gaps (C#, mature JS negatives).
2. **Pin.** For each chosen source, resolve a release tag to a full commit sha with `git ls-remote` and record it, the licence and `redistributable`. The manifest rejects tags and branches.
3. **Fetch only the directories being labelled** with the existing fetch tool, with no scan.
4. **Build the review pool** with the existing blinded pool builder. It hides which tool or why a location was picked, so labels cannot be steered.
5. **Label.** Two reviewers if a second person exists (then Cohen's kappa must be at least 0.6, or disputes go to an adjudicator and unresolved ones are frozen as `unsure`). With one reviewer, the report states "single-labeller: labels not independently verified", and that the labeller also wrote the scanner.
6. **Freeze**, and commit the frozen bundle. Git history must show the freeze **before** any scan of these sources. That is a spec checklist item.
7. **Scan once.** Record the result, and the count of uses, in `BASELINE.md`, bad numbers included.

## 5. Decisions (2026-12-03)

Settled:
1. **Candidates:** take juice-shop, a seeded BenchmarkJava sample, psf/requests and gin. Add WebGoat once its LICENSE file has been read by hand. Take go-test-bench and mutillidae only if they hold enough code. Skip railsgoat and WebGoat.NET.
3. **Go and PHP:** accept "too few to judge". Do not pad them with weak labels.
4. **WebGoat LICENSE:** read it by hand before pinning.

Still open, and only the owner can settle it:
2. **Who labels this set.** It must be a person, ideally two, with at least one who did not write the scanner.
5. **C# source and a mature JavaScript or TypeScript project** (the gaps in section 1): to be found and licence-checked, or reported as not covered.
