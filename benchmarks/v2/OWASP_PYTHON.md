# OWASP BenchmarkPython scorecard (static mode) - tune half

Recorded 2026-12-05T10:07:32+00:00 on `benchmark-credibility` at commit `03579eaba8`. Suite: [BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython) v0.1 at `f129148580` (GPL-3.0, fetched, not committed). Mode: static-only, no LLM. Scan status: ok, 39.6 s.

## What this is, and is not

- Scored on the **tune half** (rule changes are judged on this half only; the held-out half is scored rarely and logged in `benchmarks/v2/OWASP_PYTHON_HELDOUT_LOG.md`): 624 synthetic test cases with a published answer key, 230 real vulnerabilities and 394 safe look-alikes, in 14 categories. No labelling by us.
- A case is flagged when the tool reports the expected CWE in that test file. Score = TPR - FPR (0 = no better than guessing, 100 = perfect). Overall = unweighted mean over categories, as OWASP does.
- *strict*: exact CWE. *family*: the expected CWE or a close relative fixed in `scanner/evaluation/owasp_python.py` before the first scan (e.g. CWE-327 for weak hash CWE-328).
- Synthetic, single-file code. This is **not** detection quality on real projects; read it next to the fix-pair baseline in `benchmarks/v2/BASELINE.md`, never merged with it.
- A finding that names no CWE, or a different one, does not count. Tools are scored on what they report, so a correct warning with a wrong or missing CWE is a miss here.

## Overall

| Tool | Rule | TPR | FPR | Score |
|---|---|---:|---:|---:|
| bandit | strict | 24% | 16% | +8 |
| bandit | family | 32% | 16% | +15 |
| semgrep | strict | 43% | 39% | +4 |
| semgrep | family | 56% | 46% | +10 |
| combined | strict | 60% | 46% | +13 |
| combined | family | 74% | 53% | +21 |

## Per category (combined, family rule)

| Category | CWE | Real | Safe | TP | FP | TPR (95% CI) | FPR (95% CI) | Score |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| cmdi | CWE-78 | 7 | 4 | 7 | 4 | 100% (65%-100%) | 100% (51%-100%) | +0 |
| codeinj | CWE-94 | 10 | 17 | 10 | 17 | 100% (72%-100%) | 100% (82%-100%) | +0 |
| deserialization | CWE-502 | 9 | 18 | 9 | 9 | 100% (70%-100%) | 50% (29%-71%) | +50 |
| hash | CWE-328 | 36 | 40 | 36 | 0 | 100% (90%-100%) | 0% (0%-9%) | +100 |
| ldapi | CWE-90 | 8 | 7 | 4 | 3 | 50% (22%-78%) | 43% (16%-75%) | +7 |
| pathtraver | CWE-22 | 33 | 52 | 16 | 19 | 48% (33%-65%) | 37% (25%-50%) | +12 |
| redirect | CWE-601 | 7 | 11 | 4 | 6 | 57% (25%-84%) | 55% (28%-79%) | +3 |
| securecookie | CWE-614 | 12 | 8 | 12 | 8 | 100% (76%-100%) | 100% (68%-100%) | +0 |
| sqli | CWE-89 | 3 | 6 | 3 | 6 | 100% (44%-100%) | 100% (61%-100%) | +0 |
| trustbound | CWE-501 | 9 | 10 | 0 | 0 | 0% (0%-30%) | 0% (0%-28%) | +0 |
| weakrand | CWE-330 | 50 | 114 | 38 | 0 | 76% (63%-86%) | 0% (0%-3%) | +76 |
| xpathi | CWE-643 | 26 | 68 | 15 | 23 | 58% (39%-74%) | 34% (24%-46%) | +24 |
| xss | CWE-79 | 16 | 29 | 7 | 8 | 44% (23%-67%) | 28% (15%-46%) | +16 |
| xxe | CWE-611 | 4 | 10 | 4 | 10 | 100% (51%-100%) | 100% (72%-100%) | +0 |

## Per category and tool (family rule, score)

| Category | bandit | semgrep | combined |
|---|---:|---:|---:|
| cmdi | +0 | -57 | +0 |
| codeinj | +0 | +0 | +0 |
| deserialization | +39 | +50 | +50 |
| hash | +100 | +89 | +100 |
| ldapi | +0 | +7 | +7 |
| pathtraver | +0 | +12 | +12 |
| redirect | +0 | +3 | +3 |
| securecookie | +0 | +0 | +0 |
| sqli | +0 | +0 | +0 |
| trustbound | +0 | +0 | +0 |
| weakrand | +76 | +0 | +76 |
| xpathi | +0 | +24 | +24 |
| xss | +0 | +16 | +16 |
| xxe | +0 | +0 | +0 |

## Reproduce

```
python benchmarks/v2/tools/owasp_python.py --scan --split tune --out benchmarks/v2/OWASP_PYTHON.md
```

Tools: python 3.12.6, semgrep 1.187.0, bandit 1.9.4, gitleaks 8.30.1, osv-scanner version: 2.7.1, aegisscan 03579ea.
Tool issues: none.
