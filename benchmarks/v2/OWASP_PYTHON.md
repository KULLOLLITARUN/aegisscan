# OWASP BenchmarkPython scorecard (static mode) - tune half

Recorded 2026-12-05T10:55:17+00:00 on `benchmark-credibility` at commit `f8dd78bd6b`. Suite: [BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython) v0.1 at `f129148580` (GPL-3.0, fetched, not committed). Mode: static-only, no LLM. Scan status: ok, 60.8 s.

## What this is, and is not

- Scored on the **tune half** (rule changes are judged on this half only; the held-out half is scored rarely and logged in `benchmarks/v2/OWASP_PYTHON_HELDOUT_LOG.md`): 624 synthetic test cases with a published answer key, 230 real vulnerabilities and 394 safe look-alikes, in 14 categories. No labelling by us.
- A case is flagged when the tool reports the expected CWE in that test file. Score = TPR - FPR (0 = no better than guessing, 100 = perfect). Overall = unweighted mean over categories, as OWASP does.
- *strict*: exact CWE. *family*: the expected CWE or a close relative fixed in `scanner/evaluation/owasp_python.py` before the first scan (e.g. CWE-327 for weak hash CWE-328).
- Synthetic, single-file code. This is **not** detection quality on real projects; read it next to the fix-pair baseline in `benchmarks/v2/BASELINE.md`, never merged with it.
- A finding that names no CWE, or a different one, does not count. Tools are scored on what they report, so a correct warning with a wrong or missing CWE is a miss here.
- Audit notes do not count: rules that flag a dangerous API by its presence (Semgrep rules labelled `audit` or `secure default`, and a fixed list of Bandit checks, see `scanner/static_analysis/audit.py`). The scanner still reports them, at the tool's severity and confidence.

## Overall

| Tool | Rule | TPR | FPR | Score |
|---|---|---:|---:|---:|
| bandit | strict | 5% | 0% | +5 |
| bandit | family | 13% | 0% | +13 |
| semgrep | strict | 37% | 20% | +17 |
| semgrep | family | 41% | 20% | +21 |
| combined | strict | 42% | 20% | +22 |
| combined | family | 49% | 20% | +29 |

## Per category (combined, family rule)

| Category | CWE | Real | Safe | TP | FP | TPR (95% CI) | FPR (95% CI) | Score |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| cmdi | CWE-78 | 7 | 4 | 2 | 1 | 29% (8%-64%) | 25% (5%-70%) | +4 |
| codeinj | CWE-94 | 10 | 17 | 3 | 8 | 30% (11%-60%) | 47% (26%-69%) | -17 |
| deserialization | CWE-502 | 9 | 18 | 6 | 3 | 67% (35%-88%) | 17% (6%-39%) | +50 |
| hash | CWE-328 | 36 | 40 | 36 | 0 | 100% (90%-100%) | 0% (0%-9%) | +100 |
| ldapi | CWE-90 | 8 | 7 | 4 | 3 | 50% (22%-78%) | 43% (16%-75%) | +7 |
| pathtraver | CWE-22 | 33 | 52 | 16 | 19 | 48% (33%-65%) | 37% (25%-50%) | +12 |
| redirect | CWE-601 | 7 | 11 | 4 | 6 | 57% (25%-84%) | 55% (28%-79%) | +3 |
| securecookie | CWE-614 | 12 | 8 | 12 | 0 | 100% (76%-100%) | 0% (0%-32%) | +100 |
| sqli | CWE-89 | 3 | 6 | 1 | 0 | 33% (6%-79%) | 0% (0%-39%) | +33 |
| trustbound | CWE-501 | 9 | 10 | 0 | 0 | 0% (0%-30%) | 0% (0%-28%) | +0 |
| weakrand | CWE-330 | 50 | 114 | 38 | 0 | 76% (63%-86%) | 0% (0%-3%) | +76 |
| xpathi | CWE-643 | 26 | 68 | 15 | 23 | 58% (39%-74%) | 34% (24%-46%) | +24 |
| xss | CWE-79 | 16 | 29 | 7 | 8 | 44% (23%-67%) | 28% (15%-46%) | +16 |
| xxe | CWE-611 | 4 | 10 | 0 | 0 | 0% (0%-49%) | 0% (0%-28%) | +0 |

## Per category and tool (family rule, score)

| Category | bandit | semgrep | combined |
|---|---:|---:|---:|
| cmdi | +0 | +4 | +4 |
| codeinj | +0 | -17 | -17 |
| deserialization | +0 | +50 | +50 |
| hash | +100 | +61 | +100 |
| ldapi | +0 | +7 | +7 |
| pathtraver | +0 | +12 | +12 |
| redirect | +0 | +3 | +3 |
| securecookie | +0 | +100 | +100 |
| sqli | +0 | +33 | +33 |
| trustbound | +0 | +0 | +0 |
| weakrand | +76 | +0 | +76 |
| xpathi | +0 | +24 | +24 |
| xss | +0 | +16 | +16 |
| xxe | +0 | +0 | +0 |

## Reproduce

```
python benchmarks/v2/tools/owasp_python.py --scan --split tune --out benchmarks/v2/OWASP_PYTHON.md
```

Tools: python 3.12.6, semgrep 1.187.0, bandit 1.9.4, gitleaks 8.30.1, osv-scanner version: 2.7.1, aegisscan f8dd78b.
Tool issues: none.
