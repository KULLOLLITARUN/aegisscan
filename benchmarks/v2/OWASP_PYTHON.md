# OWASP BenchmarkPython scorecard (static mode)

Recorded 2026-12-05T09:41:56+00:00 on `benchmark-credibility` at commit `4591290938`. Suite: [BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython) v0.1 at `f129148580` (GPL-3.0, fetched, not committed). Mode: static-only, no LLM. Scan status: ok, 78.4 s.

## What this is, and is not

- 1230 synthetic test cases with a published answer key: 452 real vulnerabilities and 778 safe look-alikes, in 14 categories. No labelling by us.
- A case is flagged when the tool reports the expected CWE in that test file. Score = TPR - FPR (0 = no better than guessing, 100 = perfect). Overall = unweighted mean over categories, as OWASP does.
- *strict*: exact CWE. *family*: the expected CWE or a close relative fixed in `scanner/evaluation/owasp_python.py` before the first scan (e.g. CWE-327 for weak hash CWE-328).
- Synthetic, single-file code. This is **not** detection quality on real projects; read it next to the fix-pair baseline in `benchmarks/v2/BASELINE.md`, never merged with it.
- A finding that names no CWE, or a different one, does not count. Tools are scored on what they report, so a correct warning with a wrong or missing CWE is a miss here.

## Overall

| Tool | Rule | TPR | FPR | Score |
|---|---|---:|---:|---:|
| bandit | strict | 25% | 16% | +9 |
| bandit | family | 32% | 16% | +16 |
| semgrep | strict | 26% | 24% | +2 |
| semgrep | family | 39% | 31% | +7 |
| combined | strict | 42% | 31% | +11 |
| combined | family | 56% | 39% | +18 |

## Per category (combined, family rule)

| Category | CWE | Real | Safe | TP | FP | TPR (95% CI) | FPR (95% CI) | Score |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| cmdi | CWE-78 | 13 | 7 | 13 | 7 | 100% (77%-100%) | 100% (65%-100%) | +0 |
| codeinj | CWE-94 | 20 | 33 | 20 | 33 | 100% (84%-100%) | 100% (90%-100%) | +0 |
| deserialization | CWE-502 | 18 | 36 | 18 | 12 | 100% (82%-100%) | 33% (20%-50%) | +67 |
| hash | CWE-328 | 71 | 80 | 71 | 0 | 100% (95%-100%) | 0% (0%-5%) | +100 |
| ldapi | CWE-90 | 16 | 13 | 0 | 0 | 0% (0%-19%) | 0% (0%-23%) | +0 |
| pathtraver | CWE-22 | 65 | 103 | 2 | 2 | 3% (1%-11%) | 2% (1%-7%) | +1 |
| redirect | CWE-601 | 13 | 21 | 1 | 1 | 8% (1%-33%) | 5% (1%-23%) | +3 |
| securecookie | CWE-614 | 24 | 15 | 24 | 15 | 100% (86%-100%) | 100% (80%-100%) | +0 |
| sqli | CWE-89 | 5 | 11 | 5 | 11 | 100% (57%-100%) | 100% (74%-100%) | +0 |
| trustbound | CWE-501 | 18 | 19 | 0 | 0 | 0% (0%-18%) | 0% (0%-17%) | +0 |
| weakrand | CWE-330 | 99 | 227 | 77 | 0 | 78% (69%-85%) | 0% (0%-2%) | +78 |
| xpathi | CWE-643 | 51 | 135 | 0 | 0 | 0% (0%-7%) | 0% (0%-3%) | +0 |
| xss | CWE-79 | 31 | 58 | 0 | 0 | 0% (0%-11%) | 0% (0%-6%) | +0 |
| xxe | CWE-611 | 8 | 20 | 8 | 20 | 100% (68%-100%) | 100% (84%-100%) | +0 |

## Per category and tool (family rule, score)

| Category | bandit | semgrep | combined |
|---|---:|---:|---:|
| cmdi | +0 | -46 | +0 |
| codeinj | +0 | +0 | +0 |
| deserialization | +53 | +67 | +67 |
| hash | +100 | +76 | +100 |
| ldapi | +0 | +0 | +0 |
| pathtraver | +0 | +1 | +1 |
| redirect | +0 | +3 | +3 |
| securecookie | +0 | +0 | +0 |
| sqli | +0 | +0 | +0 |
| trustbound | +0 | +0 | +0 |
| weakrand | +78 | +0 | +78 |
| xpathi | +0 | +0 | +0 |
| xss | +0 | +0 | +0 |
| xxe | +0 | +0 | +0 |

## Reproduce

```
python benchmarks/v2/tools/owasp_python.py --scan --out benchmarks/v2/OWASP_PYTHON.md
```

Tools: python 3.12.6, semgrep 1.187.0, bandit 1.9.4, gitleaks 8.30.1, osv-scanner version: 2.7.1, aegisscan 4591290.
Tool issues: none.
