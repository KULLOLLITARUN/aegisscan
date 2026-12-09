# AegisScan — Project Overview

## What the project does

**AegisScan** (AI-Driven Workspace Security & Optimization Scanner) scans a folder of source code and reports:

- **Security problems**: vulnerabilities, hardcoded secrets, and vulnerable dependencies.
- **Performance problems**: code patterns that make programs slow.

It combines two layers:

1. **Static analysis**: deterministic tools that run locally, with no network and no API key.
2. **AI reasoning (optional)**: an LLM (Groq) reviews risky code chunks, adds findings, and can propose fix patches.

Results are merged, de-duplicated, scored from 0 to 100, and shown in the terminal, an HTML report, SARIF, JSON, or a local web dashboard. It can also gate CI builds (`--fail-on security:high`).

If no Groq key is set, or `--static-only` is passed, it runs in **static-only mode**.

---

## Static mode (`aegisscan <path> --static-only`)

Static mode runs the whole pipeline except the LLM. No code leaves your machine, except package names and versions sent to OSV (see the table). OSV is skipped under `--privacy strict`.

### What it scans

| Scanner | What it looks for | Languages / inputs |
|---|---|---|
| **Bandit** | Python security issues: injection, unsafe `eval`/`pickle`, weak crypto, TLS misuse, insecure defaults | Python |
| **Semgrep** (registry rules plus the project's own rules in `scanner/static_analysis/rules/`) | Injection (SQL, command, XSS), path traversal, open redirect, XXE, unsafe deserialization, weak hashes and ciphers, disabled TLS validation. Includes taint-tracking rules. | JavaScript/TypeScript, Java, Go, PHP, C#, and more |
| **Cross-file taint tracker** (`aegis-taint`, built in, on by default; `AEGISSCAN_CROSS_FILE_TAINT=0` turns it off) | A request value that reaches SQL, a shell command, a file path or an outgoing URL through calls into other files. Reports the whole path | Python |
| **Gitleaks** (with a built-in regex fallback if the binary is missing) | Hardcoded secrets: API keys, tokens, passwords, private keys. A `gitleaks:allow` comment skips a line. | All text files |
| **OSV-Scanner** (when installed) | Known CVEs in dependencies, found by reading lockfiles and manifests (`requirements.txt`, `package-lock.json`, `go.mod`, and others) | Dependency files |
| **Aegis optimizer** (`aegis-opt`) | Performance anti-patterns, listed below | Python (AST), JavaScript/TypeScript (tree-sitter) |

**Optimizer rules**

| Rule | Pattern |
|---|---|
| OPT001 | Database or network call inside a loop (N+1) |
| OPT002 | String building with `+=` inside a loop |
| OPT003 | Nested loops over the same collection (O(n²)) |
| OPT004 | Regex compiled or resolved on every loop pass |

Every finding carries a severity, a CWE id, and an OWASP Top 10:2021 category.

### What is skipped

- Files ignored by `.gitignore`, and `exclude_dirs` in `.aegisscan.toml`
- Binary, generated, and files over 1 MB
- Minified JavaScript
- Optionally, everything except changed files (`--changed-only`, `--changed-since REF`)

### What static mode does not do

- No AI triage, no AI-written fix patches, and no AI-found logic bugs
- No cross-file analysis for the optimizer
- Scores are heuristics (weighted by severity and confidence), not calibrated against real CVE data

---

## Pipeline

```
crawl → classify → chunk → static analysis → (LLM reasoning, skipped in static mode)
      → deduplicate → correlate → baseline suppress → score
      → history (SQLite) → report (CLI / HTML / SARIF / JSON) → CI gate
```

1. **Crawl**: walk the folder, honoring `.gitignore`.
2. **Classify**: detect language and flag binary, generated, or oversized files.
3. **Chunk**: split code into functions and classes (Tree-sitter for Python/JS/TS, line-based otherwise).
4. **Static analysis**: Bandit, Semgrep, Gitleaks, OSV and the optimizer run concurrently. Output is normalized to one `Finding` model.
5. **Deduplicate and correlate**: the same issue from several tools becomes one finding, with higher confidence when tools agree.
6. **Baseline**: `--baseline FILE` hides known issues so only new ones are reported.
7. **Score**: a security score and an optimization score, each 0 to 100.
8. **History**: each run is saved so score changes between scans can be shown.
9. **Report**: terminal summary, HTML, SARIF for GitHub, or JSON.

---

## Ways to run it

| Mode | Command | Use |
|---|---|---|
| CLI | `aegisscan .` | Scan the current folder |
| Static only | `aegisscan . --static-only` | Fully local, no LLM |
| Deep AI pass | `aegisscan . --deep` | Send every eligible chunk to the LLM |
| Changed files | `aegisscan . --changed-only` | Fast scan for pre-commit |
| CI gate | `aegisscan . --fail-on security:high` | Exit code 2 on High or Critical findings |
| Web dashboard | `aegisscan --server --port 8000` | Local survey-console UI |
| Windows launcher | `aegisscan.bat` | 1 = this project, 2 = any folder, 3 = share through a tunnel |

There is also a **pre-commit hook** that runs `--changed-only --static-only --privacy strict --fail-on security:high`.

---

## Privacy

When the LLM is used, code is redacted first (`--privacy standard|redact|strict`). Static mode sends nothing to an LLM.

---

## Benchmarks

`aegisscan --benchmark` runs a regression suite on a corpus the project wrote itself. It checks that known rules still fire. It does **not** measure detection quality on real code. A separate v2 benchmark built from real vulnerability and fix pairs is in progress. Its first baseline (`benchmarks/v2/BASELINE.md`, static mode) is label-free: AegisScan flagged the lines a fix changed in 4 of 28 real fixed bugs (14%). Precision and recall would need human labels, and no human labelling is planned, so detection quality on real code is unmeasured. False alarms are measured only on OWASP BenchmarkPython, which ships its own answer key.

---

## Repository map

| Path | Contents |
|---|---|
| `main.py` | CLI entry point and pipeline orchestration |
| `scanner/ingestion/` | Crawler, file classifier, git-diff filter |
| `scanner/chunking/` | Tree-sitter and generic chunkers |
| `scanner/static_analysis/` | Bandit, Semgrep, Gitleaks, OSV, optimizer runners and custom rules |
| `scanner/llm/` | Trigger, redactor, auditor, patcher, triage |
| `scanner/providers/` | Groq provider and manager |
| `scanner/intelligence/` | Dedup, correlation, baseline |
| `scanner/scoring/` | Security and optimization scores |
| `scanner/reporting/` | HTML and SARIF reports |
| `scanner/storage/` | SQLite scan history |
| `scanner/server/`, `ui/` | Local and hosted web dashboard |
| `scanner/evaluation/`, `benchmarks/` | Benchmark suites |
| `tests/` | Test suite |
