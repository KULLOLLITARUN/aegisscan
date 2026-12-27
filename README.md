<p align="center"><img src="ui/public/logo-512.png" width="96" alt="AegisScan logo"></p>

# AegisScan — AI-Driven Workspace Security & Optimization Scanner

> **AegisScan** is a hybrid multi-layered security pipeline combining deterministic static analysis (Bandit, Semgrep, Gitleaks, OSV-Scanner and its own performance checker) with optional structured LLM AI reasoning (Groq) to analyze codebases for security vulnerabilities, secrets, and performance anti-patterns.

---

## 🌟 Key Architecture & Pipeline Features

A scan runs as a 9-stage pipeline (crawl, classify, chunk, static analysis, LLM pass, deduplicate, correlate, suppress known findings, score). The main features around it:

1. **Ingestion & Classification**: Fast workspace crawling with `.gitignore` compliance, file classifier for binary/generated/oversized files, and per-language Tree-sitter AST chunking.
2. **Deterministic Static Analysis**: Concurrent multi-tool execution using `Bandit`, `Semgrep` (registry packs plus bundled rules), `Gitleaks` (with a built-in fallback), `OSV-Scanner` for dependency CVEs (when installed; skipped under `--privacy strict`) and the `aegis-opt` performance checker.
3. **AI Triggering & Secret Redaction**: Selective triggering rules (risky patterns, static findings, or `--deep` pass) with regex-based multi-mode secret scrubbing (`--privacy standard|redact|strict`).
4. **Resilient LLM Provider**: `Groq` cloud LLM with model-level failover and token-bucket rate limiting, then a graceful static-only fallback.
5. **AI Fix Patch Generator**: Unified `git diff` fix patches for Medium and above (`--generate-patches`). Each patch says whether the LLM wrote it or it is a generic template, and whether `git apply --check` accepts it against your file. Review every patch before applying it.
   **Fix prompts** (`--fix-prompts FILE`): one copy-ready prompt per finding for your own coding agent (Claude Code, Copilot, Cursor). Built offline, no model is called. Each prompt carries the flagged code, the tool, CWE, the traced input path when there is one, the libraries the file imports with the versions your manifests declare, your `fix_notes`, a "false alarm: change nothing" way out, and a re-scan step. See [docs/FIX_PROMPTS_DESIGN.md](docs/FIX_PROMPTS_DESIGN.md).
6. **Intelligence Layer**: Location & category deduplication, multi-tool correlation confidence boosting, and baseline suppression (`--save-baseline FILE` / `--baseline FILE`).
7. **Scoring & Reporting**: Self-contained HTML report (light and dark, print styles, no network calls) with a plain verdict, "Fix these first", filters, inline patches and a copyable fix prompt per finding; SARIF, JSON export, and a rich CLI terminal summary. Every finding carries its CWE id and OWASP Top 10:2021 category.
8. **CI/CD Integration**: Incremental Git diff scanning (`--changed-only`, or `--changed-since REF` for a clean CI checkout) and build gate enforcement (`--fail-on security:high`).
9. **SQLite Scan History Persistence**: Automatic recording of scan results, security score trends, and score delta tracking (`aegisscan --history`).
10. **Interactive Web Server**: Local dashboard served by a standard-library HTTP server (`aegisscan --server --port 8000`). The React UI must be built once first (see Web Dashboard).

---

## 🔀 Scan Modes & Flow

Every scan runs the static tools. The LLM is an optional extra step, and you choose how much code it reviews.

| Mode | Command | What it does |
|---|---|---|
| **Normal scan** (no LLM) | `aegisscan . --static-only` | Static tools only. No code is sent to an LLM and no API key is needed. This is the dashboard's default. |
| **LLM-assisted scan** | `aegisscan .` | Static tools, then Groq reviews only the chunks that have a static finding or a risky pattern. This is the CLI's default when `GROQ_API_KEY` is set. |
| **Deep scan** (LLM) | `aegisscan . --deep` | Static tools, then Groq reviews every eligible chunk (not empty, at most 8,000 characters). Slower, and uses more of your API quota. |

Without a `GROQ_API_KEY`, the last two run as a normal scan. In the dashboard, tick **Static only** or **Deep**; leave both off for the LLM-assisted scan.

```mermaid
flowchart TD
    A["Your code"] --> B["Crawl, classify and chunk files"]
    B --> C["Static analysis: Bandit, Semgrep, Gitleaks and built-in checks"]
    C --> D{"Which scan?"}
    D -->|"Normal"| H["Merge duplicates, correlate, suppress known findings, score"]
    D -->|"LLM-assisted"| E["Pick chunks with a static finding or risky pattern"]
    D -->|"Deep"| F["Pick every eligible chunk"]
    E --> G["Redact secrets, ask Groq, check its evidence"]
    F --> G
    G --> H
    H --> I["Report: dashboard, terminal, HTML, SARIF or JSON"]
    I --> J["Fix prompt for each finding"]
    J --> K["You paste it into your own coding agent, which makes the fix"]
    K -->|"Re-scan"| A
```

**From finding to fix.** AegisScan does not change your code. In every mode, including a normal scan, it can give you a ready-made prompt for each finding:

1. Get the prompt from **Copy fix prompt** in the dashboard, from the HTML report (`--html report.html`), or as one file for all findings (`--fix-prompts fix-prompts.md`).
2. Paste it into your own coding agent (Claude Code, Copilot, Cursor). The prompt tells the agent to change nothing if the finding is a false alarm.
3. Review the change and scan again. A finding that disappears is a good sign, not proof that the problem is fixed.

Building a prompt never calls a model. `--generate-patches` is a separate option that asks Groq for a patch.

---

## 🚀 Quick Start

### Installation

```bash
# Clone repository
git clone https://github.com/KULLOLLITARUN/aegisscan.git
cd aegisscan

# Create virtual environment and install AegisScan as a global executable CLI
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -e .
```

### Environment Setup

Copy `.env.example` to `.env` and add your Groq API key:

```env
GROQ_API_KEY=gsk_your_groq_api_key_here
```

*(If no API key is provided, AegisScan automatically falls back to static-only mode).*

---

## 🛠️ CLI Usage & Flags

```bash
# Global CLI command
aegisscan .

# Run LLM pass on ALL eligible code chunks
aegisscan . --deep

# Generate AI Unified Git Diff Fix Patches for Medium and above (each says who wrote it and whether
# `git apply --check` accepts it against your file)
aegisscan . --generate-patches

# Write one fix prompt per finding (most severe first) to paste into your own coding agent.
# Offline: no model is called.
aegisscan . --static-only --fix-prompts fix-prompts.md

# Advisory AI triage: label each static finding "likely real / likely false positive / unsure"
# with a reason. A label only: nothing is hidden and the score does not change.
aegisscan . --triage

# Launch Interactive Web Dashboard Server on port 8000
aegisscan --server --port 8000

# View SQLite Scan History & Score Deltas
aegisscan --history

# Normal scan: static analysis only, no LLM and no API key (Semgrep and OSV-Scanner may still use the network)
aegisscan . --static-only

# Incremental scan (only git modified/staged/untracked files; the static tools read just those files)
aegisscan . --changed-only

# Same, plus everything committed since a ref (a CI checkout is clean, so --changed-only alone sees nothing)
aegisscan . --changed-since origin/main

# CI Gate (fail pipeline with exit code 2 if High/Critical security findings exist)
aegisscan . --fail-on security:high

# Secret redaction privacy level before sending code to LLM
aegisscan . --privacy standard   # Scrub secrets, API keys, passwords
aegisscan . --privacy redact     # standard + scrub emails & IP addresses
aegisscan . --privacy strict     # redact + mask all string literals

# Generate a self-contained HTML report (light and dark) with inline patches
aegisscan . --html report.html

# Output raw JSON ScanResult
aegisscan . --json

# Print findings as GitHub Actions annotations (inline on a pull request's changed lines)
aegisscan . --changed-since origin/main --github-annotations

# Run Precision/Recall Calibration Benchmark Suite
aegisscan --benchmark
```

### Pre-commit hook and pull requests

**Before each commit** (the [pre-commit](https://pre-commit.com) framework). Add to your project's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/KULLOLLITARUN/aegisscan
    rev: main          # pin a commit SHA you have reviewed
    hooks:
      - id: aegisscan
```

The hook (`.pre-commit-hooks.yaml`) runs `aegisscan --changed-only --static-only --privacy strict --fail-on security:high`: only the files you changed, fully local (no LLM, no dependency lookup, nothing leaves your machine), and it blocks the commit on a High or Critical security finding.

**On pull requests.** `--github-annotations` prints GitHub Actions workflow commands, so each finding appears as an inline annotation on the changed line in the pull request's "Files changed" tab. It needs no token, no extra permission and no third-party action, so it also works for pull requests from forks. GitHub shows 10 annotations per level (error, warning, notice) per step, so the worst findings are printed first and a notice says how many were left out. Finding text is escaped so scanned code cannot inject further workflow commands. The repository's own workflow uses it.

**Audit notes.** Some rules flag a dangerous API by its presence, whatever feeds it: `eval()`, `pickle`, `subprocess(..., shell=True)`, XML parsers, string-built SQL, and import-only notes. These are reported as *audit notes*: the tool's own severity and confidence are kept, and an "Audit note" badge (UI) or bracketed note (text) says that nothing shows attacker input reaching the call. They still count for `--fail-on`: on 28 real fixed vulnerabilities, two of the four AegisScan caught were caught only by audit rules (`yaml.load` in a CLI tool, a function argument reaching `child_process`), so demoting them would let real bugs through CI. A finding that does show attacker input reaching the call (a taint rule, or a Semgrep rule labelled `vuln`) wins over an audit note on the same line. Which rules are audit rules is fixed in `scanner/static_analysis/audit.py`: Semgrep's own `subcategory` label (`audit` or `secure default`), and a fixed list of Bandit checks.

Every finding also carries its CWE id and OWASP Top 10:2021 category, shown in the web UI, the HTML report, SARIF (`properties.cwe`, `properties.owasp`, rule tags `external/cwe/cwe-N`) and the JSON export.

---

## 🖥️ Web Dashboard

The React dashboard's build output (`scanner/server/dist`) is **not committed**. Build it once, then start the server:

```bash
cd ui
npm ci
npm run build          # writes scanner/server/dist (inside the Python package, so wheels include it)
cd ..
aegisscan --server --port 8000
```

Without the build the server still starts and serves a basic fallback page, and prints a reminder. Requires Node 22+ (Vite 8). For frontend work run `npm run dev` (port 5173, proxies `/api` to `127.0.0.1:8000`). CI lints and builds the UI on every push and uploads it as the `aegisscan-ui-dist` artifact.

> **Windows:** `npm run ...` fails if the project path contains `&` (for example `Security_&_Optimization`) because `cmd.exe` splits on it. Use a path without `&`, or call the tools directly: `node node_modules/vite/bin/vite.js build` and `node node_modules/oxlint/bin/oxlint src`.

### The survey console

The dashboard is a single "survey console" with Day (pale spruce glass) and Night (deep spruce) themes. The choice is remembered in the browser and defaults to your system setting.

- **Command bar:** target path, Deep, Static only, privacy level, Run scan, and the theme switch. Patch generation and the Groq API key sit under **More**.
- **Left rail:** Scan, Findings, Files, History and Logs. The Findings badge counts critical and high findings.
- **Scan canvas:** a CSS 3D floor plan with one tile per file that has findings and one pin per finding. Pin height is confidence. Severity is shown by colour **and** shape: critical is a diamond, high a square, medium a triangle, low a hollow square. Drag or use the arrow keys to turn it, scroll or `+`/`-` to zoom. Selecting a finding moves the camera to its tile.
- **Verdict block:** security score, a one-sentence verdict, the change since the previous scan of the same target (from `/api/history`), and the optimization score.
- **Timeline:** follows the live scan, then replays it at 4x. Drag the track or use the arrow keys, `Home`, `End` and `Space` to scrub. Segments and markers come from the progress and log events the stream reported. Under `prefers-reduced-motion` the replay does not auto-play.
- **Inspector:** *Findings* (a **Fix these first** block with the top five, then search, severity chips and sort), *Evidence* (syntax colouring, suggested fix or patch, Copy patch, Copy fix prompt) and *Activity* (the live SSE log). **Fix these first** keeps the queue's own order (severity, then confidence), puts audit notes after claimed findings, leaves out triaged and down-weighted findings, and shows for each one the weakness, `file:line`, a one-line fix direction (from `GET /api/fix-hints`, a fixed table) and a Copy fix prompt button. The "Start with ..." line under the verdict follows the same order.
- **Findings, Files and Logs pages:** the full finding table with filters and paging, a per-file view (List, or an optional Map), and the complete log. The Files **Map** draws one building per file that has findings: height is the number of findings, colour and the shape on top (diamond, square, triangle, ring, ball) are the file's worst severity, and clicking a building opens its findings. Footprints are equal because file size is not in the result, and at most 120 files are drawn. It needs WebGL, loads only when opened (about 250 kB gzip, `three` and `@react-three/fiber`, pinned, install scripts off; see `docs/UI_3D_VETTING.md`) and makes no request to another origin. The list stays the default and the keyboard path. Clicking a finding opens the same evidence view in a dialog. History lists past scans from the SQLite database.

The server only scans inside the project folder plus any folders in `AEGISSCAN_ALLOWED_ROOTS`. Scanning a folder outside that list shows an explanation and a "Change target" button instead of a retry. On Windows one file starts everything: double-click `aegisscan.bat` for a menu, or run `aegisscan.bat local` (this project only), `aegisscan.bat any` (any folder on this PC; restarts an old server and opens the browser) or `aegisscan.bat share` (free tunnel, below). `aegisscan.bat local --allow "D:\path\to\folder"` adds a folder for that run (repeatable; `aegisscan.bat local [--rebuild] [--allow "folder"] [--allow-any] [port]`). To scan any folder, set `AEGISSCAN_ALLOW_ANY_PATH=1` or pass `--allow-any`; it is off by default, the server prints a warning when it is on, and the localhost-only `Host`/`Origin` checks still apply.

Every region has loading, empty and error states. All numbers come from the scan result or `/api/history`; nothing is estimated.

**Known limits.** The API returns the findings but not the full file list, so the floor shows only files that have findings, sized by the highest line a finding reaches. Other analysed files appear as a count. The canvas draws at most the 48 most severe findings and notes how many more are in the queue. In local mode the server keeps the newest 30 scan results (hosted mode keeps none), so a page reload restores the last scan and History can reopen older ones. Phase timings are not stored: the timeline is only recorded for scans run in the current browser session.

### Hosting it (hosted mode)

A public server cannot read a visitor's `C:` or `D:` drive, so **hosted mode** replaces the path box with two ways to supply code, and locks the server down. Local mode (above) is unchanged.

- **Folder:** the browser picks any folder, drops dependencies, build output, binaries and files over 1 MB, zips the rest in the page and uploads it (default limit 50 MB zipped, 5,000 files). The server unpacks it into a private temporary folder, scans only that folder, and deletes it after 30 minutes (so a re-scan does not re-upload).
- **Git URL:** public `https://` repositories only. The server clones it shallowly into a temporary folder, scans it and deletes it right after the scan. Private and internal addresses are refused, as are non-https URLs, embedded credentials, other ports and redirects.
- **Access:** every API call needs `Authorization: Bearer <AEGISSCAN_ACCESS_TOKEN>`. The UI asks for the token once and keeps it in the browser tab's session storage. The server will not start in hosted mode without a token of 16+ characters.
- **Isolation:** server paths never reach the browser (results show `owner-repo` or the folder name, with paths relative to the code). There is no shared scan history, and a key typed into the UI is ignored. Scans are static-only by default, so no code is sent to an LLM.
- **Limits:** 2 concurrent scans (others get "busy"), 10 scans and 10 uploads per client per 10 minutes, a 5-minute scan limit, and a 120 s clone limit. These counters live in memory, so run **one instance**.

Run `AEGISSCAN_MODE=hosted AEGISSCAN_ACCESS_TOKEN=<16+ characters> aegisscan --server` behind your own reverse proxy (set `AEGISSCAN_TRUST_PROXY=1` there) or use the free tunnel option below. Semgrep needs real memory: if scans are killed or very slow, give the host more.

| Setting | Purpose |
|---|---|
| `AEGISSCAN_MODE=hosted` | Turns on hosted mode |
| `AEGISSCAN_ACCESS_TOKEN` | Required. 16+ characters |
| `PORT` | Port to listen on. Default 10000 in hosted mode |
| `AEGISSCAN_HOST` | Interface to bind. Default `0.0.0.0` in hosted mode |
| `AEGISSCAN_ALLOWED_HOSTS` | Comma-separated extra host names, e.g. a custom domain |
| `AEGISSCAN_HOSTED_LLM=1` | Allow LLM scans using the server's own `GROQ_API_KEY` (off by default) |
| `AEGISSCAN_MAX_UPLOAD_MB`, `AEGISSCAN_MAX_UNPACKED_MB`, `AEGISSCAN_MAX_FILES`, `AEGISSCAN_SCAN_TIMEOUT_S`, `AEGISSCAN_MAX_CONCURRENT`, `AEGISSCAN_RATE_LIMIT` | Override the limits above |

**Free option: run it on your own PC and share it through a free tunnel.** This uses your PC's full power, including Semgrep, and costs nothing. It is online only while your PC and the script are running.

1. Download `cloudflared-windows-amd64.exe` from the [cloudflared releases](https://github.com/cloudflare/cloudflared/releases/latest), rename it to `cloudflared.exe` and put it in `deploy\tunnel\` (it is git-ignored). No Cloudflare account is needed for quick tunnels.
2. Double-click `aegisscan.bat` and choose 3, or run `aegisscan.bat share` (or run `powershell -ExecutionPolicy Bypass -File deploy\tunnel\start-tunnel.ps1`). It starts the server in hosted mode on `127.0.0.1` only, opens the tunnel, copies the public `https://....trycloudflare.com` address to your clipboard and prints it with a ready-to-send message.
3. The access token is generated on the first run and saved on your PC, encrypted for your Windows account, in `%LOCALAPPDATA%\AegisScan\token.dat` (outside the project). Every later run reuses it, so you only send it to people once. Run `aegisscan.bat share -NewToken` to replace it, or pass `-Token <16+ characters>` or set `AEGISSCAN_ACCESS_TOKEN` to use your own. Share the address and the token with people you trust, through a private channel, and press Ctrl+C (or close the window) to stop.

The address changes each run. `-NoTunnel` starts only the local server, for testing. Uploads and clones are scanned on your PC, so only share with people you would let upload code to it.

**Things to know before going public.** One shared token is access control, not user accounts: anyone with it can scan. A clone's size is checked after it finishes, and the host name is resolved once for the safety check and again by git, so a hostile DNS server could in principle race that check, which is one more reason to keep the token private. Uploaded folders are kept up to 30 minutes on the instance's temporary disk. Scan time depends on the instance: on a busy development machine a 4-file folder took 108 s while a one-file repository took 12 s, so size the plan from a real test.

---

## 🧪 Benchmark & Quality Calibration

> **What these numbers are and are not.** The figures below come from a corpus the project wrote itself, partly alongside the rules it tests. They show that known rules still fire and that false positives have not crept back in (a regression suite). They are **not** a measure of how many real vulnerabilities AegisScan finds in real code. That measurement is the v2 benchmark described further down. It is label-free (no human labelling is planned), so **precision and recall on real code are unmeasured**.

### Regression suite (self-authored corpus)

`aegisscan --benchmark` scores the scanner against a ground-truth manifest, `examples/benchmark_labels.json`: 55 files (27 clean), 162 labelled issues, written by reading the code rather than from tool output. It includes a CVE-style Python corpus (`examples/benchmark_corpus/`: SQL injection, command injection, deserialization, weak crypto, TLS misuse, hardcoded secrets, plus safe look-alikes), a multi-language corpus (`examples/benchmark_multilang/`: Java, Go, PHP, C# and TypeScript, each a vulnerable file plus a safe twin using the standard fix), and the performance fixtures. The samples are hand-written reductions of well-documented vulnerability patterns (CWE-89, 78, 502, 611, 22, 79, 601, 327, hardcoded credentials), not code copied from real CVEs.

```bash
aegisscan --benchmark --static-only                     # print the report
aegisscan --benchmark --benchmark-json metrics.json     # also write machine-readable metrics
```

It reports precision, recall, false-positive rate (share of clean files flagged), per-source precision, per-category recall, **confidence calibration** (reliability bins, ECE, Brier score) and, for LLM runs, JSON validity rate and latency per request. Recall is counted over the labels that an *active* tool is expected to catch, and separately over all labels.

Regression-suite results with Bandit and the built-in checks (Semgrep and gosec off; the test suite gates on the same Semgrep-off setup, but runs gosec if it is installed). Do not read these as detection quality:

| Metric | Value |
|---|---|
| Precision | 91.7% (100 TP / 9 FP) |
| Recall, labels in scope | 100% (71 labels) |
| Recall, all labels | 58.6% (95 of 162; the labels out of scope are ones expected from Semgrep or an LLM) |
| Clean files flagged | 4 of 27 |
| Calibration | ECE 0.185, Brier 0.095 |

With Semgrep on (static-only, 162 labels / 55 files) the benchmark gives precision 90.3%, recall 100% over the labels an active tool should catch and 95.7% over all labels, 6 of 27 clean files flagged, ECE 0.122 and Brier 0.092 (the bundled rules carry their own confidence; see `aegis_confidence` in `scanner/static_analysis/rules/`). That run is not gated by tests and depends on the Semgrep registry packs. The ECE gain is partly fitted to this corpus.

Read these as a regression check, not a quality claim: the corpus is self-authored, and the false positives are mostly Bandit notes on safe code (`import subprocess`, placeholder-built `IN (?,?)` SQL, allow-listed `ORDER BY`) plus Semgrep taint rules that do not understand custom sanitisers or allow-lists (in the TypeScript safe twin). With Semgrep online (network) the last static-only run scored precision 90.3%, recall 100% over the 154 in-scope labels and 95.7% over all 162 (the remaining 7 labels need the LLM pass). The newest bundled rules are taint rules for PHP and JS/TS (`aegis-*-taint-*`: file inclusion, reflected XSS, command injection, path traversal): they follow a request value through a variable inside one file or function, and stop at casts, escaping functions and (PHP) `in_array`/`is_numeric` guards. They do not follow it across files or through function calls, so DVWA's cross-file XSS and file inclusion are still missed; on this benchmark they added one detection (the registry packs already caught the other six taint fixtures), and on Express they added one false positive (taint carried through `.slice()`). AegisScan's bundled rules, one file per language in `scanner/static_analysis/rules/` (`js`, `java`, `go`, `php`, `csharp`), supply much of that. The JS/TS ones in `scanner/static_analysis/rules/js_security.yml` cover eval, `new Function`, `vm`, `document.write`, `innerHTML`, `insertAdjacentHTML`, jQuery `.html()`, React `dangerouslySetInnerHTML`, timers given code strings, string-built SQL and request-driven file paths; the nine labels for the newest rules sit in a fixture written alongside them, so they are not an independent test. Semgrep's registry packs alone (python, javascript, owasp-top-ten, security-audit, nodejsscan) miss 10 of the 32 original labels in the Java/Go/PHP/C#/TypeScript corpus; the bundled Java, Go, PHP and C# rules catch all of those (shell commands built from input, XXE, weak ciphers and hashes, `include`/`unserialize`/`eval`/`extract` on request data, `Process.Start` with concatenated arguments, disabled TLS validation, open redirects, request-driven file paths, `template.HTML`/`HtmlString` XSS). Those 10 are an independent test, written before the rules; the 26 labels in the newest per-language fixtures (`more_sinks.*`, with `safe_more_sinks.*` twins) were written alongside the rules and show they work, not that they generalise. Two live Groq runs were recorded on an earlier, smaller corpus; none since.

### Benchmark v2 (real fix pairs, label-free)

v2 measures detection on real code without being flattered by tuning: independent third-party code, separate dev and held-out sets, and the fixed version of each bug as its clean counterpart. It needs no human labels. Each pair is scored with a label-free *fix-region* check, and reports show each rate with a 95% interval. A change between scanner versions is judged with a paired bootstrap, never by comparing two intervals.

- Specification: `docs/BENCHMARK_SPEC.md`. Source list and licences: `docs/BENCHMARK_SOURCES.md`.
- **No human labelling (decided 2026-12-05).** The project has no independent labeller, and AI-written labels are not used as ground truth. So precision, recall and false-positive rate on real code are not reported. False alarms are measured only on sets that ship their own answer key (OWASP BenchmarkPython, below). The local review page (`python -m scanner.annotation`) and the label schema stay in the code, unused, in case a labeller becomes available; the pool built for it (360 locations, 2 reviewed) is not scored.
- **Status:** the dev set (real vulnerability/fix pairs) and a held-out set of 75 fix pairs chosen by fixed rules (`docs/BENCHMARK_SOURCES.md` section 5) are fetched and scored. The latest dev results and the reason for each miss are in `benchmarks/v2/DEV_MISSES.md`.
- **First baseline** (`benchmarks/v2/BASELINE.md`, static mode, no rule changes): a label-free *fix-region* check, which asks whether a tool flagged the lines a security fix changed (within 3 lines). In static mode AegisScan flagged the fixed lines in **4 of 28** real fixed bugs (14%, 95% interval 6-32%); Semgrep alone in 3 of 28, Bandit in 1 of the 5 Python pairs. This is not recall over all bugs and says nothing about false positives. Precision and recall on real code are unmeasured.
- **After the Flask rules and audit notes** (`benchmarks/v2/BASELINE_RUN5.md`): unchanged, still the same **4 of 28**. None of the new rules, which raised the OWASP score, caught a real bug. Without audit notes it is **2 of 28** (7%, 2-23%): two of the four real bugs are caught only by presence-only audit rules. 75 more real pairs, chosen by fixed rules and never tuned on, are now a held-out set (`docs/BENCHMARK_SOURCES.md` section 5). First scoring (`benchmarks/v2/BASELINE_HELDOUT.md`): **8 of 75** (11%, 6-20%), in line with the dev pairs, and **3 of 75** (4%, 1-11%) without audit notes. Go: 0 of 15. 7 of the 8 hits name the advisory's weakness (checked by hand from rule and CWE); one is an unrelated rule near the changed lines. Second and latest scoring (2026-12-06, after gosec and a JS taint rule were added, `benchmarks/v2/BASELINE_HELDOUT2.md`), static mode, no LLM: **10 of 75** (13%, 7-23%), and **4 of 75** (5%, 2-13%) without audit notes. The intervals overlap almost completely, so this is not a measurable improvement.
- **Latest dev result** (run 11, 2026-12-08, `benchmarks/v2/BASELINE_RUN11.md`; the bullets above are earlier runs and are kept as history): line window **6 of 27** scored dev pairs (one pair is incomplete because Semgrep gave up), **4 of 27** without audit notes. The 28 pairs are 27 scored plus that one. Run 11 was recorded with the cross-file tracker off; the tracker is now on by default and found one more dev pair (calibre-web, `benchmarks/v2/CROSSFILE_PHASE3.md`). The reason each of the other pairs is missed is in `benchmarks/v2/DEV_MISSES.md`. The 75 held-out pairs were not rescored for this. The LLM auditor was tried on the dev pairs (`benchmarks/v2/LLM_PAIRS.md`): the first auditor gave 7 of 27 (one more than static, too little to count); the evidence-backed auditor (run 3) gives **8 of 27** line window and 6 of 27 in the second column, two more pairs than run 11, but only one more (skipper) once the cross-file tracker's calibre-web hit is counted, so it is promising, not proven. It is not part of the static numbers.
- **Second scoring column** (2026-12-09), shown next to the +/-3 line window and never replacing it: a finding anywhere in the function around the fix whose CWE is in the advisory's CWE family (`cwes` in `benchmarks/v2/MANIFEST.toml`). Run 11 rescored: line window **6 of 27**, second column **4 of 27**. It gains a correct report a few lines from the fix and drops an unrelated one near it, but also drops two hits whose tool CWE differs from the advisory's. Details in `benchmarks/v2/DEV_MISSES.md`.
- **Run 12** (2026-12-10, `benchmarks/v2/BASELINE_RUN12.md`), the first dev run with the cross-file tracker on and the Bandit CWE changes in, static only: line window **7 of 27** (6 in run 11), **5 of 27** without audit notes (4), second column **6 of 27** (4). The extra hit is calibre-web, found by `aegis-taint`. One more pair out of 27 is inside the error bars, so this is one confirmed hit, not a change in the overall rate. Bandit is unchanged at 1 of 5. The tracker made calibre-web slow (151 s against about 10 s for most sources). Held-out pairs were not rescored.

**OWASP BenchmarkPython (synthetic, published answer key).** `python benchmarks/v2/tools/owasp_python.py --scan --split tune --out benchmarks/v2/OWASP_PYTHON.md` scores static mode on OWASP's 1,230 generated Flask test cases (452 real, 778 safe look-alikes, 14 CWE categories) with OWASP's own method (TPR - FPR per category). First run: overall score +18 (TPR 56%, FPR 39%, CWE-family matching; +11 with exact CWE only). Strong on weak hashing and weak randomness, no better than guessing on command, code and SQL injection, XXE and cookie flags (every case flagged, safe ones too), and nothing found for XSS, XPath, LDAP or trust-boundary cases. It is synthetic single-file code, so read it next to the fix-pair baseline, never merged with it. The suite is GPL-3.0 and is fetched, not committed. The cases are split once (stratified, fixed seed, `benchmarks/v2/owasp_python_split.json`) into a tune half (624) and a held-out half (606): rule changes are judged on the tune half only, and every held-out scoring is logged in `benchmarks/v2/OWASP_PYTHON_HELDOUT_LOG.md`. Before any tuning: tune +17, held-out +19. Bundled Flask taint rules (`scanner/static_analysis/rules/python_security.yml`: reflected XSS, path traversal, XPath, LDAP, open redirect) raised the tune half to +21 (TPR 74%, FPR 53%): XSS 0 to +16, XPath 0 to +24, path traversal +4 to +12, LDAP 0 to +7, open redirect +5 to +3. They follow a request value within one file only, and Semgrep's free engine loses taint when a dict later gets a constant under another key, so such flows are missed. With audit notes not counted by the scorecard and four more Flask rules (command, code and SQL injection, unsafe deserialization) plus a cookie Secure-flag rule, the tune half reached +29 (TPR 49%, FPR 20%, down from 53%): cookie flags 0 to +100, SQL injection 0 to +33, command injection 0 to +4, XXE now flags nothing (0). Code injection went 0 to -17: its safe cases hide the request value behind a branch that never runs or an input check, which a single-file taint rule cannot see. The rule is kept because `eval` of a request value is almost always real in ordinary code.

**Held-out check (unverified).** AegisScan was also run on two apps it was never tuned on (vulpy and Vulnerable-Flask-App, 122 findings). Those labels were written by an AI model, not a person, so treat the figures from it (roughly 62-68% precision, 65 of the 67 real issues found) as a first pass. Method and labels are in `docs/heldout_eval/` (a blank sheet for a human re-label is there too, but no re-label is planned).

---

## 🧪 Automated Testing

The Python suite has 2,544 tests (as collected by pytest, counting each parametrised case) covering the crawler, chunking, the static analysis runners, LLM failover and triage, scoring, the CI gate, SQLite persistence, the web server (local and hosted), the annotation module and benchmark v2 tooling. A few opt-in live-provider tests skip without credentials. CI also runs ruff, mypy, a 75% coverage floor and the UI logic tests.

```bash
python -m pytest tests -q
# Takes several minutes; the Semgrep tests are the slowest. Run single files while iterating.
```

UI logic tests (from `ui/`): `node --import ./tests/register.mjs --test tests/lib.test.mjs`.

---

## 🛡️ License

MIT License, free for open-source and commercial use. See [LICENSE](LICENSE).

## Configuration

| Setting | Where | Purpose |
|---|---|---|
| `GROQ_API_KEY` | `.env` / environment | LLM provider (Groq is the only provider; without a key the scan is static-only) |
| `AEGISSCAN_GROQ_MODELS` | environment | Comma-separated Groq model ids (first is the default). Retired/unknown models are skipped automatically |
| `AEGISSCAN_LLM_WORKERS`, `AEGISSCAN_LLM_RPM` | environment | Parallel LLM calls (default 4) and the global requests-per-minute cap (default 10) |
| `AEGISSCAN_ALLOWED_ROOTS` | environment | Extra directories the web server may scan (`;` on Windows, `:` elsewhere). Default: project root only |
| `AEGISSCAN_ALLOW_ANY_PATH` | environment | Set to `1` to let the web server scan any directory (opt-in; off by default). Prefer `AEGISSCAN_ALLOWED_ROOTS` when you can |
| `AEGISSCAN_MODE` | environment | `hosted` switches the web server to uploads and Git URLs behind an access token. See "Hosting it" |
| `AEGISSCAN_TRUST_PROXY` | environment | Hosted mode only. Set to `1` when a reverse proxy sits in front of the server, so the proxy's `X-Forwarded-For` address is used to tell clients apart (rate limits and the failed-token lockout). Without it the connection's own address is used, so behind a proxy every client looks like the proxy. |
| `AEGISSCAN_AUTH_FAIL_LIMIT` | environment | Hosted mode only. Wrong access tokens allowed per client address in 10 minutes before that address is locked out, even for the right token (default 20). Each wrong attempt is logged without the token |
| `AEGISSCAN_CROSS_FILE_TAINT` | environment | The Python cross-file taint tracker (`aegis-taint`) is **on by default**: it follows a request value through calls into other files and reports the sink with the full path (source, each call, sink). Set to `0` to switch it off. It reads the whole repository even in `--changed-only` scans (a flow can start in an unchanged file) and keeps findings whose sink is in scope. It does not recognise custom checks such as allow-lists, and it skips route handlers defined inside another function. `AEGISSCAN_TAINT_TIMEOUT_S` caps its run (default 300 s; a run that hits the cap is reported as incomplete) |
| `AEGISSCAN_SEMGREP_RULE_TIMEOUT_S` | environment | Seconds one Semgrep rule may spend on one file (Semgrep's `--timeout`; `0` = no limit). Unset: Semgrep's own 5 s. When a rule runs out of time Semgrep drops that file's results; the scan then reports "semgrep gave up on N file(s)". A higher value recovers those findings on large files at the cost of scan time |
| `exclude_dirs` | `.aegisscan.toml` in the scan target | Directory names skipped by every static tool: Bandit, Semgrep, Gitleaks and the optimizer (tests/ and examples/ are scanned by default) |
| `[[fix_notes]]` | `.aegisscan.toml` in the scan target | Project advice added to fix prompts: `note = "..."` plus optional scopes `cwe`, `tool` and `paths` (each a string or a list; a note with no scope applies to every finding). At most 20 notes of 500 characters; a prompt shows up to 3, inside its data block, so a note cannot override the prompt's rules |
| `[[suppress]]` | `.aegisscan.toml` in the scan target | Hide one known finding by its `fingerprint` (a 16-character ID, shown on every finding in the `--json` output and stable across scans; it tolerates small line shifts) with a required `reason = "..."`. An entry without a valid fingerprint and a reason is skipped with a warning. Add `review_by = "YYYY-MM-DD"` and the finding is shown again after that date. The scan notes entries that have expired, have no date, are dated more than a year ahead, or match no finding in a full scan. Hidden findings count under "suppressed" and do not move the score. Use it instead of an inline `# nosec` when you do not want to edit the source |

**What a scan skips.** Besides the always-skipped folders (`node_modules`, `.venv`, `dist`, …), the crawler reads, from lowest to highest priority: git's local `.git/info/exclude`, then each folder's `.gitignore`, then each folder's `.aegisscanignore`. The last one uses `.gitignore` syntax and affects only AegisScan, so it is the place to exclude vendored or third-party code (for example `.claude/skills/`) without changing what git tracks. A `!pattern` line in a later file re-includes something an earlier one excluded. Secrets found in a file excluded this way are not reported either.

Static tools: Bandit and the built-in optimizer ship with the package; install Semgrep with `pip install ".[static]"` and Gitleaks from its [releases page](https://github.com/gitleaks/gitleaks/releases). Missing tools are skipped, never fatal.

**Dependency vulnerabilities (SCA):** if [OSV-Scanner](https://github.com/google/osv-scanner) (v2, Apache-2.0) is on `PATH`, AegisScan runs it over lockfiles and manifests (`requirements.txt`, `package-lock.json`, `go.mod`, `pom.xml`, `Cargo.lock`, …). Findings use `category="dependencies"`, `rule_source="osv"` and point at the line that pins the vulnerable version. It sends package names and versions (never your code) to api.osv.dev, so `--privacy strict` disables it. With `--changed-only` / `--changed-since` it runs only when a lockfile changed.

The web server (`--server`) binds to `127.0.0.1`, sends no CORS headers and rejects non-local `Host`/`Origin` headers. Every response carries `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and cross-origin isolation headers; pages also get a Content-Security-Policy that allows script only from the same origin (plus the page's own inline script, by hash), and API responses are `Cache-Control: no-store`. Files are served from the UI build folder only; a path that resolves outside it is refused.

**Reporting a vulnerability:** see [SECURITY.md](SECURITY.md).

Tree-sitter chunking covers Python, JavaScript, TypeScript, Go, Java, PHP and C#; other languages (including SQL) use the generic chunker.
