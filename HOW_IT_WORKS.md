# How AegisScan Works

This document walks through what actually happens, module by module, when you run:

```bash
aegisscan <path>
```

The orchestration lives in [`main.py`](main.py) → `run()`. Everything else is implemented in [`scanner/`](scanner/), organized by pipeline stage.

---

## The pipeline, in order

```
crawl → classify → chunk → static analysis → LLM reasoning
      → deduplicate → correlate → baseline suppress → score → ScanResult
      → persist to history → CLI / HTML / SARIF / JSON report → CI gate
```

### 1. Crawl — `scanner/ingestion/crawler.py`

`WorkspaceCrawler` walks the target directory with `pathlib`, honoring `.gitignore` rules (including nested ones) so it never touches `node_modules/`, build artifacts, or anything you've already excluded. If `--changed-only` is passed, [`scanner/ingestion/git_diff.py`](scanner/ingestion/git_diff.py) intersects the discovered files with `git status` and `git diff HEAD` (modified/staged/untracked), so chunking, the LLM pass, the static tools and the reported findings all cover only what changed: Bandit, Semgrep, Gitleaks and the optimizer are handed just the changed files (in batches that fit the command-line length limit; Gitleaks, which takes one path per run, is run per file for up to 25 files and once on the tree beyond that). The results are the same as a full scan restricted to those files, only faster, and nothing is started when no file changed. Findings in unchanged files are still dropped as a safety net. `--changed-since REF` adds the files committed between `REF` (a branch, tag or commit, compared at the merge base like a pull request diff) and `HEAD`, which is what a CI run needs because its checkout is clean and plain `--changed-only` would see no changes; an unknown ref scans everything rather than nothing. Outside a git repository, or if git fails, the whole tree is scanned. `.aegisscan.toml` `exclude_dirs` is applied to all four tools, and a line ending in a `gitleaks:allow` comment is skipped by the built-in secret scanner. Not covered: cross-file analysis for every tool except the Python cross-file tracker (`aegis-taint`, on by default), which always reads the whole repository and keeps the findings whose sink is in a changed file (so for other languages a change can introduce an issue that only shows up when an unchanged file is read with it), and Semgrep's fixed start-up cost, which `--changed-only` does not remove.

### 2. Classify — `scanner/ingestion/classifier.py`

Every discovered path becomes a `FileInfo` (a Pydantic model): detected language, line count, and three flags — `is_binary`, `is_generated`, `is_oversized` (>1MB). Files flagged this way are counted but skipped by every later stage — they're never chunked, scanned, or sent to an LLM.

### 3. Chunk — `scanner/chunking/dispatcher.py`

For every remaining file, `chunk_file()` picks a strategy:
- **Tree-sitter** ([`tree_sitter_chunker.py`](scanner/chunking/tree_sitter_chunker.py)) for Python, JavaScript, TypeScript, Go, Java, PHP and C# — parses the AST and slices out functions, classes, and methods as individually addressable `CodeChunk`s (with line ranges and imports attached).
- **Generic line-based chunker** ([`generic_chunker.py`](scanner/chunking/generic_chunker.py)) for everything else (SQL has its own statement-aware splitter, [`sql_chunker.py`](scanner/chunking/sql_chunker.py)), or as a fallback if Tree-sitter fails on a file — this is the "graceful degradation" rule in practice: a parse error never kills the scan.

### 4. Static analysis — `scanner/static_analysis/runner.py`

`run_all_tools()` runs Bandit, Semgrep (registry packs plus the bundled rules in `scanner/static_analysis/rules/`), Gitleaks (or a built-in regex fallback), OSV-Scanner for dependency CVEs (when installed) the `aegis-opt` performance checker and five more pure-Python checks concurrently against the target directory. The five checks need no external tool: `aegis-workflow` (GitHub Actions workflows: script injection, `pull_request_target` checkouts, unpinned actions, broad token permissions; WF001-WF005), `aegis-redos` (regexes in Python and JS/TS that can backtrack catastrophically, CWE-1333; RDS001-003, and the taint tracker raises one to high severity when a request value reaches it), `aegis-proto` (JS/TS prototype pollution: writes through two dynamic keys, recursive merge helpers with no `__proto__` check, deep-merge calls given `req.body`, CWE-1321; PP001-003) `aegis-routes` (route handlers that fetch a record by a request id with no owner check, IDOR / CWE-639, or copy a request body into a model, mass assignment / CWE-915; IDOR001, MA001; Python and JS/TS, medium severity because middleware that enforces ownership is not visible) and `aegis-supplychain` (install-time scripts in `package.json`, risky `setup.py` code, git/URL dependency sources and look-alike package names; SC001-SC006). It normalizes every tool's native output into the shared `Finding` model (file, line range, evidence, severity, CWE, `rule_source="bandit"/"semgrep"/"gitleaks"/"osv"/"aegis-opt"`). This stage needs no API key and sends no code anywhere — it's what `--static-only` limits you to. Two things do use the network: OSV-Scanner sends package names and versions to api.osv.dev (so it is skipped under `--privacy strict`), and Semgrep downloads its registry rule packs (with `--metrics=off`). The `aegis-taint` tracker also reads JavaScript and TypeScript (`scanner/taint/js_tracker.py`): request values from Express, Koa and Lambda handlers (`req.body/query/params`, `ctx.query`, `event.body`) are followed through assignments, string building and helper functions in the same file to command execution, SQL text, file paths, outgoing request URLs (only when the value controls the host), `eval`/`new Function`, template engines given a request value as the template, and HTML sent with `res.send`/`write`/`end` (reflected XSS, CWE-79; browser-side DOM XSS is not covered); `parseInt`, `path.basename`, `mysql.escape` and similar are treated as sanitizers and tagged templates are never sinks. Calls into other files are followed when they use a relative `require`/`import` of a repository file (`module.exports`, `exports.f` and ES exports); npm packages are recognised by the name they are imported from, but only common ones have a model (`child_process`, `lodash`, `qs`, `axios`, `ejs` and similar); any other package or unresolved import stops the path. A check counts as validation only if it rejects and leaves, and only for the weakness it rules out (an allow-list, a strict anchored pattern from the same file, `startsWith` on a built path). PHP is read by `scanner/taint/php_tracker.py`: superglobals and Laravel/Symfony request values are followed through functions and methods across files to commands, SQL, paths, `include`, URLs, redirects, `eval` and `echo`; variables also cross `include`/`require` when the file can be worked out from literals, constants or `__DIR__`. SQL escaping counts only for a value placed inside quotes. A redirect (`header('Location: ...')`, `redirect()`, `RedirectResponse`) is reported only when the value can pick the site, so `'/page?id=' . $x` is quiet, and a check on the target counts only if it rules out other sites: a test for a leading `/` alone still lets `//evil.com` through. Cookies and headers are not redirect sources. A path counts as checked when its real path must start with a fixed folder, or when `..` is refused and the value is put after a folder or must start with one; a filter such as `preg_replace('/[^a-z0-9]/', '', $x)` is judged by the characters it leaves. Inside `case 'day':` the value is that word, and a `switch` whose `default` throws or returns works as an allow-list. A helper told to return a number (`rex_request('id', 'int')`) is trusted only if it converts by that argument. Functions handed to a call, such as route handlers, are read too, and a function defined up to six times is followed into each definition. A value stored in an object property (`$this->x`) is followed to the other methods of the class, its parents and its subclasses, but only when both methods can run on one object: the first is a constructor or init method, one calls the other, or some code calls both. A value given to an object from outside its class (constructor argument, setter) stays with that object, so it is followed only in the code that holds the object and in functions the object is passed to. Properties of traits, objects made by a container, and template engines are not followed. The route checks (`aegis-routes`) treat a handler registered behind an admin/role/owner middleware (`router.delete('/:id', protect, admin, handler)`, in any file) as guarded.

### 5. LLM reasoning — `scanner/llm/`

The LLM audit is skipped with `--static-only` (`--generate-patches` and `--triage` still call Groq if a key is set). Otherwise:

- **Trigger engine** ([`trigger.py`](scanner/llm/trigger.py)) decides *which* chunks are worth an LLM call: a chunk qualifies if a static tool already flagged something nearby, if it matches a risky pattern (e.g. `eval`, `pickle.loads`, raw SQL string building), or if `--deep` forces every eligible chunk through (empty chunks and chunks over 8,000 characters are never sent).
- **Redactor** ([`redactor.py`](scanner/llm/redactor.py)) scrubs the chunk before it ever leaves the machine, per `--privacy standard|redact|strict`: `standard` strips secrets/API keys/passwords, `redact` also strips emails and IPs, `strict` additionally masks string literals. This runs unconditionally — no code reaches an external provider unredacted.
- **Provider manager** ([`providers/manager.py`](scanner/providers/manager.py)) sends the redacted chunk + prompt to **Groq (cloud)**, falling back to static-only results if it is unavailable, with token-bucket rate limiting (`rate_limiter.py`) and failover to the next configured Groq model when one is rate-limited or retired (`groq_provider.py`). The LLM auditor (`auditor.py`) never talks to a provider SDK directly — everything goes through this manager, so swapping/adding providers doesn't touch the auditor.
- Findings below `SUPPRESSION_THRESHOLD` confidence are dropped before they're even reported.
- If `--generate-patches` is set, [`patcher.py`](scanner/llm/patcher.py) produces a unified `git diff` fix for each Medium-or-above finding. Each patch records its source (`patch_source`: `llm` or a generic `template`) and whether `git apply --check` accepts it against a copy of the real file (`patch_applies`).
- If `--triage` is set, [`triage.py`](scanner/llm/triage.py) labels each static finding "likely real / likely false positive / unsure" with a reason. The label is advisory: it never hides a finding or changes the score.

### 6. Deduplicate — `scanner/intelligence/deduplicator.py`

Findings that describe the same underlying issue (same location + same category) from different sources are collapsed into one, with a count of how many were merged (`findings_deduplicated`).

### 7. Correlate — `scanner/intelligence/correlator.py`

Findings are grouped only when **both** location *and* semantic category match — e.g. a Semgrep "SQL Injection" and an LLM note on the exact same line correlate; a Semgrep security finding and an unrelated LLM performance note on that line do not. Groups where multiple independent tools agree are marked `is_corroborated`, which boosts confidence in the report.

### 8. Baseline suppression — `scanner/intelligence/baseline.py`

If `--baseline <file>` is given, `BaselineManager` fingerprints each finding and drops anything already present in that file — this is how you accept known/existing issues and only get alerted on *new* ones. `--save-baseline <file>` writes the current run's fingerprints out for next time.

### 9. Scoring — `scanner/scoring/calculator.py`

`security_score()` and `optimization_score()` reduce the final finding list to two 0–100 heuristic scores (weighted by severity/confidence, not calibrated against a CVE dataset — the report says so explicitly).

### 10. Persist — `scanner/storage/history.py`

Every run is written to a per-target SQLite file (`.aegisscan_history.db`) via `ScanHistoryDB.record_scan()`. `aegisscan --history` reads it back and prints score deltas between runs; `aegisscan --server` serves the same data as a local web dashboard ([`scanner/server/app.py`](scanner/server/app.py)).

### 11. Report

The same `ScanResult` (a Pydantic model — file counts, scores, the full `findings` list, LLM telemetry) feeds four outputs: the Rich CLI summary (`_print_report` in `main.py`), a self-contained HTML report with light, dark and print styles and no network calls (`--html`, `reporting/html_report.py`), a SARIF v2.1.0 file for GitHub's Security tab (`--sarif`, `reporting/sarif_report.py`), or raw `--json`.

### 12. CI gate — `scanner/ci/ci_gate.py`

`--fail-on security:high` (or `critical`, etc.) checks the final findings against a threshold and exits with code `2` if it's breached — this is the hook a CI pipeline uses to actually block a merge.

---

## The core contract: everything is a `Finding`

No matter whether it came from Bandit, Semgrep, Gitleaks, OSV-Scanner, the optimizer or the LLM, every result is normalized into the same Pydantic model (`scanner/models/finding.py`):

```
id, file_path, line_start/end, issue_type, category,
severity, confidence, evidence, explanation,
suggested_fix, fix_patch, patch_source, patch_applies,
rule_source, provider, model, corroborated_by,
cwe, owasp (computed from cwe), triage_verdict, triage_reason, audit
```

`audit` marks an audit note: a rule that flags a dangerous API by its presence (eval, pickle, shell=True, an XML parser) without evidence that attacker input reaches it. The Bandit and Semgrep runners keep the tool's severity and confidence and set the flag, and the deduplicator always keeps a finding that claims a vulnerability over an audit note on the same spot (`scanner/static_analysis/audit.py`).

Two axes matter and are kept independent: **severity** (how bad *if true*) and **confidence** (how sure we are it's true). A `critical` finding at `confidence: 0.6` means "investigate this," not "ignore it" and not "page someone."

## Design rules that shape all of the above

1. Static tools detect; the LLM only reasons/explains/correlates/patches on top of what they find (or on deep-scan chunks) — it's never the sole detector.
2. The auditor talks to `ProviderManager`, never to a provider SDK directly.
3. Every module boundary passes typed Pydantic models, never raw dicts.
4. Any code sent to an external LLM passes through redaction first — no exceptions.
5. If Tree-sitter, a static tool, or the LLM provider is unavailable, the scan still completes and produces a valid report.


