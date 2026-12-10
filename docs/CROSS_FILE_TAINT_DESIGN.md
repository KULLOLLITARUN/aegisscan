# Cross-file taint tracking: design draft

Status: revised 2026-12-06 to a label-free plan (section 9). Nothing here is implemented yet. No detection rule is changed by this document.

**Why the revision:** the 2026-12-03 draft needed human labels twice: a person's yes/no on whether each flow crosses files (step 0) and frozen labelled locations for precision and recall (section 6). The project owner cannot label, and AI-written labels are not used as ground truth. Sections 2, 6 and 8 below replace those steps with label-free measurements, fixed here before any fetch or scan was run for this work. The earlier wording is kept in git history (commit before this revision).

## 1. Why this, and what the evidence does and does not say

- The v2 static baseline (BASELINE.md) found fix regions for 3 of 28 pairs with Semgrep, 1 of 5 Python pairs with Bandit, 0 with Gitleaks (4 of 28 combined). That is a detection rate on 28 known bugs, not recall.
- Semgrep Community Edition taint mode is single-function only; cross-file taint is in the proprietary Pro engine. CodeQL's licence does not fit a shipped scanner. SonarQube's free edition has no taint analysis and its analyzers are source-available, not open source (licence checks done in this session).
- **What the evidence does not show:** that cross-file flow is why the 25 other pairs were missed. 25 of the 28 pair checkouts list a single file (3 list two), because they were fetched sparsely: only the files the fix touched. A cross-file flow cannot even be expressed in that data. So today we have a *plausible* gap, not a measured one. The first step is therefore measurement, not a tracker.

## 2. Step 0: find out whether cross-file is the problem (label-free, before writing a tracker)

**Sample, fixed now:** every dev pair whose first listed file is Python, JavaScript or TypeScript
(`.py`, `.js`, `.mjs`, `.ts`): 14 of the 28 dev pairs. No held-out pair is used in step 0.

1. **Full checkouts.** Fetch those 14 repos in full (read-only, depth 1, no sparse checkout) at the pinned
   vulnerable and fixed commits, into a short path outside any git repo.
2. **Existing tools on full code.** Re-run the unchanged baseline on the full checkouts and report the
   fix-region rate beside the sparse one. This shows whether sparse fetching alone hid hits. No rule changes.
3. **Mechanical cross-file proxy (not a label).** A deterministic script, committed with its output:
   - For each changed region of each listed vulnerable file (deleted or changed lines; for a pure insertion,
     the line before it), find the innermost enclosing function with tree-sitter.
   - The region counts as **called from another file** when a different, non-test source file of the same
     repo both imports the defining module (Python `import`/`from ... import`; JS/TS `import`/`require` whose
     path resolves to the defining file) **and** mentions the function's name (or, for a method, its class's
     name). Module-level code has no function and counts as no.
   - A pair is **yes** if any of its regions is yes. Tests, examples, docs, vendored and minified files are
     ignored.
   - What the proxy means: the changed code is reachable from another file. It does **not** show that the
     tainted value travels across that boundary. It over-counts (a call may pass only safe values) and
     under-counts (dynamic imports, re-exports, framework routing that never names the handler).
4. **Decision rule, fixed now:** if fewer than a third of the 14 pairs (fewer than 5) are yes, stop: cross-file
   taint is then not the main gap, and the report says so. With 5 or more, continue to phase 1. The report
   states the count and the proxy's limits and does not over-read a borderline result.

## 3. Scope (deliberately small)

- **Languages:** Python and JavaScript/TypeScript first. They cover most of the dev apps and the tree-sitter grammars are already dependencies (`tree-sitter-python`, `-javascript`, `-typescript`). Go, Java and PHP only after the first two are measured.
- **Weakness classes:** SQL injection (CWE-89), OS command injection (CWE-78), path traversal (CWE-22), SSRF (CWE-918). Four classes keep source, sink and sanitizer lists reviewable. XSS and deserialization wait.
- **Out of scope:** dynamic dispatch, reflection, aliasing through containers, framework magic beyond a short list of request-source patterns, and generated or minified code.

## 4. Approach

A bounded, summary-based analysis, built on tree-sitter parse trees. Nothing from a scanned repo is executed.

1. **Index.** For every file, extract functions, parameters, return expressions, call sites and imports. Resolve an import to a file inside the repo only when it is unambiguous; otherwise the callee is unknown.
2. **Summaries.** For each function compute, by a local pass, which parameters flow to its return value and which reach a known sink inside it, and whether a sanitizer sits on that path.
3. **Propagate.** Starting from request-source patterns (for example Flask `request.args`, Express `req.query`), follow a tainted value through calls using the summaries, with a depth limit (start at 4) and a visited set so cycles end.
4. **Report** a finding only when a full path from a source to a sink survives with no sanitizer and no unknown hop. An unresolved call stops the path silently. That favours precision over recall, and the report must say so.
5. **Evidence.** Each finding carries the path (file:line for every hop) so a reviewer can check it by hand.

## 5. Integration

- A new tool name, `aegis-taint`, set as `rule_source`. It is scored as its own row beside Bandit, Semgrep and Gitleaks, and only afterwards inside `combined`.
- It runs in static mode with no LLM and no network, so the scan stays deterministic. Determinism is tested by running it repeatedly on the same checkout and requiring identical output. Semgrep's own variation (85, 89 and 93 findings on one folder) shows why this must be asserted.
- Deduplication with Semgrep findings uses the existing correlator. A cross-file finding that Semgrep also reports on the same sink counts once.

## 6. How it is evaluated (label-free; rules fixed in advance)

No precision, recall or false-positive rate is claimed: there are no human labels to compute them from.

1. **Correctness tests use hand-written fixtures only.** Small synthetic repos, each with flows that must be
   found and flows that must not (a sanitizer, an unresolved call, a cycle). They check the code does what
   this design says. They are never reported as detection quality.
2. **Dev fix-region rate.** `aegis-taint` is scored as its own row with the existing label-free check
   (`scanner/evaluation/v2_baseline.py`), on the 28 sparse dev pairs and on the 14 full-checkout pairs from
   step 0. Every `aegis-taint` hit is read by hand and the report says whether it names the advisory's
   weakness. That is a description, not a label.
3. **OWASP BenchmarkPython, tune half only** while building; must not get worse.
4. **Volume.** Every `aegis-taint` result on the dev checkouts is listed in the report with its path (file:line
   per hop) and read by hand. Results are described, not labelled.
5. **Determinism.** Repeated runs on the same checkout must give identical output (asserted in a test).
6. **Depth ablation.** Depth limits 1, 2, 4 and 6 are all run and published. The default stays 4 unless it is
   clearly broken; the depth that gives the best number is not picked for that reason.
7. **Held-out, once at the end.** The 75 held-out pairs on their existing checkouts, plus full checkouts of the
   held-out Python and JavaScript/TypeScript pairs, scored once with `--split heldout` (logged automatically).
   No rule, source list or depth limit is changed because of it.
8. **Never counted as failures of the tool:** unsupported languages, scans that failed or timed out.
9. **Pre-registered stop condition:** `aegis-taint` is reported as not helpful and is not enabled by default if
   (a) it adds no dev fix-region hit, on sparse or full checkouts, beyond what the existing tools already hit,
   or (b) the OWASP tune half gets worse. Either way the result is published.
   **Outcome (2026-12-09):** the condition did not fire (benchmarks/v2/CROSSFILE_PHASE3.md), and the owner
   turned the tracker on by default. `AEGISSCAN_CROSS_FILE_TAINT=0` switches it off.

## 7. Risks

- **False positives from over-eager sources.** Mitigation: a short, reviewed source list, and unknown means stop.
- **Time and memory on big repos.** Mitigation: per-file size cap, depth cap and a wall-clock budget. A scan that exceeds it is reported incomplete, never as clean.
- **No ground truth.** Without human labels the evaluation can show where `aegis-taint` hits known fixes and how much it reports, not how often it is right. Reports say so and make no precision or recall claim.
- **Scope creep into a full static analyser.** Mitigation: the four classes and two languages above, nothing else, until section 6 passes.

## 8. Phases and stop points

| Phase | Output | Stop if |
|---|---|---|
| 0 | Full checkouts of the 14 Python/JS dev pairs, existing tools re-run, the cross-file proxy (section 2) | fewer than 5 of 14 pairs are yes |
| 1 | Index plus summaries for Python, with fixture tests | fixtures show the design cannot express the flows |
| 2 | Python end-to-end, `aegis-taint` row, determinism test | not deterministic |
| 3 | Evaluation as in section 6 (dev, OWASP tune, volume, depth ablation) | stop condition 6.9 |
| 4 | JavaScript/TypeScript, same checks | as phase 3 |
| 5 | One held-out scoring (6.7) | (reported whatever it shows) |

## 9. Decisions (2026-12-03)

Settled:
1. **Threshold:** one third, fixed now before any result. With only about 8 pairs a result of 2 or 3 crossings is close to a coin flip, so the report states the count and does not over-read it.
2. **Languages:** Python and JavaScript/TypeScript first.
3. **Full-repo fetch** of about 8 pairs: accepted (read-only clones).

Still open, and only the owner can settle it:
4. ~~**Who records the cross-file yes/no in step 0.**~~ Superseded on 2026-12-06 by item 5: no person can label, so step 0 uses a mechanical proxy.

Settled 2026-12-06 (owner):
5. **No human labels.** The owner cannot label and AI-written labels are not ground truth. Step 0 uses the
   mechanical proxy in section 2; evaluation is label-free (section 6). This replaces item 4 above and the
   "frozen human labels" wording of the earlier draft.
6. **Engine:** the hand-written, bounded tracker of section 4 on tree-sitter (already a dependency). Joern
   (section 10) is not used: it needs a Java runtime and a heavy install, which does not fit run modes 2 and 3.
7. **Sample:** the 14 dev pairs whose first listed file is Python or JavaScript/TypeScript, full checkouts.

## 10. Tool vetting (2026-12-03)

Checked from GitHub and PyPI metadata plus one web search. Licence, activity and reputation only. No code was read, nothing was installed, and nothing is added to the scanner.

| Tool | Licence | Maintenance | Verdict |
|---|---|---|---|
| Joern (joernio/joern) | Apache-2.0, confirmed on the official repo | Created 2019, pushed 2026-12-03, near-daily releases, about 95 contributors, no published security advisories | Passes. Candidate engine for section 4, in place of a hand-written tracker |
| govulncheck (golang/vuln) | BSD-3-Clause | Go team project, 30 contributors | Passes, Go only |
| ca9 (Python reachability) | MPL-2.0 | Created 2026-02, 3 contributors, 11 stars | Fails for now: too young and too few reviewers |
| DepReach (Python reachability) | MIT on GitHub, none on PyPI | Created 2025, 1 contributor, 1 star | Fails for now: single-person project |

Notes on Joern:
- A single web search found no Joern-specific incident or malicious release. That does not rule one out.
- Releases are very frequent, so pin a version and a checksum.
- It needs a Java runtime and is a heavy install, which matters for run mode 2 (any folder).
- It parses Python and JavaScript, matching the first targets.
- Using Joern does not change section 6: it is scored as its own row against frozen human labels, and the stop condition in 6.6 still applies.
