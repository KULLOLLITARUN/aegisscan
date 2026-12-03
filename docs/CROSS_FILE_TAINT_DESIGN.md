# Cross-file taint tracking: design draft

Status: draft for review. Nothing here is implemented. No detection rule is changed by this document.

## 1. Why this, and what the evidence does and does not say

- The v2 static baseline (BASELINE.md) found fix regions for 3 of 28 pairs with Semgrep, 1 of 5 Python pairs with Bandit, 0 with Gitleaks (4 of 28 combined). That is a detection rate on 28 known bugs, not recall.
- Semgrep Community Edition taint mode is single-function only; cross-file taint is in the proprietary Pro engine. CodeQL's licence does not fit a shipped scanner. SonarQube's free edition has no taint analysis and its analyzers are source-available, not open source (licence checks done in this session).
- **What the evidence does not show:** that cross-file flow is why the 25 other pairs were missed. 25 of the 28 pair checkouts list a single file (3 list two), because they were fetched sparsely: only the files the fix touched. A cross-file flow cannot even be expressed in that data. So today we have a *plausible* gap, not a measured one. The first step is therefore measurement, not a tracker.

## 2. Step 0: find out whether cross-file is the problem (before writing a tracker)

1. Pick about 8 pairs spread over Python, JavaScript/TypeScript, Go, Java and PHP, chosen by a rule fixed before looking at any tool result (for example the first two of each language in manifest order).
2. Fetch those repos in full at the pinned vulnerable commit and the fixed commit.
3. For each, a person reads the advisory and fix and records one fact: does the vulnerable flow (source to sink) cross a file boundary? Answer yes, no, or unsure. This is a label, so a human makes it, not an AI.
4. Re-scan the full checkouts with the existing tools and record whether any tool now hits the fix region.

Decision rule, written down now: if fewer than about a third of the sampled flows cross files, stop. Cross-file taint is then not the main gap and the effort goes elsewhere (for example rule coverage, language support). If it is a third or more, continue to section 3.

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
5. **Evidence.** Each finding carries the path (file:line for every hop) so a reviewer can check it. That is also what makes it reviewable for labelling.

## 5. Integration

- A new tool name, `aegis-taint`, set as `rule_source`. It is scored as its own row beside Bandit, Semgrep and Gitleaks, and only afterwards inside `combined`.
- It runs in static mode with no LLM and no network, so the scan stays deterministic. Determinism is tested by running it repeatedly on the same checkout and requiring identical output. Semgrep's own variation (85, 89 and 93 findings on one folder) shows why this must be asserted.
- Deduplication with Semgrep findings uses the existing correlator. A cross-file finding that Semgrep also reports on the same sink counts once.

## 6. How it is evaluated (rules fixed in advance)

1. **Correctness tests use hand-written fixtures only.** Small synthetic repos, each with one flow that should be found and one that should not (a sanitizer, an unresolved call). They check the code does what the design says. They are not benchmark results and are never reported as detection quality.
2. **Quality is measured only on frozen human labels.** That means the 360-location dev pool once a person has labelled it, plus the full-repo pair checkouts from section 2 once their locations are labelled. Per-tool precision, recall and FPR come from the existing per-tool scorer.
3. **Held-out set:** choose and label first, scan once, report whatever comes out. No rule or depth limit is tuned against it.
4. **Compare, don't tune.** Report `aegis-taint` against the baseline with the paired bootstrap already in the scorer. Run the depth limit as a stated ablation (1, 2, 4, 6) and publish all of it. Do not pick the depth that gives the best number.
5. **Never counted as failures of the tool:** unsupported languages, scans that failed or timed out, findings nobody has reviewed.
6. **Pre-registered stop condition:** if precision on the labelled set is below Semgrep's own, or recall on cross-file flows does not beat the baseline by more than the bootstrap interval, the tracker is reported as not helpful and is not enabled by default.

## 7. Risks

- **False positives from over-eager sources.** Mitigation: a short, reviewed source list, and unknown means stop.
- **Time and memory on big repos.** Mitigation: per-file size cap, depth cap and a wall-clock budget. A scan that exceeds it is reported incomplete, never as clean.
- **Self-authored labels.** The author of the scanner is also the labeller. The scorer already records that; the report keeps the disclosure.
- **Scope creep into a full static analyser.** Mitigation: the four classes and two languages above, nothing else, until section 6 passes.

## 8. Phases and stop points

| Phase | Output | Stop if |
|---|---|---|
| 0 | Full-repo fetch of about 8 pairs and a human yes/no on cross-file | under a third cross files |
| 1 | Index plus summaries for Python, with fixture tests | fixtures show the design cannot express the flows |
| 2 | Python end-to-end, `aegis-taint` row, determinism test | not deterministic |
| 3 | Evaluation on frozen labels (section 6) | stop condition in 6.6 |
| 4 | JavaScript/TypeScript, same checks | as phase 3 |

## 9. Decisions (2026-12-03)

Settled:
1. **Threshold:** one third, fixed now before any result. With only about 8 pairs a result of 2 or 3 crossings is close to a coin flip, so the report states the count and does not over-read it.
2. **Languages:** Python and JavaScript/TypeScript first.
3. **Full-repo fetch** of about 8 pairs: accepted (read-only clones).

Still open, and only the owner can settle it:
4. **Who records the cross-file yes/no in step 0.** It must be a person, ideally not only the scanner's author. Step 0 does not start until this is named.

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
