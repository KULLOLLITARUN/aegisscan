# Benchmark v2 specification (Step 1: benchmark credibility)

Status: human labelling dropped (2026-12-05). The project has no independent labeller, and AI-written labels are not ground truth. What is in use:

- **Real code:** dev and held-out vulnerability/fix pairs, scored with the label-free fix-region check (`scanner/evaluation/v2_baseline.py`; held-out pairs in `docs/BENCHMARK_SOURCES.md` section 5). This gives a detection rate on known, since-fixed bugs, not precision or recall.
- **False alarms:** only on sets that ship their own answer key, such as OWASP BenchmarkPython (`benchmarks/v2/OWASP_PYTHON.md`).

Sections 2 to 5 and the label-based parts of sections 6 to 8 describe the labelled benchmark as designed. They are kept for the record and for the case where a labeller becomes available. The annotation module (5.1) is built and tested but unused. The rule "no detection changes before a labelled baseline" no longer applies: changes are judged on the fix-pair and OWASP results instead.

## 1. Why

The current benchmark (`examples/benchmark_*`, 55 files, 162 labels) is self-authored, and its newest fixtures were written alongside the rules they test. Its numbers (precision 90.3%, recall 100% in scope) show the rules work on their own fixtures. They do not show the scanner finds real vulnerabilities in real code. The only independent check (vulpy and Vulnerable-Flask-App, `docs/heldout_eval/`) gave roughly 62-68% precision, with labels written by an AI model.

Goal: a measurement that cannot be flattered by tuning, so every later change (false-positive cuts, one-hop taint, new CWEs) is judged by a number we trust.

## 2. Principles

1. **Independent sourcing.** Code comes from third-party projects, not written by us or by the model under test.
2. **Human labels.** Every label is made by a person reading the code, never from scanner output. An AI-drafted label is "unverified" and cannot count towards reported figures.
3. **Dev / held-out split.** Tuning uses the dev set only. The held-out set is scored rarely, and a result from it is never used to choose a rule change.
4. **Clean examples are first-class.** False-positive rate needs negatives. Every vulnerable sample has a clean counterpart or sits in a file region labelled clean.
5. **No single number.** Reports show TPR, FPR, precision, recall and TPR - FPR side by side, per CWE category and per language.
6. **Reproducible.** Pinned commits, pinned scanner and tool versions, recorded configuration.

## 3. Dataset layout

```
benchmarks/v2/
  MANIFEST.toml            # sources, pinned commits, licences, split assignment
  dev/<source-id>/...      # not committed if licence forbids; fetched by script
  heldout/<source-id>/...
  labels/<source-id>.json  # human labels, one file per source
  labels/SCHEMA.md
  tools/fetch.py           # clones pinned commits into benchmarks/v2/.cache
  tools/sheet.py           # builds the location pool for review (see 5.1)
  tools/score.py           # computes metrics
  annotation/              # local review data: annotation.db (SQLite, not committed) and
                           # freezes/<dataset>-<version>.json (committed, hashed)
scanner/annotation/        # the lightweight local annotation module (section 5.1)
```

Third-party code is fetched, not committed, unless its licence allows redistribution. Labels (which hold no code) are committed.

### Sources (initial target)

| Kind | Examples | Purpose |
|---|---|---|
| Deliberately vulnerable apps, not yet used | DVNA, Juice Shop (subset), WebGoat (subset), Damn Vulnerable NodeJS | Known-vulnerable positives across languages |
| Real CVE-fix commits | Pre-fix and post-fix versions of the same file from public advisories | Realistic positives plus matched clean negatives |
| Mature, well-reviewed projects | Selected modules from popular libraries | Realistic negatives, where a flag is likely a false positive |
| Existing set | `vulpy`, `Vulnerable-Flask-App` | Moved to dev only, since AegisScan has already been run on it |

Initial size target: at least 300 labelled locations in dev and 150 in held-out, with at least 40% clean-region coverage. Languages in scope: Python and JavaScript/TypeScript first (the Step 3 targets), then Java, Go, PHP and C# at a smaller scale. The per-language count is reported, and languages below 30 samples are marked "too few to judge".

The held-out set is chosen and labelled before any scanner run on it, and is not opened during development.

## 4. Label schema

One JSON file per source:

```json
{
  "source": "dvna",
  "commit": "<sha>",
  "labeller": "<name or id>",
  "labelled_at": "2026-12-01",
  "files": [
    {
      "path": "core/appHandler.js",
      "scope": "full",
      "labels": [
        {"id": "dvna-001", "lines": [12, 14], "cwe": "CWE-89", "category": "injection",
         "verdict": "vulnerable", "confidence": "certain",
         "reachable": true, "note": "string concat into raw query"}
      ]
    }
  ]
}
```

- `scope: "full"` means the file is exhaustively labelled: a finding that matches no label is a false positive. `scope: "partial"` means findings outside labelled regions are ignored (used for large files where only some regions were reviewed).
- `verdict`: `vulnerable`, `not_vulnerable` (an explicit negative for a suspicious-looking region, such as a sanitised query), or `unsure` (excluded from scoring and counted separately).
- `confidence`: `certain` or `probable`. Metrics are reported for `certain` only, with `probable` shown as a sensitivity check.
- `reachable` records whether the code path is reachable from user input. A finding in dead or test code is labelled not actionable and counted as a false positive in a separate column, not mixed with true false positives.

## 5. Labelling methodology

1. **Blinded pool.** `tools/sheet.py` builds the pool of locations to review. It is the union of scanner-flagged locations, a random sample of unflagged regions, independently identified vulnerable code and clean regions, shuffled together. Reviewers see code only: no tool name, severity, confidence, prediction or origin of the location. This is how false negatives are discovered as well as false positives.
2. **Two reviewers per location** on the held-out set when two people are available (the two-reviewer workflow). Disagreements go to an adjudicator. Record Cohen's kappa. A kappa below 0.6 means the label guide is unclear and must be fixed before scoring. When only one person is available, use the single-labeller workflow (5.1) and do not report agreement.
   Reviewers label **the code**, not the scanner: the verdict is `vulnerable`, `not_vulnerable` or `unsure`, never "true positive" or "false positive". Mapping to TP, FP, FN and TN happens afterwards, in the evaluator only.
3. **Label guide** (`labels/GUIDE.md`) defines what counts as vulnerable. Examples: a constant SQL string is not SQLi; a test fixture is not actionable; weak hash on a non-security checksum is a note, not a vulnerability.
4. **Independence of the labeller from the scanner.** The labeller does not run AegisScan or look at its output until labels are frozen.
5. **Freeze.** Labels get a version tag when frozen. Later corrections create a new version and the changelog says why. Corrections must not be made because the scanner disagrees.
6. **AI assistance** may draft candidate lists, but a person decides every label. AI-drafted labels are stored with `"labeller": "ai-draft"` and are excluded from reported figures.

### 5.1 Annotation module (local, lightweight)

A small module, `scanner/annotation/`, so reviewers never edit JSON or CSV by hand. It is separate from the scanning UI and is **not** part of the hosted or tunnel server. It runs on the reviewer's own machine, started from the CLI (`python -m scanner.annotation serve --reviewer NAME`; the other commands are `init`, `summary`, `freeze` and `new-version`), binds to `127.0.0.1` only, and stores data in a local SQLite file. It has no accounts or authentication, because it is not reachable from a network. A reviewer is identified by a name given at start-up.

**Storage: four tables.** Reviews and adjudications are append-only (no UPDATE or DELETE in application code).

| Table | Holds |
|---|---|
| `locations` | `id`, dataset, version, source id, commit, file path, line range, language, the code context shown, and an `assignment` column (which reviewer or reviewers must review it) |
| `reviews` | `id`, `location_id`, reviewer, verdict (`vulnerable` / `not_vulnerable` / `unsure`), CWE, confidence (`certain` / `probable`), `reachable`, `evidence` (free text), timestamp. A reviewer who changes their mind adds a new row, and the latest one counts; older rows stay |
| `adjudications` | `id`, `location_id`, adjudicator, final verdict, CWE, rationale, timestamp. References the reviews it resolves; never edits them |
| `freezes` | `id`, dataset, version, label file path, SHA-256, count of locations, workflow (`two-reviewer` or `single-labeller`), timestamp |

**Path blinding.** The `locations` table keeps the real source id and file path internally, because the evaluator needs them. The browser only ever receives a neutral location id (random, unrelated to source or order) and a redacted display path. Redaction drops the source and repository name, and replaces path segments that give the answer away (`vulnerable`, `vuln`, `exploit`, `test`, `tests`, `fixture`, `safe`, `clean`, `secure` and similar) with a neutral token; the file name and extension are kept so the reviewer can still see the language. Tests assert that no response contains the source id, the real path, or a banned segment.

Scanner predictions, severity, confidence and the origin of a location (flagged, sampled or independent) are **never stored in these tables and never sent to the reviewer's browser**. The mapping from location to origin lives in a separate file, `annotation/origin.json`, read only by the evaluator. A reviewer can't see it through the UI, and the UI does not load it.

**Screens, built in this order:**

1. **Blinded code-review workspace.** Syntax-highlighted code (Pygments, server-side, escaped) with a redacted path, line numbers, and 25 lines of surrounding context either side; the region to judge is highlighted. Extracting the enclosing function definition is deferred. The reviewer picks a verdict, a CWE, a confidence level and `reachable`, and writes the evidence as text. A reviewer never sees another reviewer's answer. The queue order is shuffled, so neighbouring items reveal nothing.
2. **Review comparison and adjudication.** Lists locations where two reviews disagree (verdict or CWE). It shows both decisions side by side to the adjudicator, who records a final verdict and rationale. Both original reviews stay untouched. This screen is unavailable to anyone who reviewed the same location: an original reviewer never adjudicates their own dispute. With no third person, disputed locations stay unresolved and freeze as `unsure`.
3. **Progress and agreement summary.** Counts of locations total, reviewed, pending and disputed, and per-reviewer progress. In the two-reviewer workflow it shows Cohen's kappa with paired locations and raw agreement, plus the unresolved-dispute count, and warns when the sample is too small to mean much. In the single-labeller workflow it shows no agreement figure (see below).
4. **Dataset freeze.** Writes the final labels (adjudicated where there was a dispute, otherwise the agreed review) to `freezes/<dataset>-<version>.json`, computes the SHA-256 of that file, and records it in `freezes`. A frozen version cannot be reopened (database triggers reject new reviews and adjudications for it). Corrections go through `new-version`, which copies the version, and the next freeze requires a changelog. The bundle is the evaluator's normal input plus a `freeze` header; its SHA-256 is recorded in `freezes` and in a `<name>.sha256` file beside it, and the evaluator refuses a bundle whose hash does not match or whose `.sha256` file is missing. `freeze` requires `--authored-scanner yes|no`, so the authorship disclosure cannot be left out.

**Two workflows**

| | Two-reviewer | Single-labeller |
|---|---|---|
| Reviews per location | Two independent reviewers | One |
| Disputes | Adjudicated by a **third** person. If none is available, neither original reviewer adjudicates: the location is frozen as `unsure`, excluded from the primary metrics, and the number of unresolved disputes is reported | None possible |
| Cohen's kappa | Reported (definition below) | **Not computed, not reported** |
| Freeze label | `two-reviewer` | `single-labeller` |
| Reporting | Normal, plus the unresolved-dispute count | Every report and table that uses the dataset carries "single-labeller: labels not independently verified". The baseline cannot claim inter-reviewer agreement |

**Labeller authorship.** Whenever a labeller also wrote the scanner, the freeze records `labeller_authored_scanner: true` and every report using the dataset also carries "labeller also authored the scanner". Such a dataset is a human-labelled baseline, not independently verified ground truth, and no report may describe it as such. If a second reviewer becomes available, freeze a new dataset version.

**Cohen's kappa.** Computed from each reviewer's own latest review (never an adjudication), over locations that both reviewed. Reviewers cannot see each other's answers, so a later review is only a self-correction. The three verdicts (`vulnerable`, `not_vulnerable`, `unsure`) are nominal categories. The report always shows the number of paired locations and the raw agreement alongside kappa.

The workflow is chosen when the dataset is created and recorded in the freeze. It cannot be changed afterwards without a new version. A single-labeller dataset can later be upgraded by adding a second reviewer and freezing a new version.

**Evaluator separation.** The evaluator reads the frozen label file and the scanner's findings, and the origin file for breakdowns. It does not ask reviewers whether the scanner was right.

## 6. Matching and metrics

Matching: a finding matches a label when the file matches, the lines overlap within the tolerance (default 1 line, same as today), and the finding's CWE or category is compatible. Each label matches at most one finding. Extra findings on the same label are duplicates and counted separately, as a deduplication problem rather than a precision problem.

Definitions, computed on `certain` labels:

| Metric | Definition |
|---|---|
| TP | vulnerable label matched by a finding |
| FN | vulnerable label with no matching finding |
| FP | finding matching a `not_vulnerable` label, or landing in a `full`-scope file with no label |
| TN | `not_vulnerable` label with no finding |
| TPR (recall) | TP / (TP + FN) |
| FPR | FP-locations / (FP-locations + TN) |
| Precision | TP / (TP + FP) |
| **OWASP score** | TPR - FPR |

Notes:
- FPR on clean regions needs a defined unit. We count **locations** (labelled clean regions), not lines, so a large clean file does not inflate TN.
- **Intervals for a single result:** every proportion (TPR, FPR, precision) is reported with a 95% Wilson score interval.
- **Comparing two scanner versions:** do not judge a change by whether two Wilson intervals overlap. Use a **paired bootstrap** over locations (same locations scored under both versions, resampled with replacement, 10,000 resamples, fixed seed) and report the 95% interval of the *difference* in TPR, FPR and TPR - FPR. A change counts as an improvement only when that interval excludes zero, or it is confirmed on the held-out set.
- `unsure` locations (including disputes frozen as `unsure`) are excluded from the primary metrics, and their number is printed beside them.
- Breakdowns: by CWE category, by language, by tool (Bandit, Semgrep, bundled rules, combined), and by scan completeness (all tools available vs. some missing).
- The existing calibration metrics (ECE, Brier) stay as secondary output.
- The old `examples/benchmark_*` set stays as a **regression suite** (unit-test style, "does a known rule still fire"). Its numbers are no longer quoted as quality figures.

## 7. Implementation plan

**Metrics first, annotation module second.** Order matters: the evaluator is needed whatever happens with labelling.

Part A: metrics and tooling
1. `benchmarks/v2/` layout, `MANIFEST.toml`, schema doc, label guide.
2. `scanner/evaluation/benchmark.py`: extend `Label`/`LabelManifest` for `verdict`, `scope`, `confidence`, `reachable`; add TN and location-based FPR, TPR - FPR, Wilson intervals, per-CWE and per-language breakdowns. Keep the v1 manifest loading working.
3. `tools/score.py` (wraps `BenchmarkRunner`, emits JSON and a Markdown table). The existing CLI and Markdown evaluation report stays and gains the new columns; it is not replaced by a dashboard.
4. Unit tests for the metrics using small synthetic label sets (TP/FP/FN/TN cases, duplicate findings, `unsure`, partial scope).
5. `tools/fetch.py` (pinned clone, licence check) and `tools/sheet.py` (builds the mixed, shuffled location pool and the separate `origin.json`).

Part B: annotation module (`scanner/annotation/`), built in this order, each stage tested before the next
6. **Blinded code-review workspace.** SQLite schema (four tables), local server on `127.0.0.1`, queue, review form, append-only reviews. Tests: no scanner, severity or origin field in any response; reviews can't be updated or deleted; queue order is shuffled.
7. **Review comparison and adjudication.** Dispute detection, side-by-side view, adjudication records that reference and never edit reviews. Tests: both original reviews unchanged after adjudication.
8. **Progress and agreement summary.** Counts, per-reviewer progress, unresolved disputes, Cohen's kappa (original verdicts, nominal) with paired count and raw agreement, for the two-reviewer workflow only. Tests: kappa against hand-computed examples, and no agreement figure at all in single-labeller mode.
9. **Dataset freeze.** Export, SHA-256, `freezes` record, hash check in the evaluator, new-version rule. Tests: a modified frozen file is refused; the workflow label is carried into the score report.

Part C: use it
10. Select sources, build the pool, and hand it to human reviewers. This is the slow step and needs people.
11. Run the **baseline** once on dev, record it in `benchmarks/v2/BASELINE.md` with versions, configuration and workflow label. Run held-out once and record it, without tuning from it.

Steps 1-9 are code I can build now. Step 10 needs human time. Step 11 follows once labels are frozen. No detection-rule or cross-file taint work starts before step 11.

> **Superseded (2026-12-05).** Steps 1-9 are built. Step 10 will not happen (no labeller), so step 11 was replaced by the label-free fix-region baseline (`benchmarks/v2/BASELINE.md` and later runs), and detection work is judged on it.

## 8. Acceptance criteria

Step 1 is done when:

> **Note (2026-12-05).** The criteria that need human labels (the first four, and the precision, recall and FPR parts of the report criteria) will not be met while there is no labeller. They are kept unchanged so the bar is not lowered after the fact.

- [ ] The dev set has at least 300 and the held-out set at least 150 `certain` human labels, at least 40% of them clean regions, none from `ai-draft`.
- [ ] Held-out labels were frozen before any scanner run on them, and the git history shows it.
- [ ] Held-out workflow is stated. If two-reviewer: kappa (from original verdicts, with paired count and raw agreement) is at least 0.6, or the disagreements are resolved by a third reviewer and documented, and unresolved disputes are frozen as `unsure` and counted. If single-labeller: the dataset and every report using it say "single-labeller: labels not independently verified", plus "labeller also authored the scanner" where that applies, and no agreement figure is reported.
- [ ] No original reviewer has adjudicated their own dispute.
- [ ] The browser receives only neutral location ids and redacted display paths (tested).
- [ ] Differences between scanner versions are reported with a paired-bootstrap interval, not by comparing Wilson intervals.
- [ ] The annotation module never exposes scanner predictions, severity or location origin to a reviewer (tested), and reviews and adjudications are append-only (tested).
- [ ] Frozen label files carry a SHA-256 recorded in `freezes`, and the evaluator refuses a file whose hash does not match.
- [ ] The existing CLI and Markdown evaluation report still works and shows the new metrics.
- [ ] `score.py` reproduces the same numbers on the same inputs (a re-run diff is empty), with pinned tool versions recorded.
- [ ] The report shows TPR, FPR, precision, recall and TPR - FPR separately, with confidence intervals, per CWE and per language.
- [ ] The metric code has tests covering each outcome type.
- [ ] `BASELINE.md` records the current scanner's dev and held-out results, including the bad numbers.
- [ ] README and HOW_IT_WORKS stop quoting the self-authored figures as quality claims and point to the v2 baseline.

## 9. Risks and open questions

- **Labelling effort** is the bottleneck (about 450 locations, double-labelled for held-out). Who labels? Without a second human, held-out reliability is weaker and must be reported as single-labeller. If the person labelling also wrote the scanner, say so in the baseline. *Resolved 2026-12-05: nobody labels; see the status note at the top.*
- **Annotation module scope creep.** It is deliberately local, unauthenticated and four tables. Multi-user hosting, accounts, a results dashboard and analytics are out of scope for Step 1. Hosting it would need real authentication first.
- **Blinding leaks.** File paths and repository names can reveal origin (for example `vulnerable/` or `tests/`). Handled by the path-blinding rule in 5.1. Code content can still leak (comments such as "vulnerable on purpose"); the label guide says to note it, and the location's `leak` flag is recorded.
- **Licences.** Some vulnerable apps cannot be redistributed. Fetch-on-demand avoids committing code but needs network access in CI, so the benchmark would be a manual or nightly job, not a PR gate.
- **Selection bias.** Deliberately vulnerable apps are easier than real code. Including CVE-fix pairs and mature-project modules is the mitigation, but the mix has to be chosen up front and recorded.
- **Tool drift.** Semgrep registry rules change over time. Pin the ruleset version, or snapshot the rules used in each baseline.
- **Overfitting to dev.** Mitigated by the held-out rule above. If held-out is used more than a few times, it becomes a dev set, so count the uses in `BASELINE.md`.
