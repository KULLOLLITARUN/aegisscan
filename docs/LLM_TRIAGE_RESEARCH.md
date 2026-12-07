# LLM triage: research notes

Status: notes from a web search on 2026-12-03. Nothing here is implemented. No detection rule or triage prompt is changed by this document. Most figures come from vendors or from single papers with their own setups, so they are not comparable with each other or with AegisScan.

## 1. What exists in AegisScan today

[scanner/llm/triage.py](../scanner/llm/triage.py) gives each static finding an advisory label (`likely_real`, `likely_false_positive`, `unsure`) with a one-sentence reason. The model sees the finding's tool message and a window of 12 lines above and below the flagged lines (the span is capped at 20 lines). The label never hides a finding, lowers a severity or changes a score. Code is redacted first, and triage is capped at 20 requests per scan. Static mode never calls it.

## 2. How other tools work

All of these keep a deterministic scanner as the detector and use the LLM for triage, context or fixes. They differ in how much context reaches the model.

| Tool | Detection | What the model sees |
|---|---|---|
| GitHub Copilot Autofix | CodeQL finds the bug and traces the flow | CodeQL's sources, flow steps, sanitizers and sinks, then writes a fix |
| Semgrep Assistant | Semgrep engine | The code around a finding plus the team's past triage and saved "memories" (for example "data from this internal service is trusted") |
| Snyk DeepCode AI | Symbolic analysis plus a trained model | Single-file and cross-file data flow. The first scan uploads code to Snyk's cloud |
| Endor Labs AI SAST | A call-graph and data-flow model of the app | The semantic model, not the whole codebase |
| Open source (Cisco ai-deep-sast, Visa VVAH, sast-triage, VulnHunterX) | Semgrep or CodeQL | Mostly the code near each finding. sast-triage only blocks on a verdict that cites file:line evidence |

Semgrep's own comparison says no reference open-source harness has emerged yet.

Gap between AegisScan and the leaders: they feed the model the **flow path** from an analysis engine. AegisScan sends a block of lines, so a source that sits far above the sink, or in another function, is invisible to the model. That is the case the cross-file design addresses ([CROSS_FILE_TAINT_DESIGN.md](CROSS_FILE_TAINT_DESIGN.md)).

Ideas worth borrowing, if measurement ever supports them: per-project memories, a data-flow slice instead of a line window, and verdicts that must cite file:line.

## 3. What the evidence says about accuracy

- Vendor and paper figures are high but self-reported. Semgrep reports 95% user agreement with its auto-triage, yet an earlier write-up gave agreement on false positives of only 25% to 41%. The pattern is that models confirm real bugs more reliably than they clear false alarms.
- Papers on SAST alert filtering report large false-positive cuts on their own benchmarks (for example an arXiv study from Jan 2026). Results vary by model and weakness class, and crypto and policy weaknesses are the hardest.
- Studies on realistic vulnerable and benign code pairs (PrimeVul) find code models do poorly, and one study found an LLM did not statistically beat a simple code-metrics classifier.
- Conclusion for the product: keep triage advisory and never let it hide a finding.

## 4. SastBench (arXiv 2601.02941, Rival Labs, Jan 2026)

Read in full on 2026-12-03 (the figures are images and could not be read).

- **Task:** given Semgrep findings grouped by CWE for one commit, plus repo access, an agent says true or false positive. Scored by MCC.
- **Data:** 2,737 samples, 299 true positives (about 8 to 1 imbalance), 38 languages, 139 CWEs.
- **Labels:** positives are CVE-fix lines mined from NVD (CVEs after Feb 2025, to limit training-data leakage). Negatives are Semgrep findings on the pre-fix commit that do not share a CWE with a CVE in that commit. **No human reviewed the labels.** The authors call heuristic labelling "an inherent limitation".
- **Results:** best MCC was 0.148 (Gemini 2.5 Pro, improved ReAct agent), precision at most 0.169. Claude Sonnet 4.5 reached MCC 0.110 with recall 0.722. Several models scored near zero or negative. A no-tools baseline was "almost on par" with a simple agent. One run per setup, so small gaps are not significant.
- **Problems found in the paper:** its AUC column reads 3.56 to 4.87, which is impossible and is not flagged. The authors are from a company in this market. The text says code and data are open-sourced but gives no link or licence, and availability is unconfirmed.
- **Verdict:** it cannot replace human labels. Its negatives are unverified, it uses one deliberately simple Semgrep config, it has no Bandit data, and Python and JavaScript results were not readable. It could be used only as a clearly marked external reference once its data is confirmed available and its licence is read.
- **Where the data is (found 2026-12-03):** [RivalSecurity/sastbench](https://github.com/RivalSecurity/sastbench) on GitHub, Apache-2.0, created 2026-04-30, last pushed 2026-05-03, about 4 MB, 20 stars. Its README links the paper and cites Feiglin and Dar. The paper gives no link, so the repo was found through a GitHub search. It holds the dataset (`data/sastbench-v0.1-original.json`, 7.6 MB), a dataset builder (`dataset_generation/`, from NVD and PyDriller) and the evaluation code. The evaluator runs agents as Docker services, and this project does not use Docker.
- **Not checked:** the dataset file's own terms (the samples are code from third-party projects, so their licences vary), which dataset version the paper's results use (the README names a `jan2024-jun2024` file, the repo holds an `original` file, and the paper says CVEs after Feb 2025), and the repo's code. Nothing was downloaded or run. It needs the usual vetting before it is run.
- **What transfers:** the true/false-positive framing, MCC as a metric when real bugs are rare, and mining post-cutoff CVE fixes. AegisScan's 28 advisory pairs already follow the same idea.

## 5. Rules for any future change to triage

1. **Advisory only.** A verdict never removes a finding or changes a score.
2. **Measured on frozen human labels, or not claimed.** Until labels exist, any change is a spot-check and is reported that way. The two numbers that matter are how often a real bug is called a false positive (the dangerous error) and how often a noisy alert is kept.
3. **Compare, do not tune.** Report old and new verdicts on the same findings, and publish both.
4. **Data flow, not file size, is the limit.** A flow-path slice needs an analysis engine behind it. Joern passed vetting as a candidate (section 10 of the cross-file design).
5. **Privacy is unchanged.** Redaction applies to any slice, and only Groq is used.

## 6. Open

- Whether to build the data-flow slice behind an off-by-default flag before labels exist (a spot-check only), or wait.
- Whether to use SastBench at all, given its unverified labels and Docker-based harness. At most it would be a rough external check, clearly marked as such, and never a substitute for human labels.
