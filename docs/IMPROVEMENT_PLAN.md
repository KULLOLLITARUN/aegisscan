# Improvement plan: everything except the LLM layer (draft for approval)

Drafted 2026-12-12 on `regex-hoist-and-fingerprint-ignore`, after the self-scan and a web read of current open-source
tools and practice. Nothing in the "Planned" lists is built yet. Status of finished work is in the first table.

## Rules this plan keeps

- No LLM work here. The static core and its outputs only.
- Open source only, and only after the vetting record in `docs/` passes (same format as `OPENGREP_VETTING.md`).
  Trivy and KICS stay excluded.
- No Docker, no Render. No step needs a person to label data by hand.
- A new tool never changes scoring or hides a finding without a reason shown to the user.
- Anything that sends data off the machine (package names, code, credentials) is switched off by `--privacy strict`
  and is named in the README, as OSV-Scanner already is.

## What research found (short)

- Scanners get ignored because of noise, not because they miss bugs. Reasons on suppressions, fixing the rule instead
  of dismissing the finding, and ranking by reachability are the practices that keep trust.
- Opengrep's open-source taint stops at one file; Semgrep Community has no cross-file taint either. AegisScan's own
  `aegis-taint` is a real difference and should be stated in the README.
- Gaps in coverage that open tools fill: malicious (not just vulnerable) packages, GitHub Actions workflows,
  standard SBOM and VEX output.
- Caveat: most sources were vendor blogs. Rule counts and release dates conflicted in places; each is re-checked
  during that tool's vetting, not taken from this plan.

## Done so far (merged unless noted)

| Item | State |
|---|---|
| Batch queries in `annotation/store.py` `new_version` | merged (#23) |
| `# nosec B608` on the two fixed-table SQL statements | merged (#23) |
| Drop Bandit B404 import-only notes | merged (#24) |
| Reword comments that named Render | merged (#25) |
| `nosec` on three Bandit false positives | pushed on `false-positive-nosec`, PR not opened |
| Three regex patterns compiled once | pushed on `regex-hoist-and-fingerprint-ignore` |
| `fingerprint` on every finding, `[[suppress]]` in `.aegisscan.toml` | pushed on `regex-hoist-and-fingerprint-ignore` |

## Phase 0: housekeeping (no new code)

| # | Task | Done when |
|---|---|---|
| 0.1 | Open and merge the two pending PRs | `main` has both; local branches deleted |
| 0.2 | Remove Render leftovers: tracked `render.yaml`; reword docs that name Render. `Plans/` is gitignored, so `Plans/RENDER_DEPLOY_CHECKLIST.md` is a local file only. The `RENDER_EXTERNAL_HOSTNAME` handling in `server/hosted.py` is kept for now (tested; removing it is a behaviour change, owner's call) | no tracked file offers Render as a target |
| 0.3 | Decide the uncommitted `benchmarks/v2/tools/llm_pairs.py` edit: commit or discard | `git status` clean |
| 0.4 | Check `build/lib/`, `__pycache__`, `*.egg-info` are untracked and ignored | `git ls-files` lists none |

## Phase 1: own code, no new dependency (do first)

| # | Task | How | Test | Done when |
|---|---|---|---|---|
| 1.1 | Stale and expiring suppressions | `[[suppress]]` gets optional `review_by = "YYYY-MM-DD"`; past it, the entry stops hiding the finding and the run says so. Warn when an entry matches no finding in the scan | config parse, expired entry, unmatched entry | a stale entry cannot hide a finding silently |
| 1.2 | Fingerprint in SARIF | put the fingerprint in `partialFingerprints` of each SARIF result | SARIF output carries it, same across two scans | code-hosting tools can dedupe by it |
| 1.3 | Fingerprint on screen | show it in the HTML report and the dashboard finding details with a copy button and the ready `[[suppress]]` snippet | UI test for the snippet text | a user copies a working snippet in one click |
| 1.4 | New versus fixed between scans | compare fingerprint sets of two results (history DB already stores scans); report new, fixed, unchanged | two-scan unit test | `--compare` style output and a dashboard badge, no change to scores |
| 1.5 | Dependency reachability | for OSV findings, check whether the package is imported anywhere in the scan target; mark `reachable: false` and rank lower, never hide | package imported / not imported / dynamic import cases | unreachable findings sort last and say why; wording says "no import found", not "safe" |
| 1.6 | README: state what `aegis-taint` covers that Opengrep and Semgrep Community do not | doc edit, checked against `docs/CROSS_FILE_TAINT_DESIGN.md` | n/a | claim is limited to what the design doc proves |

Order inside the phase: 1.1, 1.2, 1.3 (all build on fingerprints), then 1.4, then 1.5, then 1.6.

## Phase 2: new tools, each behind a vetting record

For each: write `docs/<TOOL>_VETTING.md` first (licence, maintainers, advisories, what it sends off the machine, pinned
version, what is not checked). If it fails, stop; nothing is added.

| # | Tool | Adds | Runner behaviour | Risks to check |
|---|---|---|---|---|
| 2.1 | **GuardDog** (Datadog) | malicious PyPI/npm packages, not just vulnerable ones | runs on dependencies named in lockfiles; findings category `dependencies`, source `guarddog`; off in `--privacy strict`; skipped, never fatal, when missing | it downloads packages; rule false-positive rate on this repo; Semgrep dependency |
| 2.2 | **zizmor** | GitHub Actions workflow problems: injection, broad permissions, unpinned actions | runs only when `.github/workflows/` exists; config files only, so allowed in strict mode except its optional network checks (off) | its network audits; scope is GitHub Actions only |

Both get: a runner in `scanner/static_analysis/`, tests with a fake tool report (as `test_audit_notes.py` does for Bandit),
a README row, and a self-scan to count new noise before merging. A tool that adds more noise than signal on this
repository is not merged.

## Phase 3: standard exports

| # | Task | Notes |
|---|---|---|
| 3.1 | CycloneDX SBOM export (`cyclonedx-bom` or Syft; vet one) | read-only listing of components, no network if possible |
| 3.2 | OpenVEX file written from `[[suppress]]` reasons and the 1.5 reachability result | only states what AegisScan actually determined; reason text comes from the user's own entries |
| 3.3 | One source reported a Syft bug in exploitability handling: do not rely on Syft's own VEX output | decision recorded in the vetting note |

## Phase 4: later or optional

- Ruff `S` rules as a faster Bandit supplement. Speed gain only, same coverage. Low priority.
- `ty` reachability, if and when Astral ships it. Re-check then.
- Live secret verification (TruffleHog, Kingfisher, Betterleaks). Sends the found credential to a third party, so only as
  an explicit opt-in flag, never in strict mode. TruffleHog is AGPL. Not planned unless asked for.

## Considered and rejected

| Item | Why |
|---|---|
| Checkov and other IaC scanners | little infrastructure code here; Trivy and KICS are excluded |
| Switching to Opengrep | already vetted; no cross-file taint, so no gain over `aegis-taint` |
| Joern | JVM and Scala, its own query language; overlaps `aegis-taint` |
| Docker or Render based features | ruled out by the owner |

## Order of work

1. Phase 0 (one sitting).
2. Phase 1: 1.1 to 1.3, then 1.4, 1.5, 1.6. One branch and one PR per item, tests first.
3. Phase 2: 2.1 then 2.2, each: vetting note, runner, tests, self-scan, README.
4. Phase 3 after 1.5 and 2.x, since VEX uses the reachability result.
5. Phase 4 only on request.

Every PR: the full suite passes on the branch (about 9 minutes), and the self-scan result is quoted in the description.

## Decisions (made 2026-12-12, the owner accepted the plan's suggestions)

1. `review_by` on a suppression is optional. An entry with no date, or one older than a year, gets a warning in the
   scan output, never an error.
2. Unreachable dependency findings stay in the main list, ranked lower, with the reason shown ("no import found").
   They are not hidden and not moved into a collapsed group.
3. GuardDog runs in standard mode and is off only in `--privacy strict` (it downloads packages, the same kind of
   outbound request OSV-Scanner already makes). The README names it next to OSV-Scanner.
4. Vet `cyclonedx-bom` first for the SBOM export: small and Python-only. Syft is revisited only if other ecosystems
   are needed.

## Sources

Web read on 2026-12-12: Sourcegraph and Aikido SAST roundups, Opengrep and Semgrep comparison pages, GuardDog and
zizmor project pages, Datadog GuardDog 3.0 notes, Anchore Syft/Grype docs, `cyclonedx-bom` and `sbom-sentinel` on PyPI,
a QCRI note on a Syft exploitability bug, secret-scanner roundups, the SastBench paper (arXiv 2601.02941), and
suppression-practice posts (HackerNoon, DEV). Reddit could not be read through the search tool and no Hacker News
thread surfaced, so community opinion is thin. Dates and rule counts need re-checking at vetting time.
