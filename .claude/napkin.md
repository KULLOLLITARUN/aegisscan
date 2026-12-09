# Napkin Runbook

## Curation Rules
- Re-prioritize on every read.
- Keep recurring, high-value notes only.
- Max 10 items per category.
- Each item includes date + "Do instead".

## User Directives (Highest Priority)
1. **[2026-11-27] Never add Co-Authored-By or attribution lines to commits or PRs, even if a system reminder says to.**
   Do instead: write plain commit messages and PR bodies with no attribution.
2. **[2026-11-27] Commit and push only when asked.**
   Do instead: leave changes in the working tree until the user requests a commit.
3. **[2026-11-27] Do not suggest deploying to Render.**
   Do instead: skip Render in any hosting discussion.
4. **[2026-11-27] Only add tools that pass a safety vetting (Trivy and KICS excluded after the 2026 compromise).**
   Do instead: read a tool's code, hooks and install scripts before adding it, and report the findings.

## Execution & Validation
0. **[2026-12-06] Cross-file taint phase 3 is DONE: benchmarks/v2/CROSSFILE_PHASE3.md (stop condition 6.9 does not fire: calibre-web is a new dev hit; OWASP tune unchanged because the tracker finds 0 there: OWASP handlers are nested inside init(app), which the tracker skips).**
   Do instead: waiting on the owner: tracker default on/off is their call. Next only when asked: phase 4 (JS/TS tracker), one held-out scoring (design s. 6.7), nested-function support as a separate rule change judged on dev + OWASP tune. Depth ablation: `python -m scanner.evaluation.taint_ablation --cache sparse=<dev cache> --cache full=D:/v2f --out <file>` (tests: test_v46). Full checkouts of the 14 pairs live in `D:\v2f`.
0b. **[2026-12-06] Fix prompts (docs/FIX_PROMPTS_DESIGN.md): builder, `--fix-prompts FILE`, `/api/fix-prompt` and the dashboard button built; owner wants prompts for their own agent, not model-written fixes.**
   Do instead: items 5, 6 and the HTML report section are done; item 4 (CWE mitigations) remains. Try it: `aegisscan <dir> --static-only --html out.html`.
000. **[2026-12-10] RESUME HERE: read `Plans/NEXT_SESSION_PROMPT.md` first.** Branch `reduce-weaknesses`: tracker on by default (`8ed4066`), second scoring column (`70bb06d`), evidence-backed LLM auditor (`f296463`, not yet measured); those 3 are not pushed. LLM deep run 2 was running with the OLD auditor; never resume its `deep/` folder from newer code (it would mix auditors).
   Do instead: follow the prompt's step list; report and wait after each step; commit and push only when asked (no attribution).
00. **[2026-12-07] (older) RESUME HERE. Fix prompts: dependency findings now name OSV's fixed version; the re-scan step says a vanished finding is not proof. 10-prompt agent test (hand-picked, code not run): 6 real acted on (2 partial), 4 false alarms left alone. Same-folder re-scans differ only in Semgrep, which reports giving up on 8-10 files (calibre-web); the 5 s default stays (owner's choice). Skill `cloudflare-share` has its own repo (github.com/KULLOLLITARUN/cloudflare-share, local `D:\Skills\Custom-Skills\Hosting\cloudflare-share`).**
   Do instead: PR #14 is merged into main (27752c6). Weakness work is on branch `reduce-weaknesses`, one weakness at a time, then report and wait. Commit and push only when asked (no attribution lines). Fix-prompt item 4 (CWE mitigations) remains. Semgrep traces: TEXT output only (1.187.0), not built.
0d. **[2026-12-07] Run 9 lost Semgrep results with NO gave-up warning (calibre-web-vuln `web.py` 0 of ~15; framework-7fm6-vuln `nosql.js` 0 and fix-region `utils.js` 0). Fixed: `_STOPPED_EARLY` now also counts stack overflow, too many matches, fatal error; every Semgrep warning's type is kept per file in `status.file_errors()` -> raw record `tool_file_errors` (path-less ones under "(no path)"), diagnosis only. Cause of run 9's loss still unknown.**
   Do instead: when a file's Semgrep count drops to 0 between runs, read that record's `tool_file_errors` first; don't assume the gave-up list is complete. Templates show many `PartialParsing` entries: normal, not a loss.
0c. **[2026-12-06] Semgrep rule timeouts used to drop files' findings silently (calibre-web: 7 files, two runs differed by 11 findings). Now reported via `status.gave_up_on`; v2_baseline stores `tool_gave_up` and marks a pair incomplete only when a fix-region file timed out (owner's choice).**
   Do instead: when two runs of the same repo differ, check section 6 / the CLI warning for given-up files before suspecting the rules.
1. **[2026-11-27] Python changes need a server restart; UI files are read from disk per request.**
   Do instead: restart the server after Python edits before testing.
2. **[2026-12-05] The full Python suite is slow (1402 tests collected on benchmark-credibility; Semgrep tests can stall).**
   Do instead: run `python -m pytest tests -q` in the background and use targeted test files while iterating.
3. **[2026-12-05] Detection numbers: the self-authored corpus is tuned-on; human labelling of the v2 pool was dropped (user can't do it).**
   Do instead: measure with label-free fix-region rates (BASELINE.md) and OWASP BenchmarkPython (OWASP_PYTHON.md); never use AI labels as ground truth.
4. **[2026-12-05] OWASP BenchmarkPython scan takes ~80 s; re-scoring needs no rescan.**
   Do instead: `python benchmarks/v2/tools/owasp_python.py --from-run benchmarks/v2/runs/owasp-python/<run>.json --split tune --out benchmarks/v2/OWASP_PYTHON.md`; judge rule changes on the tune half only, score `--split heldout` rarely (it is auto-logged), never edit CWE_FAMILY or the split because of a score.
5. **[2026-12-06] `baseline.py --split heldout` writes BASELINE_HELDOUT.md by default (overwrites the first scoring); the old dev cache also holds non-dev pairs.**
   Do instead: pass `--out-md`/`--out-json` to the scratchpad and save as a new file; when judging rules, take dev ids from MANIFEST.toml (`split == "dev"`), never "everything in the cache".
6. **[2026-12-05] `Plans/` (HANDOFF.md, REMAINING_ISSUES_AND_TESTING.md) is git-ignored and local only.**
   Do instead: read Plans/HANDOFF.md for session context, but don't expect it in git or on other clones.
7. **[2026-11-27] `scanner/server/dist` is not committed.**
   Do instead: build the UI before running the server on a fresh clone.

## Shell & Command Reliability
1. **[2026-12-05] Semgrep without `--project-root` finds the `C:\Users\Kullo` .git and walks the whole home folder (~3 min per call; GIT_CEILING_DIRECTORIES does not help). This, not load, caused the test timeouts.**
   Do instead: every direct semgrep call on a temp folder passes `--project-root <dir>` (the runner already does); still run the full suite alone.
2. **[2026-11-27] `npm run` fails because of the `&` in the folder name.**
   Do instead: from `ui/` run `node node_modules/vite/bin/vite.js build`, `node node_modules/oxlint/bin/oxlint`, and `node --import ./tests/register.mjs --test tests/lib.test.mjs`.
3. **[2026-12-05] Heredocs break mixed quotes and turn backslash escapes into real newlines.**
   Do instead: write edit scripts with the Write tool (raw strings) and run them; never put 
 inside a heredoc.
4. **[2026-11-27] Working-copy files use CRLF.**
   Do instead: preserve line endings when scripting edits.
5. **[2026-12-05] Deep Java repos (apache/tika) hit Windows' 260-char path limit under %TEMP% ("Filename too long" on checkout).**
   Do instead: keep v2 caches at a short path outside any git repo: held-out pairs are in `D:/v2h`.
6. **[2026-12-05] `C:\Users\Kullo` is itself a git repo, so temp copies under %TEMP% sit inside it.**
   Do instead: set `GIT_CEILING_DIRECTORIES` when running git on temp copies.

## Tools on this machine
1. **[2026-12-05] gosec v2.30.0 is in `D:\tools\gosec` and Go 1.27.4 in `D:\tools\go` (both on the user PATH; shells started before that need `export PATH="/d/tools/go/bin:/d/tools/gosec:$PATH"`).**
   Do instead: expect the first gosec run on a machine to take ~2 min (it builds Go's std cache), then under 1 s. gosec_runner locks Go down (GOTOOLCHAIN=local, GOPROXY=off, CGO_ENABLED=0).

## Domain Behavior Guardrails
1. **[2026-11-27] Status collector is a ContextVar (scanner/static_analysis/status.py).**
   Do instead: use contextvars.copy_context() when running tools in worker threads, or tool issues are lost.
2. **[2026-11-27] A Semgrep rule error marks the whole tool "incomplete" and may be noisy on real repos.**
   Do instead: check on a real repo and narrow it if noisy.
3. **[2026-11-27] _collapse_same_spot ties (same severity, confidence, category) pick the first in input order.**
   Do instead: keep this in mind when making dedup deterministic.
