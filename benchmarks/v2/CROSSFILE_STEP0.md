# Cross-file taint, step 0: is cross-file flow the gap? (label-free)

Recorded 2026-12-06 on `benchmark-credibility`, after the plan was fixed in `docs/CROSS_FILE_TAINT_DESIGN.md`
(commit `82e7370`) and before any fetch or scan for this work. Nothing here is a human label.

## 1. Sample

The 14 dev pairs whose first listed file is Python, JavaScript or TypeScript, fetched in full (depth 1, no
sparse checkout) at the pinned vulnerable and fixed commits into `D:\v2f` with
`python benchmarks/v2/tools/fetch.py --cache D:/v2f --full --only <ids>`. All 28 checkouts were checked to be
at their pinned commit, not sparse, and to contain their listed files.

## 2. The "called from another file" proxy

Code: `scanner/evaluation/crossfile_proxy.py` (fixture tests: `tests/test_v43_crossfile_proxy.py`).
Raw output: `benchmarks/v2/crossfile_step0_proxy.json`. Command:
`python -m scanner.evaluation.crossfile_proxy --cache D:/v2f --only <pairs> --out-json <file>`.

Definition (from the design, section 2): for each changed region of each listed vulnerable file, find the
innermost named function; the region is *yes* when another non-test source file imports the defining module
and mentions the function's name (for a method, its own or its class's name). A pair is *yes* if any region is.

Choices made while writing the script, not spelled out in the design: an anonymous function takes the name of
the nearest named function around it; JS/TS imports resolve through relative paths and the nearest
tsconfig/jsconfig `paths`, not bare package names; dynamic `import()` does not count.

### Result: 9 of 14 pairs are yes (first run: 8, see below). Threshold (fixed in advance): 5. Decision: continue to phase 1.

**Bug found and fixed after the first run.** The first run reported 8 of 14. Reading the evidence showed that agentscope's only change, a pure insertion, is anchored on a blank line (the design anchors an insertion on the line before it), and the script skipped blank lines, so it never looked at the function around it. The design does not say to skip blank lines, so this was a bug, not a rule: blank lines are now looked up too (regression test added). That changed one region in all 14 pairs (agentscope, now yes) and nothing else. Both counts are above the threshold, so the decision is the same either way.

| Pair | Language | Proxy | Evidence (first caller) | Reading of the evidence (description, not a label) |
|---|---|:--:|---|---|
| basic-ftp-5rq4 | TypeScript | yes | `Client._downloadFromWorkingDir` <- `src/index.ts:4` | **Weak.** `index.ts` only re-exports `Client` (`export * from "./Client"`); the changed method is private and has no caller in another file. |
| node-dns-sync-wh69 | JavaScript | no | | Only `index.js` loads it (`module.exports = require('./lib/dns-sync')`), a re-export that never names `resolve`; the callers are other packages. |
| agentscope-c4cc | Python | yes | `_delete_workflow` <- `src/agentscope/studio/_app_online.py:34` | **Real call, no data crosses.** `_app_online.py` imports `_delete_workflow` and calls it (line 343), but the function reads `request.json` itself, so the tainted value starts inside it. (First run: no, because of the blank-line bug.) |
| osm-static-maps-pxcf | JavaScript | no | | All changes are module-level code in `server.js`. |
| suricata-update-7c4h | Python | yes | `init` <- `suricata/update/main.py:1073` | Real call: `config.init(args)`; also `sources.get_enabled_sources()` and `sources.Index(...)` from `main.py`. |
| kestra-34pm | TypeScript | yes | `linkTag` <- `ui/src/utils/markdownDeps.ts:11` | Real import of `linkTag` from `./markdown_plugins/link`. |
| openclaw-f6pf | TypeScript | yes | `splitMediaFromOutput` <- 3 files | Real calls, e.g. `splitMediaFromOutput(raw)` in `reply-directives.ts:20`. |
| logkitty-v8v8 | TypeScript | yes | `getApplicationPid` <- `src/android/AndroidFilter.ts:2` | Real call: `getApplicationPid(applicationId, adbPath)` at line 30. |
| piccolo-admin-pmww | Python | no | | The change is in `AdminRouter.__init__`. Other files import `create_admin` and `FormConfig` from `endpoints.py` but never name `AdminRouter`; it is built inside `create_admin` in the same file (line 1228), and the proxy does not follow calls. |
| calibre-web-h65g | Python | yes | `save_cover_from_url` <- `cps/editbooks.py:808` | Real call that carries request data: `helper.save_cover_from_url(to_save["cover_url"], book.path)`. |
| html2pdf-js-w8x4 | JavaScript | yes | `createElement` <- `src/plugin/pagebreaks.js`, `src/worker.js` | Real calls, e.g. `createElement('div', {innerHTML: src})` in `worker.js:71`. |
| powerline-gitstatus-w67g | Python | no | | The changed method is only called inside its own file. |
| cyberchef-h4hv | JavaScript | no | | No other file under `src/` names `ShowBase64Offsets`; operations are reached through a registry, not a direct import. |
| framework-7fm6 | JavaScript | yes | `set`, `get` <- `internal.js`, `nosql.js`, `flow.js` | **Coincidental.** Those files do load `./utils`, but the matched lines are unrelated code (`set extension(val)`, `TP.set = ...`, `get user()`, the string `'get'`). The names are too common for the proxy. |

**Reading:** 7 of the 9 yes pairs rest on real calls from another file; basic-ftp (re-export only) and
framework (common names) do not. Without those two the count is 7 of 14, still above the threshold, so the
decision does not depend on them. Apart from the blank-line bug fix above, the proxy was not changed after
seeing results; in particular the name matching that made framework a yes was left as designed.

**What this does not show:** that a tainted value crosses the file boundary. It shows the changed code is
called from another file. Two pairs were traced as far as the value: in calibre-web it does cross (a form
field is passed into the vulnerable helper); in agentscope it does not (the called function reads the request
itself). The others were not traced. The proxy also under-counts (registries, re-exports, framework routing).

## 3. Existing tools on full checkouts

The unchanged baseline (no rule change) on the 28 full checkouts, run alone:
`python benchmarks/v2/tools/baseline.py --cache D:/v2f --only <ids> --run-dir benchmarks/v2/runs/full1`.
Generated report: `benchmarks/v2/BASELINE_STEP0_FULL.md`. Openclaw (7,892 code files) hit Semgrep's default
300 s limit on both sides; only those two checkouts were rescanned with `AEGISSCAN_SEMGREP_TIMEOUT_S=1200`
(645 s and 623 s, no timeout). Every other checkout used the default limit.

### Result: full checkouts change nothing

| Same 14 pairs | Sparse (run 7, `BASELINE_RUN7.md`) | Full checkouts |
|---|---:|---:|
| combined | 4 of 14 | 4 of 14 |
| combined without audit notes | 3 of 14 | 3 of 14 |

The same four pairs are hit in both, with the same per-tool marks: basic-ftp-5rq4 (Semgrep), suricata-update-7c4h
(Bandit, audit note), logkitty-v8v8 and html2pdf-js-w8x4 (Semgrep, gone in the fixed code). No pair gained or
lost a hit. Sparse fetching did not hide fix-region hits from the existing tools.

What the full checkouts did change is volume: 2,368 combined findings on the 14 vulnerable checkouts became 5,419
(openclaw alone 1,660 to 4,256; kestra 46 to 2,119 code files). None of the extra findings is in a fix region.

| Pair | Code files, sparse to full | Combined findings (vulnerable side), sparse to full |
|---|---:|---:|
| basic-ftp-5rq4 | 15 to 30 | 14 to 17 |
| node-dns-sync-wh69 | 2 to 5 | 1 to 1 |
| agentscope-c4cc | 41 to 267 | 58 to 168 |
| osm-static-maps-pxcf | 4 to 4 | 2 to 6 |
| suricata-update-7c4h | 27 to 35 | 27 to 29 |
| kestra-34pm | 46 to 2,119 | 52 to 132 |
| openclaw-f6pf | 95 to 7,892 | 1,660 to 4,256 |
| logkitty-v8v8 | 10 to 18 | 42 to 42 |
| piccolo-admin-pmww | 12 to 67 | 26 to 91 |
| calibre-web-h65g | 239 to 240 | 175 to 172 |
| html2pdf-js-w8x4 | 9 to 23 | 33 to 47 |
| powerline-gitstatus-w67g | 3 to 3 | 2 to 2 |
| cyberchef-h4hv | 488 to 826 | 226 to 402 |
| framework-7fm6 | 19 to 58 | 50 to 54 |

## 4. What step 0 says, and does not say

- The decision rule fixed in advance is met (9 of 14, threshold 5): continue to phase 1.
- Together, sections 2 and 3 say: in most of these pairs the changed code is called from another file, and the
  existing single-file tools miss those bugs whether or not the rest of the repository is present. That is
  consistent with cross-file flow being part of the gap. It is not proof: the proxy does not follow the tainted
  value, and in the one pair where that was traced and it did not cross (agentscope) the existing tools miss the
  bug anyway.
- The realistic Python target for phase 1 is small: of the 5 Python pairs, calibre-web is the one where a form
  value was traced into the vulnerable helper in another file. The evaluation will report at that size.
