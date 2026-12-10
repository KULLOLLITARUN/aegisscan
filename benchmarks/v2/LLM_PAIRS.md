# LLM pass on the dev fix pairs (label-free)

Recorded 2026-12-09 on `reduce-weaknesses`. Nothing here is a human label: findings are counted against the
lines each advisory's fix changed, not judged true or false. No precision or recall is claimed. No patch was
generated: AegisScan writes fix prompts for your own agent, not fixes.

## Method

- Tool: `benchmarks/v2/tools/llm_pairs.py` (`run`, then `tally`). Raw output in `benchmarks/v2/runs/llm-pairs/`
  (git-ignored).
- The 28 dev pairs, both sides. Per side only the fix-region files are analysed: a finding elsewhere can never be
  a region hit, so for hit scoring this equals a full scan. Static tools run on those files only (they feed the
  trigger and the prompt), with the cross-file tracker off, as in run 11.
- Groq, `--privacy standard`, the product's own `LLMAuditor` and prompt, default rate limit
  (`AEGISSCAN_LLM_RPM` 10). Findings are scored as the auditor returns them (after its confidence cut), before the
  pipeline's later post-processing, which can lower or drop some.
- "Static" is run 11's stored output (`benchmarks/v2/runs/run11/raw`). "Static + LLM" adds the LLM findings to it.
  Both scoring columns are the ones in `scanner/evaluation/v2_baseline.py`.

## Run 1: the product's default trigger

A chunk goes to the LLM only if a static finding or a risky pattern sits on it. Started on `dbc75e1`.

| Scope | Line window (+/-3) | Same function, CWE family |
|---|---|---|
| static (stored run) | 6 of 27 (gone in fixed code: 4) | 4 of 27 (gone in fixed code: 2) |
| static, without audit notes | 4 of 27 (gone in fixed code: 2) | 4 of 27 (gone in fixed code: 2) |
| LLM alone | 6 of 28 (gone in fixed code: 5) | 0 of 28 (gone in fixed code: 0) |
| static + LLM | 7 of 27 (gone in fixed code: 5) | 4 of 27 (gone in fixed code: 2) |
| static + LLM, without audit notes | 7 of 27 (gone in fixed code: 5) | 4 of 27 (gone in fixed code: 2) |

| Pair | Static | LLM alone | Static + LLM | Static + LLM, same function + CWE family | LLM findings (vulnerable / fixed side) | Chunks sent (both sides) |
|---|---|---|---|---|---|---:|
| agentscope-c4cc | - | hit, gone | hit, gone | hit, gone | 22 / 8 | 19 |
| basic-ftp-5rq4 | hit | hit | hit | hit | 4 / 4 | 4 |
| calibre-web-h65g | - | - | - | - | 2 / 3 | 7 |
| codeigniter4-2gr4 | - | - | - | - | 0 / 0 | 0 |
| cyberchef-h4hv | - | - | - | - | 0 / 0 | 0 |
| dpanel-vh2x | - | - | - | - | 0 / 0 | 0 |
| elfinder-7q88 | - | - | - | - | 0 / 0 | 4 |
| framework-7fm6 | tool_incomplete | - | tool_incomplete | n/a | 1 / 1 | 4 |
| gogs-r7j8 | - | - | - | - | 0 / 0 | 0 |
| goutil-fx2v | hit | - | hit | hit | 9 / 20 | 18 |
| html2pdf-js-w8x4 | hit, gone | hit, gone | hit, gone | hit, gone | 2 / 0 | 2 |
| kestra-34pm | - | - | - | - | 0 / 0 | 0 |
| laravel-mediable-xv8g | - | - | - | - | 0 / 0 | 0 |
| logkitty-v8v8 | hit, gone | hit, gone | hit, gone | - | 5 / 0 | 3 |
| nebula-mesh-7rx3 | - | - | - | - | 0 / 0 | 0 |
| node-dns-sync-wh69 | - | - | - | - | 0 / 0 | 0 |
| openclaw-f6pf | - | - | - | - | 0 / 4 | 2 |
| oras-g5v4 | hit, gone | hit, gone | hit, gone | - | 4 / 5 | 7 |
| oras-go-jxpm | - | - | - | - | 0 / 0 | 0 |
| osm-static-maps-pxcf | - | - | - | - | 0 / 0 | 0 |
| piccolo-admin-pmww | - | - | - | - | 0 / 0 | 0 |
| powerline-gitstatus-w67g | - | - | - | - | 2 / 0 | 4 |
| rclone-2m8m | - | - | - | - | 0 / 0 | 0 |
| skipper-f2rj | - | - | - | - | 0 / 0 | 2 |
| suricata-update-7c4h | hit, gone | hit, gone | hit, gone | - | 6 / 0 | 4 |
| vertx-web-vjw7 | - | - | - | - | 0 / 0 | 0 |
| xwiki-commons-pv7v | - | - | - | - | 0 / 0 | 0 |
| yeswiki-wphc | - | - | - | - | 0 / 3 | 4 |

LLM findings: 105 (48 on the fixed side). Chunks sent: 84, with no chunk sent on both sides of 14 pairs. JSON valid / repaired / failed: [36, 5, 13]. LLM seconds: 535. Models: openai/gpt-oss-20b.

### What it shows

- **The LLM adds one pair** to static mode on the line window (agentscope-c4cc, and its finding is gone in the
  fixed code): 6 to 7 of 27. By the rule set before the run (keep the auditor only if it adds at least two pairs
  that also vanish in the fixed code), that is too little.
- **The trigger is the main limit.** On 14 of 28 pairs no chunk of the fix-region files reached the LLM on either
  side; 84 chunks were sent in all.
- **Responses were lost.** 13 of 54 responses were not valid JSON even after the one repair retry (24%), and
  the log shows 58 rate-limit failovers between Groq models.
- **Fixed-side findings.** 48 of the 105 LLM findings are on the fixed code (goutil-fx2v: 9 vulnerable, 20
  fixed). Without labels they are not called false positives, but a reviewer would see them on code that is
  already fixed.
- **No LLM finding carries a CWE** (0 of 105): the auditor's answer format has no CWE field, so the second column
  (same function, CWE family) can never count an LLM finding. "LLM alone" is 0 there for that reason only.

## Run 2: every chunk of the fix-region files (`--mode deep`)

Not run. Stopped on 2026-12-10 at 1 of 56 sides (elfinder-7q88 vulnerable side: 236 chunks, 202 findings,
1,460 s) because the owner put LLM measurement on hold. No result is claimed. It would answer whether the model
finds these bugs when it is shown the right code (then the trigger is the thing to fix) or not (then the auditor
is). The saved side is in `benchmarks/v2/runs/llm-pairs/deep/` (git-ignored). Resuming needs the old auditor
(commit `70bb06d`), because a mixed run is not comparable with run 1.


## Run 3: evidence-backed auditor, product's default trigger

Recorded 2026-12-10 on `reduce-weaknesses` with the auditor from commit `f296463` (evidence-backed findings, one
context round, strict JSON). Same 28 dev pairs, same default trigger and same method as run 1. Raw output in
`benchmarks/v2/runs/llm-pairs-evidence/` (git-ignored). The LLM ran with the cross-file tracker off (the script's
setting). Model: `openai/gpt-oss-20b`. Scored against run 11's stored static output.

| Scope | Line window (+/-3) | Same function, CWE family |
|---|---|---|
| static (stored run) | 6 of 27 (gone in fixed code: 4) | 4 of 27 (gone in fixed code: 2) |
| static, without audit notes | 4 of 27 (gone in fixed code: 2) | 4 of 27 (gone in fixed code: 2) |
| LLM alone | 5 of 28 (gone in fixed code: 5) | 3 of 28 (gone in fixed code: 2) |
| static + LLM | 8 of 27 (gone in fixed code: 5) | 6 of 27 (gone in fixed code: 4) |
| static + LLM, without audit notes | 8 of 27 (gone in fixed code: 5) | 6 of 27 (gone in fixed code: 4) |

| Pair | Static | LLM alone | Static + LLM | Static + LLM, same function + CWE family | LLM findings (vulnerable / fixed side) | Chunks sent (both sides) |
|---|---|---|---|---|---|---:|
| agentscope-c4cc | - | - | - | hit, gone | 6 / 7 | 19 |
| basic-ftp-5rq4 | hit | - | hit | hit | 1 / 2 | 4 |
| calibre-web-h65g | - | hit, gone | hit | hit, gone | 2 / 0 | 8 |
| codeigniter4-2gr4 | - | - | - | - | 0 / 0 | 0 |
| cyberchef-h4hv | - | - | - | - | 0 / 0 | 0 |
| dpanel-vh2x | - | - | - | - | 0 / 0 | 0 |
| elfinder-7q88 | - | - | - | - | 0 / 0 | 4 |
| framework-7fm6 | tool_incomplete | - | tool_incomplete | n/a | 0 / 0 | 4 |
| gogs-r7j8 | - | - | - | - | 0 / 0 | 0 |
| goutil-fx2v | hit | - | hit | hit | 9 / 8 | 18 |
| html2pdf-js-w8x4 | hit, gone | - | hit, gone | hit, gone | 0 / 0 | 2 |
| kestra-34pm | - | - | - | - | 0 / 0 | 0 |
| laravel-mediable-xv8g | - | - | - | - | 0 / 0 | 0 |
| logkitty-v8v8 | hit, gone | hit, gone | hit, gone | - | 1 / 0 | 3 |
| nebula-mesh-7rx3 | - | - | - | - | 0 / 0 | 0 |
| node-dns-sync-wh69 | - | - | - | - | 0 / 0 | 0 |
| openclaw-f6pf | - | - | - | - | 0 / 0 | 2 |
| oras-g5v4 | hit, gone | hit, gone | hit, gone | - | 3 / 4 | 7 |
| oras-go-jxpm | - | - | - | - | 0 / 0 | 0 |
| osm-static-maps-pxcf | - | - | - | - | 0 / 0 | 0 |
| piccolo-admin-pmww | - | - | - | - | 0 / 0 | 0 |
| powerline-gitstatus-w67g | - | - | - | - | 1 / 0 | 4 |
| rclone-2m8m | - | - | - | - | 0 / 0 | 0 |
| skipper-f2rj | - | hit, gone | hit, gone | - | 1 / 0 | 2 |
| suricata-update-7c4h | hit, gone | hit, gone | hit, gone | hit, gone | 4 / 0 | 4 |
| vertx-web-vjw7 | - | - | - | - | 0 / 0 | 0 |
| xwiki-commons-pv7v | - | - | - | - | 0 / 0 | 0 |
| yeswiki-wphc | - | - | - | - | 2 / 0 | 4 |

LLM findings: 51 (21 on the fixed side). Chunks sent: 85, with no chunk sent on both sides of 14 pairs. JSON valid / repaired / failed: [88, 0, 0]. LLM seconds: 458. Models: openai/gpt-oss-20b.

### Against both static baselines

| | Line window (+/-3) | Same function + CWE family |
|---|---|---|
| Static, run 11 (the stored baseline) | 6 of 27 | 4 of 27 |
| Static + LLM, old auditor (run 1) | 7 of 27 | 4 of 27 |
| Static + LLM, evidence-backed auditor (run 3) | 8 of 27 | 6 of 27 |

### What it shows

- **Against run 11 the rule is met.** The LLM adds two pairs whose finding also vanishes in the fixed code:
  calibre-web-h65g and skipper-f2rj (run 1 added one). The rule set before run 1 was: keep the auditor only if it
  adds at least two such pairs.
- **Against run 12 it is one short.** Calibre-web is already found by the cross-file tracker, so on top of run
  12's 7 of 27 the LLM adds only skipper-f2rj. Treat the auditor as promising, not proven.
- **CWE-family column: 4 to 6** (agentscope-c4cc and calibre-web-h65g gained). The old auditor gained none.
- **JSON failures: 0 of 88 responses** (run 1: 13 of 54). The strict schema fixed the lost answers.
- **Fixed-side findings: 21 of 51 (41%)**, against 48 of 105 (46%) before. A small improvement only.
- **The trigger limit is unchanged.** 14 of 28 pairs had no chunk sent on either side, so those pairs cannot change.
- Without labels, none of this is precision or recall. Counts are against fix-region lines only.
