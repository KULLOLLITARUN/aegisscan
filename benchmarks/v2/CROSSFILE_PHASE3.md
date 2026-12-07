# Cross-file taint, phase 3: evaluation and verdict (label-free)

Recorded 2026-12-06 on `benchmark-credibility`, on top of `66ede8c`. Plan: `docs/CROSS_FILE_TAINT_DESIGN.md`
s. 6 and 8, fixed before any measurement (`82e7370`). Nothing here is a human label: findings are described,
not judged true or false. No precision, recall or false-positive rate is claimed. No rule, source list, sink
list, depth limit, CWE family, split or line window was changed for, or because of, any number below.

## 1. Verdict against stop condition 6.9

The pre-registered rule: `aegis-taint` is reported as not helpful and is not enabled by default if
(a) it adds no dev fix-region hit, on sparse or full checkouts, beyond what the existing tools already hit, or
(b) the OWASP tune half gets worse.

| Condition | Result | Fires? |
|---|---|---|
| (a) a dev hit beyond existing tools | **calibre-web-h65g**, on sparse (run 8) and full checkouts (full2): no other tool hits this pair | no |
| (b) OWASP tune half worse | **unchanged**: every tune-half number is identical with the tracker on | no |

**The stop condition does not fire.** That permits turning the tracker on by default; it does not require it,
and the decision is the owner's. Read the result for what it is:

- The whole gain is **one pair**, through one SSRF flow with one call hop. On 5 scorable Python pairs that is
  a hit rate of 1/5 (Wilson 95%: 4%-62%), the same as Bandit's on those pairs.
- The hit is **not "gone in the fixed code"**: the same finding is still reported within 3 lines of the fix in
  the fixed version, because the fix extends a localhost blocklist the tracker cannot see. It is on the exact
  changed line, so it counts as a hit under the rule fixed in advance; it is weaker evidence than a hit that
  the fix silences.
- OWASP did not get worse **because the tracker produced no finding there at all** (section 3), not because
  it was tested there and held up. Condition (b) is met only in that narrow sense.

## 2. Dev pairs (fix-region rate, design s. 6.2)

| Run | Checkouts | combined | combined without audit notes | aegis-taint alone |
|---|---|---:|---:|---:|
| run 7 (tracker off) | 28 sparse dev pairs | 6/28 | 4/28 | off |
| run 8 (tracker on), `BASELINE_RUN8.md` | 28 sparse dev pairs | **7/28** | **5/28** | 1/5 Python pairs |
| step 0 full (tracker off), `BASELINE_STEP0_FULL.md` | 14 full Python/JS/TS pairs | 4/14 | 3/14 | off |
| full2 (tracker on), `BASELINE_PHASE3_FULL.md` | 14 full Python/JS/TS pairs | **5/14** | **4/14** | 1/5 Python pairs |

The tracker reads Python only: 9 of the 14 sample pairs are JavaScript/TypeScript (phase 4) and are `n/a` for it,
never counted as misses. Full checkouts added no tracker finding beyond the sparse ones on the dev pairs
(agentscope 10 vulnerable / 9 fixed, calibre-web 2 / 2 on both).

### Every aegis-taint finding on the dev checkouts, read by hand (design s. 6.4)

29 findings on the 64 checkouts of run 8 (the dev cache also holds the non-pair sources pygoat and
vulnerable-flask-app). Descriptions, not labels:

- **calibre-web-h65g (2 per side).** (1) `request.form` at `cps/editbooks.py:778` -> call at `editbooks.py:808`
  -> `requests.get(url, ...)` at `cps/helper.py:740`: SSRF across files, one hop, **the line the fix changed**;
  the scored hit. Still reported in the fixed code (blocklist, see above). (2) An upload's file extension from
  `cps/editbooks.py:620` through two calls into `open()` at `cps/uploader.py:208`. A real flow, but an extension
  allow-list at `editbooks.py:627` stands on it; the tracker does not recognise custom checks, and the finding
  text says so.
- **agentscope-c4cc (10 vulnerable, 9 fixed).** Request values (`run_dir`, `path`, `filename`) joined into paths
  for `open`, `send_file` and `os.remove` in the same function, with no check. One is the advisory's own flow
  (`_delete_workflow`: `filename` -> `os.path.join` -> `os.remove`, line 772). It is gone in the fixed code,
  because the fix adds `os.path.basename`, which the tracker recognises as a path sanitizer. **Near miss, not
  scored:** the sink is 6 lines from the changed line, outside the +/-3 line window fixed in advance, and the
  window was not widened.
- **pygoat (5) and vulnerable-flask-app (1).** Flows in deliberately vulnerable lab code (command, SQL, path,
  SSRF), each within one function.
- Only the 2 calibre-web findings per side cross a file boundary. The rest are single-function flows that the
  Semgrep rules did not report.

## 3. OWASP BenchmarkPython, tune half (design s. 6.3)

Run `run-2026-12-06T123933+0000` (tracker on, `AEGISSCAN_CROSS_FILE_TAINT=1`, commit `66ede8c`) against
`run-2026-12-06T033907+0000` (tracker off, `ee82d56`), both scored with `--split tune` (624 cases). The two
scorecards are identical line for line apart from the date, commit and scan time: combined family
TPR 49% / FPR 20% / score +29, strict +22, per category unchanged.

**How tracker findings are counted.** Checked in code before the run:
`scanner/evaluation/owasp_python.py` scores `bandit`, `semgrep` and `combined`; `aegis-taint` has no row of its own
and counts through `combined`, like every other tool. Its findings are not audit notes (`audit=False`), so they
can flag a case. When deduplication merges findings from several tools on the same lines, it takes the union of
their CWEs (`scanner/intelligence/deduplicator.py`, `merged_cwe`), so a tracker CWE is never dropped. The tracker
emits CWE-89, CWE-78, CWE-22 and CWE-918; the first three are OWASP categories.

**Why it changed nothing: the tracker reported 0 findings on the suite** (it ran: listed in `tools_run`, no tool
issue). Cause, checked on a scratch copy that was never scored:

- Every one of the suite's test files defines its route handlers inside `def init(app):`, and the tracker
  deliberately does not follow nested function definitions (`scanner/taint/python_tracker.py`, "nested
  definitions are not followed"). So it never analyses a single handler.
- With the handlers lifted to module level in a scratch copy, it reports 49 flows: path traversal on 23 real and
  19 safe cases, command injection on 5 real and 1 safe, SQL injection on 1 real. That copy is a diagnosis, not
  a result, and is not used to change anything.
- A smaller gap seen on the way: `subprocess.run(["sh", "-c", f"echo {bar}"])` is treated as safe because the
  argument is a list; `sh -c` makes it a shell string again.

Nested handlers are also common in real Flask code (application factories). Supporting them would be a rule
change: it would have to be proposed on its own and judged on the dev pairs and the OWASP tune half, not made
because of this section.

## 4. Depth ablation (design s. 6.6)

`python -m scanner.evaluation.taint_ablation --cache sparse=<dev cache> --cache full=D:/v2f` (fixture tests:
`tests/test_v46_taint_ablation.py`). The tracker alone, on the 5 dev pairs whose first listed file is Python,
scored with the same fix-region check. Raw output: `CROSSFILE_PHASE3_ABLATION.json`.

| Checkouts | Depth | Python pairs scored | Fix-region hits | Hit, gone in fixed code | Findings (vulnerable side) | Seconds |
|---|---:|---:|---:|---:|---:|---:|
| sparse | 1 | 5 | 1 (calibre-web-h65g) | 0 | 11 | 8.2 |
| sparse | 2 | 5 | 1 (calibre-web-h65g) | 0 | 12 | 4.2 |
| sparse | 4 | 5 | 1 (calibre-web-h65g) | 0 | 12 | 4.3 |
| sparse | 6 | 5 | 1 (calibre-web-h65g) | 0 | 12 | 4.2 |
| full | 1 | 5 | 1 (calibre-web-h65g) | 0 | 11 | 13.6 |
| full | 2 | 5 | 1 (calibre-web-h65g) | 0 | 12 | 7.8 |
| full | 4 | 5 | 1 (calibre-web-h65g) | 0 | 12 | 7.0 |
| full | 6 | 5 | 1 (calibre-web-h65g) | 0 | 12 | 5.1 |

- Depth hardly matters on these repos. Depth 1 already finds the scored SSRF flow. Depth 2 adds exactly one
  finding, the two-hop calibre-web extension flow into `open()` (both sides), the one an allow-list blocks.
  Depths 4 and 6 add nothing: no flow here is longer than two hops.
- The default stays 4, as fixed in advance. The ablation gives no reason to call it broken.
- Seconds are wall-clock for all 10 checkouts at that depth; the first row of each set is slower, probably warm-up (grammar loading, disk cache); not investigated.
- Depth 4 reproduces run 8 and full2 exactly (same findings, same hit), a check that the ablation scores the
  same thing the baseline does.

## 5. Limits

- One extra hit on a 28-pair sample is within noise of nothing; the intervals are wide.
- No ground truth: the 29 dev findings are described, not labelled. Some are certainly blocked by checks the
  tracker cannot see (one is shown above).
- OWASP says nothing about the tracker yet (section 3).
- JavaScript/TypeScript is not covered until phase 4; the held-out pairs (design s. 6.7) have not been scored
  with the tracker.

## 6. What is next, and whose call it is

- **Default on or off: the owner's decision.** The pre-registered rule allows enabling it. The evidence for
  doing so is one pair. Keeping it opt-in until the one held-out scoring (s. 6.7) is the cautious alternative.
- Later, each only when asked: phase 4 (JS/TS tracker, same checks), then the single held-out scoring.
- Nested-function support (section 3) is a candidate rule change, judged on dev and the OWASP tune half only.
