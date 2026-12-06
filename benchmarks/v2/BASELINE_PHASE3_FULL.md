# AegisScan v2 baseline (static mode)

Recorded 2026-12-06T07:54:36+00:00 on `benchmark-credibility` at commit `0191beed8f`. Mode: static-only, privacy=standard, no LLM, cross-file taint tracker on (aegis-taint). No detection rule was changed to produce these numbers.

> **Phase 3 of the cross-file taint work: the 14 Python/JS/TS dev pairs on full checkouts (`D:/v2f`) with the tracker on (`--cross-file-taint`), unchanged rules otherwise; `AEGISSCAN_SEMGREP_TIMEOUT_S=1200` for every checkout (openclaw needs it). Combined 5 of 14 (full checkouts without the tracker, `BASELINE_STEP0_FULL.md`: 4), without audit notes 4 of 14 (3). The new pair is calibre-web-h65g (aegis-taint, exact line), as on the sparse checkouts (`BASELINE_RUN8.md`). Full checkouts added no aegis-taint finding beyond the sparse run (agentscope 10/9, calibre-web 2/2). The OWASP tune half and the depth ablation were not run yet; no phase 3 verdict here.

## 1. What this baseline is, and is not

- **Precision, recall and false-positive rate against human labels are NOT reported.** No label file is frozen: `benchmarks/v2/labels/` holds only the schema and guide, and the annotation database has 360 pooled locations with 0 reviews. The spec requires a person to decide every label, so nothing was labelled for this run (an AI-written label set was the weakness of the earlier held-out check).
- What *is* measured: (a) raw output of every tool on all 28 pinned checkouts, (b) a label-free **fix-region detection rate** from the 14 advisory patches, (c) tool failures and timing.
- A **fix-region hit** means a tool reported a security finding on, or within 3 lines of, a line the fix commit changed. It is a detection rate on 14 known, since-fixed bugs. It is not recall over all bugs, it does not check that the finding names the right weakness, and a fix may also change lines unrelated to the vulnerability.
- Findings on code the fix did not touch are **unlabelled**, not false positives. Without labels they cannot be called either.

## 2. How changed lines are mapped to findings

1. For each file the manifest lists for a pair, the vulnerable and fixed versions are compared line by line (`difflib.SequenceMatcher`). Each differing block is a *hunk*. A hunk that differs only in whitespace is ignored.
2. The vulnerable-side region of a hunk is the lines it replaces or deletes. A pure insertion has no vulnerable lines, so its region is the line before and the line after the insertion point.
3. A tool's finding is a **region hit** when its line range overlaps a vulnerable-side region widened by 3 lines on each side (so a finding reported on a call a few lines above the changed line still counts). The *exact lines only* column uses no widening.
4. **Line shifts.** Once earlier hunks add or remove lines, the fixed file's line numbers differ from the vulnerable file's, so fixed-side regions are not found by reusing vulnerable-side numbers. Each hunk carries its own fixed-side range from the same diff, and 'gone in fixed code' looks for a same-tool finding at that range (same widening). Moved code appears as a deletion plus an insertion, so a finding that merely followed moved code can read as 'gone'.
5. Only security findings count (not `performance` or `dependencies`). `combined` uses the pipeline output after deduplication and correlation; a single tool uses that tool's raw findings.
6. Known weaknesses: a hit near a changed line is not proof the finding is about the fixed bug; a fix that also refactors makes regions large (see the *share* column); and a correct finding more than the tolerance away from the changed line is missed.

### Counting rules for cases that are not misses

- **Unsupported language:** a pair whose listed files a tool cannot analyse (Bandit reads Python only; Semgrep is limited to the languages its packs and local rules cover) is `n/a` for that tool and left out of its denominator. It is not a false negative.
- **Failed or incomplete scan:** if a tool timed out, was missing, or produced an unreadable report on either side of a pair, the pair is `incomplete` for that tool and left out. A failed source scan removes the pair from every row and is listed in section 6.
- **Unreviewed findings:** a finding in code the fix did not touch is neither a false positive nor a true positive. It stays unlabelled until a person reviews it.

## 3. Fix-region detection on the 14 vulnerability/fix pairs

| Scope | Pairs scored | Not applicable | Tool incomplete | Region hit (+/-3 lines) | Hit rate (95% Wilson) | Hit, exact lines only | Hit and gone in fixed code |
|---|---:|---:|---:|---:|---:|---:|---:|
| bandit | 5 | 9 | 0 | 1 | 20% (4%-62%) | 1 | 1 |
| semgrep | 14 | 0 | 0 | 3 | 21% (8%-48%) | 3 | 2 |
| gosec | 0 | 14 | 0 | 0 | n/a | 0 | 0 |
| aegis-taint | 5 | 9 | 0 | 1 | 20% (4%-62%) | 1 | 0 |
| gitleaks | 14 | 0 | 0 | 0 | 0% (0%-22%) | 0 | 0 |
| combined | 14 | 0 | 0 | 5 | 36% (16%-61%) | 5 | 3 |
| combined_vuln | 14 | 0 | 0 | 4 | 29% (12%-55%) | 4 | 2 |

`Hit and gone in fixed code` counts pairs where the tool flagged the vulnerable lines and no same-tool finding remains at the matching fixed lines. That is the strongest label-free evidence that a finding was about the fixed bug. Gitleaks and OSV are not expected to find these bugs (secrets and known-CVE dependencies). `combined_vuln` is `combined` without audit notes (a dangerous API flagged by its presence, `scanner/static_analysis/audit.py`): the gap between the two rows is how many real bugs were caught only by audit rules.

### By language

Language of the pair's first listed file. Small groups: read the interval, not the rate.

| Language | Pairs | combined hit | combined (95% Wilson) | combined_vuln hit | combined_vuln (95% Wilson) |
|---|---:|---:|---:|---:|---:|
| javascript | 5 | 1 | 20% (4%-62%) | 1 | 20% (4%-62%) |
| python | 5 | 2 | 40% (12%-77%) | 1 | 20% (4%-62%) |
| typescript | 4 | 2 | 50% (15%-85%) | 2 | 50% (15%-85%) |

### Per pair

| Pair | Changed hunks | Share of listed-file lines inside a hunk | bandit | semgrep | gosec | aegis-taint | gitleaks | combined | combined_vuln |
|---|---:|---:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| basic-ftp-5rq4 | 2 | 0% | n/a | hit | n/a | n/a | - | hit | hit |
| node-dns-sync-wh69 | 2 | 10% | n/a | - | n/a | n/a | - | - | - |
| agentscope-c4cc | 1 | 0% | - | - | n/a | - | - | - | - |
| osm-static-maps-pxcf | 3 | 16% | n/a | - | n/a | n/a | - | - | - |
| suricata-update-7c4h | 4 | 1% | hit, fixed | - | n/a | - | - | hit, fixed | - |
| kestra-34pm | 1 | 3% | n/a | - | n/a | n/a | - | - | - |
| openclaw-f6pf | 4 | 3% | n/a | - | n/a | n/a | - | - | - |
| logkitty-v8v8 | 4 | 9% | n/a | hit, fixed | n/a | n/a | - | hit, fixed | hit, fixed |
| piccolo-admin-pmww | 3 | 1% | - | - | n/a | - | - | - | - |
| calibre-web-h65g | 2 | 0% | - | - | n/a | hit | - | hit | hit |
| html2pdf-js-w8x4 | 2 | 19% | n/a | hit, fixed | n/a | n/a | - | hit, fixed | hit, fixed |
| powerline-gitstatus-w67g | 2 | 1% | - | - | n/a | - | - | - | - |
| cyberchef-h4hv | 14 | 16% | n/a | - | n/a | n/a | - | - | - |
| framework-7fm6 | 4 | 0% | n/a | - | n/a | n/a | - | - | - |

A high share means the fix rewrote much of the listed files, so a hit there is weaker evidence.

## 4. Findings per tool (all 28 checkouts)

| Tool | Findings | Critical | High | Medium | Low | Info |
|---|---:|---:|---:|---:|---:|---:|
| bandit | 329 | 0 | 26 | 93 | 210 | 0 |
| semgrep | 2294 | 0 | 673 | 1587 | 0 | 34 |
| gosec | 30 | 0 | 0 | 30 | 0 | 0 |
| aegis-taint | 23 | 0 | 0 | 23 | 0 | 0 |
| gitleaks | 7422 | 14 | 6672 | 736 | 0 | 0 |
| osv | 1950 | 100 | 858 | 820 | 172 | 0 |
| aegis-opt | 876 | 0 | 0 | 70 | 806 | 0 |
| combined | 10818 | 74 | 7137 | 2551 | 1026 | 30 |

`combined` is the pipeline output after deduplication and correlation; it is not the sum of the rows above it.

### Where each tool's findings come from

Totals can be dominated by one file. These are the three largest single-file contributions per tool. They are observations about concentration, not verdicts: nothing here is labelled a false positive.

| Tool | Largest contributors (source: file, findings, share of the tool's total) |
|---|---|
| bandit | piccolo-admin-pmww-vuln: `piccolo_admin/translations/data.py` (13, 4%); piccolo-admin-pmww-fix: `piccolo_admin/translations/data.py` (13, 4%); suricata-update-7c4h-vuln: `suricata/update/main.py` (12, 4%) |
| semgrep | openclaw-f6pf-vuln: `.github/workflows/ci.yml` (30, 1%); openclaw-f6pf-fix: `.github/workflows/ci.yml` (30, 1%); openclaw-f6pf-vuln: `src/agents/tools/web-tools.enabled-defaults.test.ts` (22, 1%) |
| gosec | openclaw-f6pf-vuln: `scripts/docs-i18n/doc_mode.go` (4, 13%); openclaw-f6pf-fix: `scripts/docs-i18n/doc_mode.go` (4, 13%); openclaw-f6pf-vuln: `scripts/docs-i18n/tm.go` (3, 10%) |
| aegis-taint | agentscope-c4cc-vuln: `src/agentscope/studio/_app.py` (10, 44%); agentscope-c4cc-fix: `src/agentscope/studio/_app.py` (9, 39%); calibre-web-h65g-vuln: `cps/helper.py` (1, 4%) |
| gitleaks | openclaw-f6pf-vuln: `.secrets.baseline` (1648, 22%); openclaw-f6pf-fix: `.secrets.baseline` (1648, 22%); openclaw-f6pf-vuln: `docs/.i18n/zh-CN.tm.jsonl` (1327, 18%) |
| osv | cyberchef-h4hv-vuln: `package-lock.json` (251, 13%); cyberchef-h4hv-fix: `package-lock.json` (251, 13%); kestra-34pm-vuln: `ui/package-lock.json` (220, 11%) |
| aegis-opt | openclaw-f6pf-vuln: `src/infra/exec-approvals-analysis.ts` (27, 3%); openclaw-f6pf-fix: `src/infra/exec-approvals-analysis.ts` (27, 3%); framework-7fm6-vuln: `internal.js` (12, 1%) |

## 5. Per source

| Source | Role | Code files | Code lines | Status | Seconds | bandit | semgrep | gosec | aegis-taint | gitleaks | osv | aegis-opt | combined |
|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| basic-ftp-5rq4-vuln | vulnerable | 30 | 4126 | ok | 11.2 | 0 | 4 | 0 | 0 | 2 | 42 | 0 | 17 |
| basic-ftp-5rq4-fix | fixed | 30 | 4132 | ok | 11.9 | 0 | 4 | 0 | 0 | 2 | 42 | 0 | 17 |
| node-dns-sync-wh69-vuln | vulnerable | 5 | 128 | ok | 11.7 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| node-dns-sync-wh69-fix | fixed | 5 | 155 | ok | 13.5 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| agentscope-c4cc-vuln | vulnerable | 267 | 58770 | ok | 54.2 | 77 | 84 | 0 | 10 | 223 | 0 | 28 | 176 |
| agentscope-c4cc-fix | fixed | 267 | 58775 | ok | 27.1 | 77 | 83 | 0 | 9 | 223 | 0 | 28 | 174 |
| osm-static-maps-pxcf-vuln | vulnerable | 4 | 527 | ok | 11.6 | 0 | 6 | 0 | 0 | 0 | 0 | 0 | 6 |
| osm-static-maps-pxcf-fix | fixed | 4 | 546 | ok | 14.0 | 0 | 6 | 0 | 0 | 0 | 0 | 0 | 6 |
| suricata-update-7c4h-vuln | vulnerable | 35 | 6861 | ok | 11.9 | 30 | 6 | 0 | 0 | 0 | 0 | 0 | 29 |
| suricata-update-7c4h-fix | fixed | 35 | 6861 | ok | 10.8 | 26 | 6 | 0 | 0 | 0 | 0 | 0 | 25 |
| kestra-34pm-vuln | vulnerable | 2119 | 217604 | ok | 63.0 | 0 | 58 | 0 | 0 | 31 | 220 | 0 | 132 |
| kestra-34pm-fix | fixed | 2119 | 217604 | ok | 47.7 | 0 | 58 | 0 | 0 | 31 | 220 | 0 | 132 |
| openclaw-f6pf-vuln | vulnerable | 7892 | 1519596 | ok | 572.9 | 2 | 719 | 15 | 0 | 3394 | 19 | 149 | 4257 |
| openclaw-f6pf-fix | fixed | 7892 | 1519641 | ok | 578.3 | 2 | 714 | 15 | 0 | 3394 | 19 | 149 | 4252 |
| logkitty-v8v8-vuln | vulnerable | 18 | 1500 | ok | 13.3 | 0 | 5 | 0 | 0 | 0 | 96 | 0 | 42 |
| logkitty-v8v8-fix | fixed | 18 | 1503 | ok | 12.1 | 0 | 1 | 0 | 0 | 0 | 96 | 0 | 40 |
| piccolo-admin-pmww-vuln | vulnerable | 67 | 7534 | ok | 61.2 | 34 | 20 | 0 | 0 | 2 | 216 | 0 | 91 |
| piccolo-admin-pmww-fix | fixed | 67 | 7541 | ok | 35.8 | 34 | 20 | 0 | 0 | 2 | 216 | 0 | 91 |
| calibre-web-h65g-vuln | vulnerable | 240 | 149760 | ok | 138.6 | 21 | 109 | 0 | 2 | 4 | 2 | 31 | 160 |
| calibre-web-h65g-fix | fixed | 240 | 149760 | ok | 106.9 | 22 | 108 | 0 | 2 | 4 | 2 | 31 | 160 |
| html2pdf-js-w8x4-vuln | vulnerable | 23 | 75167 | ok | 12.6 | 0 | 16 | 0 | 0 | 0 | 129 | 0 | 47 |
| html2pdf-js-w8x4-fix | fixed | 23 | 75172 | ok | 13.8 | 0 | 15 | 0 | 0 | 0 | 129 | 0 | 46 |
| powerline-gitstatus-w67g-vuln | vulnerable | 3 | 221 | ok | 10.9 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| powerline-gitstatus-w67g-fix | fixed | 3 | 221 | ok | 11.0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| cyberchef-h4hv-vuln | vulnerable | 826 | 141705 | ok | 45.6 | 0 | 92 | 0 | 0 | 55 | 251 | 204 | 402 |
| cyberchef-h4hv-fix | fixed | 826 | 141716 | ok | 59.5 | 0 | 92 | 0 | 0 | 55 | 251 | 204 | 402 |
| framework-7fm6-vuln | vulnerable | 58 | 59215 | ok | 63.3 | 0 | 33 | 0 | 0 | 0 | 0 | 26 | 54 |
| framework-7fm6-fix | fixed | 58 | 59219 | ok | 62.0 | 0 | 33 | 0 | 0 | 0 | 0 | 26 | 54 |

## 6. Failed, partial and skipped

- pair elfinder-7q88-vuln: skipped: a side failed to scan
- pair nebula-mesh-7rx3-vuln: skipped: a side failed to scan
- pair oras-g5v4-vuln: skipped: a side failed to scan
- pair rclone-2m8m-vuln: skipped: a side failed to scan
- pair dpanel-vh2x-vuln: skipped: a side failed to scan
- pair goutil-fx2v-vuln: skipped: a side failed to scan
- pair oras-go-jxpm-vuln: skipped: a side failed to scan
- pair skipper-f2rj-vuln: skipped: a side failed to scan
- pair xwiki-commons-pv7v-vuln: skipped: a side failed to scan
- pair vertx-web-vjw7-vuln: skipped: a side failed to scan
- pair laravel-mediable-xv8g-vuln: skipped: a side failed to scan
- pair yeswiki-wphc-vuln: skipped: a side failed to scan
- pair codeigniter4-2gr4-vuln: skipped: a side failed to scan
- pair gogs-r7j8-vuln: skipped: a side failed to scan

## 7. Environment and reproduction

| | |
|---|---|
| OS | Windows-11-10.0.26300-SP0 (AMD64) |
| python | 3.12.6 |
| semgrep | 1.187.0 |
| bandit | bandit 1.9.4 |
| gosec | Version: 2.30.0 |
| gitleaks | 8.30.1 |
| osv-scanner | osv-scanner version: 2.7.1 |
| aegisscan | 0191bee |
| Manifest sha256 | `12250ccd6c66e820dd4060c8c411373c3f89f88b9615e52cc8f4336c19b75366` |
| local rules `csharp_security.yml` | `d21f8d0a704d2d28...` |
| local rules `go_security.yml` | `053df0381a24e934...` |
| local rules `java_security.yml` | `71db5cc17c6e83a8...` |
| local rules `js_security.yml` | `7e6ab5c7534d344e...` |
| local rules `php_security.yml` | `e8869773c135b651...` |
| local rules `python_security.yml` | `ad3ca3e7b77b3e53...` |
| Semgrep pack `p/python` | `de5bc79d074c3b41...` (502198 bytes) |
| Semgrep pack `p/javascript` | `745b13761f38588a...` (221296 bytes) |
| Semgrep pack `p/owasp-top-ten` | `983513761ad687c4...` (1499313 bytes) |
| Semgrep pack `p/security-audit` | `6d2f9a77b0372395...` (492566 bytes) |
| Semgrep pack `p/nodejsscan` | `2b224f745f11f624...` (228759 bytes) |
| Uncommitted changes at run time | 3 path(s), listed in results.json |

To repeat: fetch the sources (`python benchmarks/v2/tools/fetch.py`), copy or fetch them to a folder **outside** any git repository that ignores it, then `python benchmarks/v2/tools/baseline.py --cache <that folder>`. Compare with an earlier run using `--compare-run <earlier run folder>`.

## 8. Reproducibility

Compared with an earlier run of the same sources: 22 of 28 sources produced exactly the same findings (same tool, file, line range and issue).

- agentscope-c4cc-vuln: 10 only in this run, 0 only in the earlier run ({'aegis-taint': 10})
- agentscope-c4cc-fix: 9 only in this run, 0 only in the earlier run ({'aegis-taint': 9})
- openclaw-f6pf-vuln: 1 only in this run, 0 only in the earlier run ({'semgrep': 1})
- openclaw-f6pf-fix: 0 only in this run, 4 only in the earlier run ({'semgrep': 4})
- calibre-web-h65g-vuln: 6 only in this run, 19 only in the earlier run ({'semgrep': 23, 'aegis-taint': 2})
- calibre-web-h65g-fix: 7 only in this run, 21 only in the earlier run ({'semgrep': 26, 'aegis-taint': 2})

## 9. Limitations

- No human labels, so no precision, recall or false-positive rate. The fix-region rate above is a different quantity and must not be quoted as either.
- Pair checkouts are sparse: only the directories of each advisory's listed files were fetched. Cross-file flows that leave those directories cannot be seen, so these pairs under-test cross-file analysis.
- 14 pairs is a small sample: the Wilson interval on a hit rate is wide, and the advisories skew to the languages that have GitHub advisories with a clean fix commit.
- Region hits count any security finding near a changed line. They do not check the CWE, and a nearby but unrelated finding would count.
- Semgrep is not deterministic. Three consecutive Semgrep runs on the same folder (calibre-web-h65g-vuln, rules and versions unchanged) returned 85, 89 and 93 findings, with individual findings appearing and disappearing between runs. Differences between two baseline runs in section 8 other than OSV are of this kind. Treat small Semgrep differences (a few findings in a file) as noise, and repeat a run several times before claiming that a rule change moved a number.
- Section 8 shows OSV differing between run 1 and run 2 because run 1 scanned inside a gitignored folder (OSV skipped every manifest). Run 1 is kept only as evidence of that and is not the baseline.
- Semgrep registry packs are downloaded at scan time and OSV is queried live. Both drift; the pack hashes above show whether a rerun used the same rules.
- Scores in `ScanResult` are not part of this baseline.
