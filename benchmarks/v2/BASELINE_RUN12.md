# AegisScan v2 baseline (static mode)

Recorded 2026-12-10T10:47:48+00:00 on `reduce-weaknesses` at commit `2181318c57`. Mode: static-only, privacy=standard, no LLM, cross-file taint tracker on (aegis-taint). No detection rule was changed to produce these numbers.

## 1. What this baseline is, and is not

- **Precision, recall and false-positive rate against human labels are NOT reported.** Human labelling was dropped (2026-12-05: no independent labeller), and AI-written labels are not used as ground truth (they were the weakness of the earlier held-out check).
- What *is* measured: (a) raw output of every tool on all 64 pinned checkouts, (b) a label-free **fix-region detection rate** from the 28 advisory patches, (c) tool failures and timing.
- A **fix-region hit** means a tool reported a security finding on, or within 3 lines of, a line the fix commit changed. It is a detection rate on 28 known, since-fixed bugs. It is not recall over all bugs, it does not check that the finding names the right weakness, and a fix may also change lines unrelated to the vulnerability.
- Findings on code the fix did not touch are **unlabelled**, not false positives. Without labels they cannot be called either.

## 2. How changed lines are mapped to findings

1. For each file the manifest lists for a pair, the vulnerable and fixed versions are compared line by line (`difflib.SequenceMatcher`). Each differing block is a *hunk*. A hunk that differs only in whitespace is ignored.
2. The vulnerable-side region of a hunk is the lines it replaces or deletes. A pure insertion has no vulnerable lines, so its region is the line before and the line after the insertion point.
3. A tool's finding is a **region hit** when its line range overlaps a vulnerable-side region widened by 3 lines on each side (so a finding reported on a call a few lines above the changed line still counts). The *exact lines only* column uses no widening.
4. **Line shifts.** Once earlier hunks add or remove lines, the fixed file's line numbers differ from the vulnerable file's, so fixed-side regions are not found by reusing vulnerable-side numbers. Each hunk carries its own fixed-side range from the same diff, and 'gone in fixed code' looks for a same-tool finding at that range (same widening). Moved code appears as a deletion plus an insertion, so a finding that merely followed moved code can read as 'gone'.
5. Only security findings count (not `performance` or `dependencies`). `combined` uses the pipeline output after deduplication and correlation; a single tool uses that tool's raw findings.
6. Known weaknesses: a hit near a changed line is not proof the finding is about the fixed bug; a fix that also refactors makes regions large (see the *share* column); and a correct finding more than the tolerance away from the changed line is missed.
7. **Second column: same function, CWE family.** Shown next to the line-window hit, never replacing it. A finding counts when it sits anywhere in the innermost function or method (tree-sitter) that overlaps a changed hunk, **and** one of its CWE ids is in the family of the advisory's CWEs (`cwes` in the manifest, from the GitHub advisory). A hunk outside any function uses the same +/-3 line window. A finding with no CWE never counts. Families are fixed groups in `scanner/evaluation/v2_baseline.py` (`_CWE_GROUPS`): OWASP BenchmarkPython's groups plus MITRE child ids (path traversal 22-36 and 73; command 77, 78, 88; code 94, 95; XSS 79, 80, 83, 86, 87); any other CWE is its own family. It catches a correct report a few lines above a check the fix added, and it rejects an unrelated finding that happens to be near a changed line. 'Gone in fixed code' for this column means no same-tool finding of the family remains in the matching function of the fixed file.

### Counting rules for cases that are not misses

- **Unsupported language:** a pair whose listed files a tool cannot analyse (Bandit reads Python only; Semgrep is limited to the languages its packs and local rules cover) is `n/a` for that tool and left out of its denominator. It is not a false negative.
- **Failed or incomplete scan:** if a tool timed out, was missing, or produced an unreadable report on either side of a pair, the pair is `incomplete` for that tool and left out. A failed source scan removes the pair from every row and is listed in section 6. A tool that only gave up on some files (a Semgrep rule timeout, memory or stack limit, a rule cut off after too many matches, or an engine failure on the file) makes the pair incomplete for that tool only when one of those files is a fix-region file; the files are listed in section 6.
- **Unreviewed findings:** a finding in code the fix did not touch is neither a false positive nor a true positive. It stays unlabelled until a person reviews it.

## 3. Fix-region detection on the 28 vulnerability/fix pairs

| Scope | Pairs scored | Not applicable | Tool incomplete | Region hit (+/-3 lines) | Hit rate (95% Wilson) | Hit, exact lines only | Hit and gone in fixed code | Same function, CWE family (95% Wilson) | Same function, CWE family, gone in fixed code |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| bandit | 5 | 23 | 0 | 1 | 20% (4%-62%) | 1 | 1 | 1 of 5 (4%-62%) | 1 |
| semgrep | 27 | 0 | 1 | 3 | 11% (4%-28%) | 3 | 2 | 3 of 27 (4%-28%) | 2 |
| gosec | 8 | 20 | 0 | 2 | 25% (7%-59%) | 1 | 1 | 1 of 8 (2%-47%) | 0 |
| aegis-taint | 5 | 23 | 0 | 1 | 20% (4%-62%) | 1 | 0 | 2 of 5 (12%-77%) | 1 |
| gitleaks | 28 | 0 | 0 | 0 | 0% (0%-12%) | 0 | 0 | 0 of 28 (0%-12%) | 0 |
| combined | 27 | 0 | 1 | 7 | 26% (13%-45%) | 6 | 4 | 6 of 27 (11%-41%) | 3 |
| combined_vuln | 27 | 0 | 1 | 5 | 18% (8%-37%) | 5 | 2 | 5 of 27 (8%-37%) | 2 |

`Hit and gone in fixed code` counts pairs where the tool flagged the vulnerable lines and no same-tool finding remains at the matching fixed lines. That is the strongest label-free evidence that a finding was about the fixed bug. Gitleaks and OSV are not expected to find these bugs (secrets and known-CVE dependencies). `combined_vuln` is `combined` without audit notes (a dangerous API flagged by its presence, `scanner/static_analysis/audit.py`): the gap between the two rows is how many real bugs were caught only by audit rules.

### By language

Language of the pair's first listed file. Small groups: read the interval, not the rate.

| Language | Pairs | combined hit | combined (95% Wilson) | combined_vuln hit | combined_vuln (95% Wilson) |
|---|---:|---:|---:|---:|---:|
| go | 8 | 2 | 25% (7%-59%) | 1 | 12% (2%-47%) |
| java | 2 | 0 | 0% (0%-66%) | 0 | 0% (0%-66%) |
| javascript | 4 | 1 | 25% (5%-70%) | 1 | 25% (5%-70%) |
| php | 4 | 0 | 0% (0%-49%) | 0 | 0% (0%-49%) |
| python | 5 | 2 | 40% (12%-77%) | 1 | 20% (4%-62%) |
| typescript | 4 | 2 | 50% (15%-85%) | 2 | 50% (15%-85%) |

### Per pair

| Pair | Advisory CWE | Changed hunks | Share of listed-file lines inside a hunk | bandit | semgrep | gosec | aegis-taint | gitleaks | combined | combined_vuln | combined, same function + CWE family |
|---|---|---:|---:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| elfinder-7q88 | CWE-22 | 4 | 0% | n/a | - | n/a | n/a | - | - | - | - |
| basic-ftp-5rq4 | CWE-22 | 2 | 0% | n/a | hit | n/a | n/a | - | hit | hit | hit |
| nebula-mesh-7rx3 | CWE-862, CWE-918 | 2 | 2% | n/a | - | - | n/a | - | - | - | - |
| oras-g5v4 | CWE-22, CWE-59 | 4 | 4% | n/a | - | hit, fixed | n/a | - | hit, fixed | - | - |
| node-dns-sync-wh69 | CWE-77, CWE-94 | 2 | 10% | n/a | - | n/a | n/a | - | - | - | - |
| agentscope-c4cc | CWE-22, CWE-29 | 1 | 0% | - | - | n/a | - | - | - | - | hit, fixed |
| rclone-2m8m | CWE-78 | 2 | 0% | n/a | - | - | n/a | - | - | - | - |
| dpanel-vh2x | CWE-22 | 4 | 10% | n/a | - | - | n/a | - | - | - | - |
| osm-static-maps-pxcf | CWE-74, CWE-79 | 3 | 16% | n/a | - | n/a | n/a | - | - | - | - |
| goutil-fx2v | CWE-22 | 3 | 2% | n/a | - | hit | n/a | - | hit | hit | hit |
| oras-go-jxpm | CWE-918 | 3 | 0% | n/a | - | - | n/a | - | - | - | - |
| suricata-update-7c4h | CWE-502 | 4 | 1% | hit, fixed | - | n/a | - | - | hit, fixed | - | hit, fixed |
| skipper-f2rj | CWE-918 | 7 | 1% | n/a | - | - | n/a | - | - | - | - |
| kestra-34pm | CWE-79 | 1 | 3% | n/a | - | n/a | n/a | - | - | - | - |
| openclaw-f6pf | CWE-22 | 4 | 3% | n/a | - | n/a | n/a | - | - | - | - |
| logkitty-v8v8 | CWE-94 | 4 | 9% | n/a | hit, fixed | n/a | n/a | - | hit, fixed | hit, fixed | - |
| piccolo-admin-pmww | CWE-79 | 3 | 1% | - | - | n/a | - | - | - | - | - |
| calibre-web-h65g | CWE-918 | 2 | 0% | - | - | n/a | hit | - | hit | hit | hit |
| xwiki-commons-pv7v | CWE-79, CWE-86 | 3 | 1% | n/a | - | n/a | n/a | - | - | - | - |
| vertx-web-vjw7 | CWE-22, CWE-23 | 4 | 1% | n/a | - | n/a | n/a | - | - | - | - |
| html2pdf-js-w8x4 | CWE-79 | 2 | 19% | n/a | hit, fixed | n/a | n/a | - | hit, fixed | hit, fixed | hit, fixed |
| powerline-gitstatus-w67g | CWE-77, CWE-94 | 2 | 1% | - | - | n/a | - | - | - | - | - |
| cyberchef-h4hv | CWE-79 | 14 | 16% | n/a | - | n/a | n/a | - | - | - | - |
| laravel-mediable-xv8g | CWE-22 | 1 | 7% | n/a | - | n/a | n/a | - | - | - | - |
| framework-7fm6 | CWE-94 | 4 | 0% | n/a | incomplete | n/a | n/a | - | incomplete | incomplete | incomplete |
| yeswiki-wphc | CWE-79 | 8 | 1% | n/a | - | n/a | n/a | - | - | - | - |
| codeigniter4-2gr4 | CWE-434 | 1 | 0% | n/a | - | n/a | n/a | - | - | - | - |
| gogs-r7j8 | CWE-22 | 3 | 1% | n/a | - | - | n/a | - | - | - | - |

A high share means the fix rewrote much of the listed files, so a hit there is weaker evidence.

## 4. Findings per tool (all 64 checkouts)

| Tool | Findings | Critical | High | Medium | Low | Info |
|---|---:|---:|---:|---:|---:|---:|
| bandit | 396 | 0 | 46 | 128 | 222 | 0 |
| semgrep | 964 | 0 | 229 | 716 | 8 | 11 |
| gosec | 125 | 0 | 10 | 115 | 0 | 0 |
| aegis-taint | 29 | 0 | 4 | 25 | 0 | 0 |
| gitleaks | 3689 | 4 | 3427 | 258 | 0 | 0 |
| osv | 4304 | 298 | 1708 | 2008 | 290 | 0 |
| aegis-opt | 428 | 0 | 0 | 44 | 384 | 0 |
| combined | 6155 | 117 | 4048 | 1348 | 635 | 7 |

`combined` is the pipeline output after deduplication and correlation; it is not the sum of the rows above it.

### Where each tool's findings come from

Totals can be dominated by one file. These are the three largest single-file contributions per tool. They are observations about concentration, not verdicts: nothing here is labelled a false positive.

| Tool | Largest contributors (source: file, findings, share of the tool's total) |
|---|---|
| bandit | piccolo-admin-pmww-vuln: `piccolo_admin/translations/data.py` (13, 3%); piccolo-admin-pmww-fix: `piccolo_admin/translations/data.py` (13, 3%); pygoat: `dockerized_labs/sec_misconfig/app.py` (12, 3%) |
| semgrep | dvws-node: `src/controllers/users.js` (18, 2%); pygoat: `dockerized_labs/auth_failure_lab/app.py` (17, 2%); vulnerable-flask-app: `app/app.py` (15, 2%) |
| gosec | goutil-fx2v-vuln: `fsutil/operate.go` (11, 9%); goutil-fx2v-fix: `fsutil/operate.go` (11, 9%); rclone-2m8m-vuln: `backend/sftp/sftp.go` (8, 6%) |
| aegis-taint | agentscope-c4cc-vuln: `src/agentscope/studio/_app.py` (10, 34%); agentscope-c4cc-fix: `src/agentscope/studio/_app.py` (9, 31%); pygoat: `dockerized_labs/sql_injection_lab/app.py` (2, 7%) |
| gitleaks | openclaw-f6pf-vuln: `.secrets.baseline` (1648, 45%); openclaw-f6pf-fix: `.secrets.baseline` (1648, 45%); oras-go-jxpm-vuln: `registry/remote/credentials/internal/config/config_test.go` (25, 1%) |
| osv | pygoat: `requirements.txt` (377, 9%); nodegoat: `package-lock.json` (363, 8%); cyberchef-h4hv-vuln: `package-lock.json` (256, 6%) |
| aegis-opt | framework-7fm6-vuln: `internal.js` (12, 3%); framework-7fm6-fix: `internal.js` (12, 3%); cyberchef-h4hv-vuln: `src/core/operations/JSONBeautify.mjs` (10, 2%) |

## 5. Per source

| Source | Role | Code files | Code lines | Status | Seconds | bandit | semgrep | gosec | aegis-taint | gitleaks | osv | aegis-opt | combined |
|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dvna | app | 14 | 771 | ok | 9.4 | 0 | 25 | 0 | 0 | 0 | 0 | 0 | 11 |
| nodegoat | app | 50 | 3814 | ok | 9.5 | 0 | 54 | 0 | 0 | 4 | 363 | 0 | 124 |
| pygoat | app | 118 | 8759 | ok | 24.7 | 130 | 186 | 0 | 5 | 22 | 1046 | 3 | 323 |
| dvpwa | app | 25 | 10685 | ok | 56.7 | 2 | 16 | 0 | 0 | 0 | 0 | 0 | 13 |
| dsvw | app | 6 | 1263 | ok | 9.1 | 20 | 10 | 0 | 0 | 1 | 0 | 1 | 29 |
| dvws-node | app | 73 | 6141 | ok | 12.6 | 0 | 54 | 0 | 0 | 63 | 115 | 0 | 141 |
| vulpy | app | 63 | 2405 | ok | 10.8 | 51 | 22 | 0 | 0 | 1 | 0 | 6 | 71 |
| vulnerable-flask-app | app | 4 | 647 | ok | 38.5 | 18 | 25 | 0 | 1 | 2 | 128 | 0 | 52 |
| elfinder-7q88-vuln | vulnerable | 34 | 30660 | ok | 20.2 | 0 | 1 | 0 | 0 | 0 | 0 | 2 | 3 |
| elfinder-7q88-fix | fixed | 34 | 30672 | ok | 16.3 | 0 | 1 | 0 | 0 | 0 | 0 | 2 | 3 |
| basic-ftp-5rq4-vuln | vulnerable | 15 | 2516 | ok | 10.2 | 0 | 2 | 0 | 0 | 1 | 42 | 0 | 14 |
| basic-ftp-5rq4-fix | fixed | 15 | 2522 | ok | 9.9 | 0 | 2 | 0 | 0 | 1 | 42 | 0 | 14 |
| nebula-mesh-7rx3-vuln | vulnerable | 74 | 13692 | ok | 17.7 | 0 | 0 | 0 | 0 | 3 | 43 | 0 | 9 |
| nebula-mesh-7rx3-fix | fixed | 74 | 13738 | ok | 9.2 | 0 | 0 | 0 | 0 | 3 | 43 | 0 | 9 |
| oras-g5v4-vuln | vulnerable | 19 | 2031 | ok | 10.0 | 0 | 1 | 13 | 0 | 0 | 183 | 0 | 31 |
| oras-g5v4-fix | fixed | 19 | 2068 | ok | 10.0 | 0 | 1 | 14 | 0 | 0 | 183 | 0 | 32 |
| node-dns-sync-wh69-vuln | vulnerable | 2 | 44 | ok | 9.1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| node-dns-sync-wh69-fix | fixed | 2 | 62 | ok | 8.0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| agentscope-c4cc-vuln | vulnerable | 41 | 17698 | ok | 24.8 | 14 | 45 | 0 | 10 | 0 | 0 | 6 | 66 |
| agentscope-c4cc-fix | fixed | 41 | 17703 | ok | 23.0 | 14 | 44 | 0 | 9 | 0 | 0 | 6 | 64 |
| rclone-2m8m-vuln | vulnerable | 11 | 4206 | ok | 11.1 | 0 | 2 | 9 | 0 | 31 | 19 | 0 | 50 |
| rclone-2m8m-fix | fixed | 11 | 4239 | ok | 13.4 | 0 | 2 | 9 | 0 | 31 | 19 | 0 | 50 |
| dpanel-vh2x-vuln | vulnerable | 14 | 4039 | ok | 19.0 | 0 | 0 | 5 | 0 | 0 | 75 | 0 | 20 |
| dpanel-vh2x-fix | fixed | 14 | 4048 | ok | 18.9 | 0 | 0 | 5 | 0 | 0 | 75 | 0 | 20 |
| osm-static-maps-pxcf-vuln | vulnerable | 4 | 527 | ok | 16.2 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| osm-static-maps-pxcf-fix | fixed | 4 | 546 | ok | 18.3 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| goutil-fx2v-vuln | vulnerable | 19 | 2124 | ok | 16.3 | 0 | 1 | 17 | 0 | 0 | 26 | 0 | 20 |
| goutil-fx2v-fix | fixed | 19 | 2132 | ok | 16.7 | 0 | 1 | 17 | 0 | 0 | 26 | 0 | 20 |
| oras-go-jxpm-vuln | vulnerable | 78 | 39827 | ok | 20.0 | 0 | 1 | 6 | 0 | 102 | 0 | 0 | 109 |
| oras-go-jxpm-fix | fixed | 78 | 39908 | ok | 20.2 | 0 | 1 | 6 | 0 | 102 | 0 | 0 | 109 |
| suricata-update-7c4h-vuln | vulnerable | 27 | 5886 | ok | 13.0 | 28 | 6 | 0 | 0 | 0 | 0 | 0 | 27 |
| suricata-update-7c4h-fix | fixed | 27 | 5886 | ok | 17.3 | 24 | 6 | 0 | 0 | 0 | 0 | 0 | 23 |
| skipper-f2rj-vuln | vulnerable | 39 | 13635 | ok | 20.3 | 0 | 4 | 4 | 0 | 0 | 109 | 0 | 23 |
| skipper-f2rj-fix | fixed | 39 | 13614 | ok | 16.4 | 0 | 4 | 4 | 0 | 0 | 109 | 0 | 23 |
| kestra-34pm-vuln | vulnerable | 46 | 3030 | ok | 13.5 | 0 | 5 | 0 | 0 | 3 | 222 | 0 | 52 |
| kestra-34pm-fix | fixed | 46 | 3030 | ok | 15.2 | 0 | 5 | 0 | 0 | 3 | 222 | 0 | 52 |
| openclaw-f6pf-vuln | vulnerable | 95 | 11002 | ok | 28.3 | 0 | 14 | 0 | 0 | 1649 | 0 | 0 | 1660 |
| openclaw-f6pf-fix | fixed | 95 | 11047 | ok | 17.9 | 0 | 14 | 0 | 0 | 1649 | 0 | 0 | 1660 |
| logkitty-v8v8-vuln | vulnerable | 10 | 813 | ok | 11.6 | 0 | 5 | 0 | 0 | 0 | 96 | 0 | 42 |
| logkitty-v8v8-fix | fixed | 10 | 816 | ok | 11.5 | 0 | 1 | 0 | 0 | 0 | 96 | 0 | 40 |
| piccolo-admin-pmww-vuln | vulnerable | 12 | 3780 | ok | 13.0 | 24 | 0 | 0 | 0 | 2 | 0 | 0 | 26 |
| piccolo-admin-pmww-fix | fixed | 12 | 3787 | ok | 10.3 | 24 | 0 | 0 | 0 | 2 | 0 | 0 | 26 |
| calibre-web-h65g-vuln | vulnerable | 239 | 149559 | ok | 151.4 | 21 | 119 | 0 | 2 | 4 | 2 | 31 | 169 |
| calibre-web-h65g-fix | fixed | 239 | 149559 | ok | 81.3 | 22 | 121 | 0 | 2 | 4 | 2 | 31 | 172 |
| xwiki-commons-pv7v-vuln | vulnerable | 32 | 5410 | ok | 10.2 | 0 | 9 | 0 | 0 | 0 | 1 | 0 | 10 |
| xwiki-commons-pv7v-fix | fixed | 32 | 5421 | ok | 9.5 | 0 | 9 | 0 | 0 | 0 | 1 | 0 | 10 |
| vertx-web-vjw7-vuln | vulnerable | 65 | 8549 | ok | 9.9 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 2 |
| vertx-web-vjw7-fix | fixed | 65 | 8552 | ok | 10.0 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 2 |
| html2pdf-js-w8x4-vuln | vulnerable | 9 | 1195 | ok | 10.4 | 0 | 2 | 0 | 0 | 0 | 129 | 0 | 33 |
| html2pdf-js-w8x4-fix | fixed | 9 | 1192 | ok | 13.0 | 0 | 1 | 0 | 0 | 0 | 129 | 0 | 32 |
| powerline-gitstatus-w67g-vuln | vulnerable | 3 | 221 | ok | 10.6 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| powerline-gitstatus-w67g-fix | fixed | 3 | 221 | ok | 9.1 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| cyberchef-h4hv-vuln | vulnerable | 488 | 58143 | ok | 20.4 | 0 | 26 | 0 | 0 | 3 | 256 | 144 | 227 |
| cyberchef-h4hv-fix | fixed | 488 | 58143 | ok | 18.3 | 0 | 26 | 0 | 0 | 3 | 256 | 144 | 227 |
| laravel-mediable-xv8g-vuln | vulnerable | 12 | 4320 | ok | 9.2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| laravel-mediable-xv8g-fix | fixed | 12 | 4323 | ok | 11.3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| framework-7fm6-vuln | vulnerable | 19 | 54289 | ok | 59.8 | 0 | 31 | 0 | 0 | 0 | 0 | 26 | 52 |
| framework-7fm6-fix | fixed | 19 | 54293 | ok | 54.2 | 0 | 31 | 0 | 0 | 0 | 0 | 26 | 52 |
| yeswiki-wphc-vuln | vulnerable | 12 | 5304 | ok | 10.5 | 0 | 4 | 0 | 0 | 0 | 69 | 0 | 28 |
| yeswiki-wphc-fix | fixed | 12 | 5305 | ok | 11.4 | 0 | 4 | 0 | 0 | 0 | 69 | 0 | 28 |
| codeigniter4-2gr4-vuln | vulnerable | 31 | 11423 | ok | 9.9 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 1 |
| codeigniter4-2gr4-fix | fixed | 31 | 11430 | ok | 9.4 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 1 |
| gogs-r7j8-vuln | vulnerable | 20 | 6973 | ok | 12.8 | 0 | 2 | 8 | 0 | 0 | 54 | 0 | 19 |
| gogs-r7j8-fix | fixed | 20 | 6982 | ok | 10.9 | 0 | 2 | 8 | 0 | 0 | 54 | 0 | 19 |

## 6. Failed, partial and skipped

- **pygoat**: semgrep gave up on challenge/labs/business_logic_lab/templates/solution.html, dockerized_labs/a9_uckv_lab/templates/secure-fix.html, dockerized_labs/auth_failure_lab/templates/secure-fix.html, dockerized_labs/broken_auth_lab/templates/secure-fix.html, dockerized_labs/command_injection_lab/templates/secure-fix.html, dockerized_labs/crypto_failure_lab/templates/secure-fix.html, dockerized_labs/insec_des_lab/templates/secure-fix.html, dockerized_labs/insecure_design_lab/templates/secure-fix.html, dockerized_labs/sde/templates/secure-fix.html, dockerized_labs/sec_misconfig/templates/secure-fix.html, dockerized_labs/software_integrity_lab/templates/secure-fix.html, dockerized_labs/sql_injection_lab/templates/secure-fix.html
- **dvpwa**: semgrep gave up on sqli/static/js/materialize.js
- **vulnerable-flask-app**: semgrep gave up on app/static/loader.js
- **nebula-mesh-7rx3-vuln**: semgrep gave up on .goreleaser.yml
- **nebula-mesh-7rx3-fix**: semgrep gave up on .goreleaser.yml
- **oras-go-jxpm-vuln**: semgrep gave up on registry/remote/credentials/testdata/empty.json, registry/remote/credentials/testdata/whitespace.json
- **oras-go-jxpm-fix**: semgrep gave up on registry/remote/credentials/testdata/empty.json, registry/remote/credentials/testdata/whitespace.json
- **openclaw-f6pf-vuln**: semgrep gave up on README.md
- **openclaw-f6pf-fix**: semgrep gave up on README.md
- **calibre-web-h65g-vuln**: semgrep gave up on cps/iso_language_names.py, cps/static/js/compress/jszip.js, cps/static/js/compress/libunrar.js, cps/static/js/libs/djvu_html5/djvu_worker/81EB501BD7AB47786C30D3175CE1EA2B.cache.js, cps/static/js/libs/pdf.js, cps/static/js/libs/soundmanager2.js, cps/static/js/libs/underscore-umd-min.js, cps/static/js/libs/viewer.js, cps/web.py
- **calibre-web-h65g-fix**: semgrep gave up on cps/iso_language_names.py, cps/static/js/compress/jszip.js, cps/static/js/compress/libunrar.js, cps/static/js/libs/djvu_html5/djvu_worker/81EB501BD7AB47786C30D3175CE1EA2B.cache.js, cps/static/js/libs/pdf.js, cps/static/js/libs/soundmanager2.js, cps/static/js/libs/viewer.js, cps/web.py
- **framework-7fm6-vuln**: semgrep gave up on builders.js, graphdb.js, index.js, internal.js, nosql.js, utils.js
- **framework-7fm6-fix**: semgrep gave up on builders.js, index.js, internal.js, nosql.js, utils.js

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
| aegisscan | 2181318 |
| Manifest sha256 | `93cfcfef4d6de9e6e85b03f12e3c225a8b597976634f06a52e9263ac33dad61e` |
| local rules `csharp_security.yml` | `d21f8d0a704d2d28...` |
| local rules `go_security.yml` | `5c42df426cb71701...` |
| local rules `java_security.yml` | `71db5cc17c6e83a8...` |
| local rules `js_security.yml` | `7e6ab5c7534d344e...` |
| local rules `php_security.yml` | `e8869773c135b651...` |
| local rules `python_security.yml` | `e2ba6ddd94e716d9...` |
| Semgrep pack `p/python` | `de5bc79d074c3b41...` (502198 bytes) |
| Semgrep pack `p/javascript` | `745b13761f38588a...` (221296 bytes) |
| Semgrep pack `p/owasp-top-ten` | `983513761ad687c4...` (1499313 bytes) |
| Semgrep pack `p/security-audit` | `6d2f9a77b0372395...` (492566 bytes) |
| Semgrep pack `p/nodejsscan` | `2b224f745f11f624...` (228759 bytes) |

To repeat: fetch the sources (`python benchmarks/v2/tools/fetch.py`), copy or fetch them to a folder **outside** any git repository that ignores it, then `python benchmarks/v2/tools/baseline.py --cache <that folder>`. Compare with an earlier run using `--compare-run <earlier run folder>`.

## 8. Reproducibility

Compared with an earlier run of the same sources: 48 of 64 sources produced exactly the same findings (same tool, file, line range and issue).

- pygoat: 5 only in this run, 0 only in the earlier run ({'aegis-taint': 5})
- dvpwa: 14 only in this run, 0 only in the earlier run ({'semgrep': 14})
- dvws-node: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- vulnerable-flask-app: 1 only in this run, 0 only in the earlier run ({'aegis-taint': 1})
- agentscope-c4cc-vuln: 10 only in this run, 0 only in the earlier run ({'aegis-taint': 10})
- agentscope-c4cc-fix: 9 only in this run, 0 only in the earlier run ({'aegis-taint': 9})
- kestra-34pm-vuln: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- kestra-34pm-fix: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- calibre-web-h65g-vuln: 5 only in this run, 0 only in the earlier run ({'semgrep': 3, 'aegis-taint': 2})
- calibre-web-h65g-fix: 20 only in this run, 0 only in the earlier run ({'semgrep': 18, 'aegis-taint': 2})
- cyberchef-h4hv-vuln: 5 only in this run, 0 only in the earlier run ({'osv': 5})
- cyberchef-h4hv-fix: 5 only in this run, 0 only in the earlier run ({'osv': 5})
- framework-7fm6-vuln: 2 only in this run, 0 only in the earlier run ({'semgrep': 2})
- framework-7fm6-fix: 2 only in this run, 0 only in the earlier run ({'semgrep': 2})
- yeswiki-wphc-vuln: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- yeswiki-wphc-fix: 2 only in this run, 0 only in the earlier run ({'osv': 2})

## 9. Limitations

- No human labels, so no precision, recall or false-positive rate. The fix-region rate above is a different quantity and must not be quoted as either.
- Pair checkouts are sparse: only the directories of each advisory's listed files were fetched. Cross-file flows that leave those directories cannot be seen, so these pairs under-test cross-file analysis.
- 28 pairs is a small sample: the Wilson interval on a hit rate is wide, and the advisories skew to the languages that have GitHub advisories with a clean fix commit.
- Region hits count any security finding near a changed line. They do not check the CWE, and a nearby but unrelated finding would count. The second column checks the CWE family but accepts any line of the enclosing function, so a long function makes it easier to hit; and an advisory whose CWE differs from the one a tool reports for the same bug (for example code injection, CWE-94, reported as command injection, CWE-78) is a miss there.
- Semgrep is not deterministic. Three consecutive Semgrep runs on the same folder (calibre-web-h65g-vuln, rules and versions unchanged) returned 85, 89 and 93 findings, with individual findings appearing and disappearing between runs. Differences between two baseline runs in section 8 other than OSV are of this kind. Treat small Semgrep differences (a few findings in a file) as noise, and repeat a run several times before claiming that a rule change moved a number.
- Section 8 shows OSV differing between run 1 and run 2 because run 1 scanned inside a gitignored folder (OSV skipped every manifest). Run 1 is kept only as evidence of that and is not the baseline.
- Semgrep registry packs are downloaded at scan time and OSV is queried live. Both drift; the pack hashes above show whether a rerun used the same rules.
- The 8 application sources (dvna, nodegoat, pygoat, ...) deliberately contain many bugs but have no labels yet, so only finding counts are given for them.
- Scores in `ScanResult` are not part of this baseline.
