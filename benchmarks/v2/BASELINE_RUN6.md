# AegisScan v2 baseline (static mode)

Recorded 2026-12-05T17:31:39+00:00 on `benchmark-credibility` at commit `f8e04868af`. Mode: static-only, privacy=standard, no LLM. No detection rule was changed to produce these numbers.

> **Run 6: gosec added (Go), no rule change otherwise.** Recorded with the gosec integration still uncommitted on top of `f8e0486`. Combined is **6 of 28** (run 5: 4 of 28) and `combined_vuln` (without audit notes) is **3 of 28** (run 5: 2 of 28). Both new hits are Go pairs found by gosec; only 8 of the 28 pairs are Go, so this signal is small. Checked by hand:
>
> - **goutil-fx2v: a real hit.** gosec G305 "File traversal when extracting zip/tar archive" fires on `fullPath := filepath.Join(targetDir, file.Name)` (vulnerable line 320), the zip-slip the advisory describes. It is a vulnerability finding, not an audit note, so it also raises `combined_vuln`. It is not "gone in fixed code": the fix adds a `strings.Contains(file.Name, "..")` check that gosec cannot see, so G305 still fires on the fixed line.
> - **oras-g5v4: a weak hit.** The matching finding is a G304 audit note ("Potential file inclusion via variable", CWE-22) on `os.OpenFile(path, ...)` in `writeFile` (vulnerable line 136). The weakness class matches and that call is where a traversed path is finally written, but it lands inside the +/-3 line window only because the fix inserted a new helper right after line 133. It does not point at the flawed name check (lines 104-112). Count it as a weakness-class match at a coincidental location; it adds to `combined` only.
> - gosec hits none of the other six Go pairs (nebula-mesh, rclone, dpanel, oras-go, skipper, gogs).
>
> **Runner bug found and fixed during this run.** The first pass marked nebula-mesh (both sides) and oras-g5v4-vuln as `incomplete` ("unreadable report"). Cause: with `-quiet`, gosec prints nothing at all when it has no issues, and the runner read the empty output as a broken report. `-quiet` was removed (regression test added) and only those three checkouts were rescanned; the other 61 come from the same runner otherwise. The scan was also interrupted once and resumed (`--resume`).
>
> **Known limit.** The runner forbids module downloads (`GOPROXY=off`), and the benchmark checkouts are sparse, so most Go projects here type-check only partly (nebula-mesh: 11 files with type errors). gosec then skips its SSA taint rules (G7xx) for those packages and only its pattern rules run. Go results are therefore a floor.
>
> Section 8 differences against run 5 other than gosec are OSV's live database and Semgrep's known run-to-run variation.

## 1. What this baseline is, and is not

- **Precision, recall and false-positive rate against human labels are NOT reported.** No label file is frozen: `benchmarks/v2/labels/` holds only the schema and guide, and the annotation database has 360 pooled locations with 0 reviews. The spec requires a person to decide every label, so nothing was labelled for this run (an AI-written label set was the weakness of the earlier held-out check).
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

### Counting rules for cases that are not misses

- **Unsupported language:** a pair whose listed files a tool cannot analyse (Bandit reads Python only; Semgrep is limited to the languages its packs and local rules cover) is `n/a` for that tool and left out of its denominator. It is not a false negative.
- **Failed or incomplete scan:** if a tool timed out, was missing, or produced an unreadable report on either side of a pair, the pair is `incomplete` for that tool and left out. A failed source scan removes the pair from every row and is listed in section 6.
- **Unreviewed findings:** a finding in code the fix did not touch is neither a false positive nor a true positive. It stays unlabelled until a person reviews it.

## 3. Fix-region detection on the 28 vulnerability/fix pairs

| Scope | Pairs scored | Not applicable | Tool incomplete | Region hit (+/-3 lines) | Hit rate (95% Wilson) | Hit, exact lines only | Hit and gone in fixed code |
|---|---:|---:|---:|---:|---:|---:|---:|
| bandit | 5 | 23 | 0 | 1 | 20% (4%-62%) | 1 | 1 |
| semgrep | 28 | 0 | 0 | 3 | 11% (4%-27%) | 3 | 2 |
| gosec | 8 | 20 | 0 | 2 | 25% (7%-59%) | 1 | 1 |
| gitleaks | 28 | 0 | 0 | 0 | 0% (0%-12%) | 0 | 0 |
| combined | 28 | 0 | 0 | 6 | 21% (10%-40%) | 5 | 4 |
| combined_vuln | 28 | 0 | 0 | 3 | 11% (4%-27%) | 3 | 1 |

`Hit and gone in fixed code` counts pairs where the tool flagged the vulnerable lines and no same-tool finding remains at the matching fixed lines. That is the strongest label-free evidence that a finding was about the fixed bug. Gitleaks and OSV are not expected to find these bugs (secrets and known-CVE dependencies). `combined_vuln` is `combined` without audit notes (a dangerous API flagged by its presence, `scanner/static_analysis/audit.py`): the gap between the two rows is how many real bugs were caught only by audit rules.

### By language

Language of the pair's first listed file. Small groups: read the interval, not the rate.

| Language | Pairs | combined hit | combined (95% Wilson) | combined_vuln hit | combined_vuln (95% Wilson) |
|---|---:|---:|---:|---:|---:|
| go | 8 | 2 | 25% (7%-59%) | 1 | 12% (2%-47%) |
| java | 2 | 0 | 0% (0%-66%) | 0 | 0% (0%-66%) |
| javascript | 5 | 1 | 20% (4%-62%) | 1 | 20% (4%-62%) |
| php | 4 | 0 | 0% (0%-49%) | 0 | 0% (0%-49%) |
| python | 5 | 1 | 20% (4%-62%) | 0 | 0% (0%-43%) |
| typescript | 4 | 2 | 50% (15%-85%) | 1 | 25% (5%-70%) |

### Per pair

| Pair | Changed hunks | Share of listed-file lines inside a hunk | bandit | semgrep | gosec | gitleaks | combined | combined_vuln |
|---|---:|---:|:--:|:--:|:--:|:--:|:--:|:--:|
| elfinder-7q88 | 4 | 0% | n/a | - | n/a | - | - | - |
| basic-ftp-5rq4 | 2 | 0% | n/a | hit | n/a | - | hit | hit |
| nebula-mesh-7rx3 | 2 | 2% | n/a | - | - | - | - | - |
| oras-g5v4 | 4 | 4% | n/a | - | hit, fixed | - | hit, fixed | - |
| node-dns-sync-wh69 | 2 | 10% | n/a | - | n/a | - | - | - |
| agentscope-c4cc | 1 | 0% | - | - | n/a | - | - | - |
| rclone-2m8m | 2 | 0% | n/a | - | - | - | - | - |
| dpanel-vh2x | 4 | 10% | n/a | - | - | - | - | - |
| osm-static-maps-pxcf | 3 | 16% | n/a | - | n/a | - | - | - |
| goutil-fx2v | 3 | 2% | n/a | - | hit | - | hit | hit |
| oras-go-jxpm | 3 | 0% | n/a | - | - | - | - | - |
| suricata-update-7c4h | 4 | 1% | hit, fixed | - | n/a | - | hit, fixed | - |
| skipper-f2rj | 7 | 1% | n/a | - | - | - | - | - |
| kestra-34pm | 1 | 3% | n/a | - | n/a | - | - | - |
| openclaw-f6pf | 4 | 3% | n/a | - | n/a | - | - | - |
| logkitty-v8v8 | 4 | 9% | n/a | hit, fixed | n/a | - | hit, fixed | - |
| piccolo-admin-pmww | 3 | 1% | - | - | n/a | - | - | - |
| calibre-web-h65g | 2 | 0% | - | - | n/a | - | - | - |
| xwiki-commons-pv7v | 3 | 1% | n/a | - | n/a | - | - | - |
| vertx-web-vjw7 | 4 | 1% | n/a | - | n/a | - | - | - |
| html2pdf-js-w8x4 | 2 | 19% | n/a | hit, fixed | n/a | - | hit, fixed | hit, fixed |
| powerline-gitstatus-w67g | 2 | 1% | - | - | n/a | - | - | - |
| cyberchef-h4hv | 14 | 16% | n/a | - | n/a | - | - | - |
| laravel-mediable-xv8g | 1 | 7% | n/a | - | n/a | - | - | - |
| framework-7fm6 | 4 | 0% | n/a | - | n/a | - | - | - |
| yeswiki-wphc | 8 | 1% | n/a | - | n/a | - | - | - |
| codeigniter4-2gr4 | 1 | 0% | n/a | - | n/a | - | - | - |
| gogs-r7j8 | 3 | 1% | n/a | - | - | - | - | - |

A high share means the fix rewrote much of the listed files, so a hit there is weaker evidence.

## 4. Findings per tool (all 64 checkouts)

| Tool | Findings | Critical | High | Medium | Low | Info |
|---|---:|---:|---:|---:|---:|---:|
| bandit | 396 | 0 | 46 | 128 | 222 | 0 |
| semgrep | 918 | 0 | 223 | 676 | 8 | 11 |
| gosec | 125 | 0 | 10 | 115 | 0 | 0 |
| gitleaks | 3689 | 4 | 3427 | 258 | 0 | 0 |
| osv | 4228 | 297 | 1690 | 1978 | 263 | 0 |
| aegis-opt | 428 | 0 | 0 | 44 | 384 | 0 |
| combined | 6094 | 116 | 4048 | 1288 | 635 | 7 |

`combined` is the pipeline output after deduplication and correlation; it is not the sum of the rows above it.

### Where each tool's findings come from

Totals can be dominated by one file. These are the three largest single-file contributions per tool. They are observations about concentration, not verdicts: nothing here is labelled a false positive.

| Tool | Largest contributors (source: file, findings, share of the tool's total) |
|---|---|
| bandit | piccolo-admin-pmww-vuln: `piccolo_admin/translations/data.py` (13, 3%); piccolo-admin-pmww-fix: `piccolo_admin/translations/data.py` (13, 3%); pygoat: `dockerized_labs/sec_misconfig/app.py` (12, 3%) |
| semgrep | dvws-node: `src/controllers/users.js` (18, 2%); pygoat: `dockerized_labs/auth_failure_lab/app.py` (17, 2%); vulnerable-flask-app: `app/app.py` (15, 2%) |
| gosec | goutil-fx2v-vuln: `fsutil/operate.go` (11, 9%); goutil-fx2v-fix: `fsutil/operate.go` (11, 9%); rclone-2m8m-vuln: `backend/sftp/sftp.go` (8, 6%) |
| gitleaks | openclaw-f6pf-vuln: `.secrets.baseline` (1648, 45%); openclaw-f6pf-fix: `.secrets.baseline` (1648, 45%); oras-go-jxpm-vuln: `registry/remote/credentials/internal/config/config_test.go` (25, 1%) |
| osv | pygoat: `requirements.txt` (350, 8%); nodegoat: `package-lock.json` (343, 8%); cyberchef-h4hv-vuln: `package-lock.json` (251, 6%) |
| aegis-opt | framework-7fm6-vuln: `internal.js` (12, 3%); framework-7fm6-fix: `internal.js` (12, 3%); cyberchef-h4hv-vuln: `src/core/operations/JSONBeautify.mjs` (10, 2%) |

## 5. Per source

| Source | Role | Code files | Code lines | Status | Seconds | bandit | semgrep | gosec | gitleaks | osv | aegis-opt | combined |
|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| dvna | app | 14 | 771 | ok | 23.4 | 0 | 24 | 0 | 0 | 0 | 0 | 10 |
| nodegoat | app | 50 | 3814 | ok | 24.6 | 0 | 53 | 0 | 4 | 343 | 0 | 122 |
| pygoat | app | 118 | 8759 | ok | 39.0 | 130 | 186 | 0 | 22 | 1019 | 3 | 323 |
| dvpwa | app | 25 | 10685 | ok | 78.6 | 2 | 2 | 0 | 0 | 0 | 0 | 2 |
| dsvw | app | 6 | 1263 | ok | 21.8 | 20 | 10 | 0 | 1 | 0 | 1 | 29 |
| dvws-node | app | 73 | 6141 | ok | 31.0 | 0 | 53 | 0 | 63 | 108 | 0 | 140 |
| vulpy | app | 63 | 2405 | ok | 18.1 | 51 | 22 | 0 | 1 | 0 | 6 | 71 |
| vulnerable-flask-app | app | 4 | 647 | ok | 57.7 | 18 | 25 | 0 | 2 | 128 | 0 | 53 |
| elfinder-7q88-vuln | vulnerable | 34 | 30660 | ok | 40.2 | 0 | 1 | 0 | 0 | 0 | 2 | 3 |
| elfinder-7q88-fix | fixed | 34 | 30672 | ok | 39.9 | 0 | 1 | 0 | 0 | 0 | 2 | 3 |
| basic-ftp-5rq4-vuln | vulnerable | 15 | 2516 | ok | 22.3 | 0 | 2 | 0 | 1 | 40 | 0 | 14 |
| basic-ftp-5rq4-fix | fixed | 15 | 2522 | ok | 21.2 | 0 | 2 | 0 | 1 | 40 | 0 | 14 |
| nebula-mesh-7rx3-vuln | vulnerable | 74 | 13692 | ok | 28.1 | 0 | 0 | 0 | 3 | 43 | 0 | 9 |
| nebula-mesh-7rx3-fix | fixed | 74 | 13738 | ok | 28.7 | 0 | 0 | 0 | 3 | 43 | 0 | 9 |
| oras-g5v4-vuln | vulnerable | 19 | 2031 | ok | 28.8 | 0 | 1 | 13 | 0 | 183 | 0 | 31 |
| oras-g5v4-fix | fixed | 19 | 2068 | ok | 21.0 | 0 | 1 | 14 | 0 | 183 | 0 | 32 |
| node-dns-sync-wh69-vuln | vulnerable | 2 | 44 | ok | 23.4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| node-dns-sync-wh69-fix | fixed | 2 | 62 | ok | 21.1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| agentscope-c4cc-vuln | vulnerable | 41 | 17698 | ok | 46.0 | 14 | 45 | 0 | 0 | 0 | 6 | 58 |
| agentscope-c4cc-fix | fixed | 41 | 17703 | ok | 38.2 | 14 | 44 | 0 | 0 | 0 | 6 | 57 |
| rclone-2m8m-vuln | vulnerable | 11 | 4206 | ok | 20.7 | 0 | 2 | 9 | 31 | 19 | 0 | 50 |
| rclone-2m8m-fix | fixed | 11 | 4239 | ok | 18.8 | 0 | 2 | 9 | 31 | 19 | 0 | 50 |
| dpanel-vh2x-vuln | vulnerable | 14 | 4039 | ok | 65.3 | 0 | 0 | 5 | 0 | 75 | 0 | 20 |
| dpanel-vh2x-fix | fixed | 14 | 4048 | ok | 75.5 | 0 | 0 | 5 | 0 | 75 | 0 | 20 |
| osm-static-maps-pxcf-vuln | vulnerable | 4 | 527 | ok | 18.2 | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| osm-static-maps-pxcf-fix | fixed | 4 | 546 | ok | 17.5 | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| goutil-fx2v-vuln | vulnerable | 19 | 2124 | ok | 21.1 | 0 | 1 | 17 | 0 | 26 | 0 | 20 |
| goutil-fx2v-fix | fixed | 19 | 2132 | ok | 14.6 | 0 | 1 | 17 | 0 | 26 | 0 | 20 |
| oras-go-jxpm-vuln | vulnerable | 78 | 39827 | ok | 19.2 | 0 | 1 | 6 | 102 | 0 | 0 | 109 |
| oras-go-jxpm-fix | fixed | 78 | 39908 | ok | 18.6 | 0 | 1 | 6 | 102 | 0 | 0 | 109 |
| suricata-update-7c4h-vuln | vulnerable | 27 | 5886 | ok | 16.8 | 28 | 6 | 0 | 0 | 0 | 0 | 27 |
| suricata-update-7c4h-fix | fixed | 27 | 5886 | ok | 16.8 | 24 | 6 | 0 | 0 | 0 | 0 | 23 |
| skipper-f2rj-vuln | vulnerable | 39 | 13635 | ok | 33.9 | 0 | 4 | 4 | 0 | 109 | 0 | 23 |
| skipper-f2rj-fix | fixed | 39 | 13614 | ok | 25.3 | 0 | 4 | 4 | 0 | 109 | 0 | 23 |
| kestra-34pm-vuln | vulnerable | 46 | 3030 | ok | 19.2 | 0 | 5 | 0 | 3 | 220 | 0 | 52 |
| kestra-34pm-fix | fixed | 46 | 3030 | ok | 18.1 | 0 | 5 | 0 | 3 | 220 | 0 | 52 |
| openclaw-f6pf-vuln | vulnerable | 95 | 11002 | ok | 25.9 | 0 | 14 | 0 | 1649 | 0 | 0 | 1660 |
| openclaw-f6pf-fix | fixed | 95 | 11047 | ok | 27.4 | 0 | 14 | 0 | 1649 | 0 | 0 | 1660 |
| logkitty-v8v8-vuln | vulnerable | 10 | 813 | ok | 13.3 | 0 | 3 | 0 | 0 | 96 | 0 | 42 |
| logkitty-v8v8-fix | fixed | 10 | 816 | ok | 14.7 | 0 | 1 | 0 | 0 | 96 | 0 | 40 |
| piccolo-admin-pmww-vuln | vulnerable | 12 | 3780 | ok | 16.9 | 24 | 0 | 0 | 2 | 0 | 0 | 26 |
| piccolo-admin-pmww-fix | fixed | 12 | 3787 | ok | 15.0 | 24 | 0 | 0 | 2 | 0 | 0 | 26 |
| calibre-web-h65g-vuln | vulnerable | 239 | 149559 | ok | 101.3 | 21 | 116 | 0 | 4 | 2 | 31 | 164 |
| calibre-web-h65g-fix | fixed | 239 | 149559 | ok | 164.4 | 22 | 112 | 0 | 4 | 2 | 31 | 162 |
| xwiki-commons-pv7v-vuln | vulnerable | 32 | 5410 | ok | 17.6 | 0 | 9 | 0 | 0 | 1 | 0 | 10 |
| xwiki-commons-pv7v-fix | fixed | 32 | 5421 | ok | 14.2 | 0 | 9 | 0 | 0 | 1 | 0 | 10 |
| vertx-web-vjw7-vuln | vulnerable | 65 | 8549 | ok | 14.9 | 0 | 3 | 0 | 0 | 0 | 0 | 2 |
| vertx-web-vjw7-fix | fixed | 65 | 8552 | ok | 12.9 | 0 | 3 | 0 | 0 | 0 | 0 | 2 |
| html2pdf-js-w8x4-vuln | vulnerable | 9 | 1195 | ok | 13.5 | 0 | 2 | 0 | 0 | 129 | 0 | 33 |
| html2pdf-js-w8x4-fix | fixed | 9 | 1192 | ok | 16.1 | 0 | 1 | 0 | 0 | 129 | 0 | 32 |
| powerline-gitstatus-w67g-vuln | vulnerable | 3 | 221 | ok | 17.6 | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| powerline-gitstatus-w67g-fix | fixed | 3 | 221 | ok | 18.7 | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| cyberchef-h4hv-vuln | vulnerable | 488 | 58143 | ok | 28.0 | 0 | 26 | 0 | 3 | 251 | 144 | 226 |
| cyberchef-h4hv-fix | fixed | 488 | 58143 | ok | 20.4 | 0 | 26 | 0 | 3 | 251 | 144 | 226 |
| laravel-mediable-xv8g-vuln | vulnerable | 12 | 4320 | ok | 13.1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| laravel-mediable-xv8g-fix | fixed | 12 | 4323 | ok | 15.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| framework-7fm6-vuln | vulnerable | 19 | 54289 | ok | 67.6 | 0 | 21 | 0 | 0 | 0 | 26 | 42 |
| framework-7fm6-fix | fixed | 19 | 54293 | ok | 97.8 | 0 | 28 | 0 | 0 | 0 | 26 | 49 |
| yeswiki-wphc-vuln | vulnerable | 12 | 5304 | ok | 44.9 | 0 | 4 | 0 | 0 | 67 | 0 | 28 |
| yeswiki-wphc-fix | fixed | 12 | 5305 | ok | 27.3 | 0 | 4 | 0 | 0 | 67 | 0 | 28 |
| codeigniter4-2gr4-vuln | vulnerable | 31 | 11423 | ok | 21.0 | 0 | 2 | 0 | 0 | 0 | 0 | 1 |
| codeigniter4-2gr4-fix | fixed | 31 | 11430 | ok | 26.4 | 0 | 2 | 0 | 0 | 0 | 0 | 1 |
| gogs-r7j8-vuln | vulnerable | 20 | 6973 | ok | 68.0 | 0 | 2 | 8 | 0 | 54 | 0 | 19 |
| gogs-r7j8-fix | fixed | 20 | 6982 | ok | 32.2 | 0 | 2 | 8 | 0 | 54 | 0 | 19 |

## 6. Failed, partial and skipped

None. Every tool ran to completion on every source and every pair was analysed.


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
| aegisscan | f8e0486 |
| Manifest sha256 | `12250ccd6c66e820dd4060c8c411373c3f89f88b9615e52cc8f4336c19b75366` |
| local rules `csharp_security.yml` | `d21f8d0a704d2d28...` |
| local rules `go_security.yml` | `053df0381a24e934...` |
| local rules `java_security.yml` | `71db5cc17c6e83a8...` |
| local rules `js_security.yml` | `25fd9729ae6ceffa...` |
| local rules `php_security.yml` | `e8869773c135b651...` |
| local rules `python_security.yml` | `ad3ca3e7b77b3e53...` |
| Semgrep pack `p/python` | `de5bc79d074c3b41...` (502198 bytes) |
| Semgrep pack `p/javascript` | `745b13761f38588a...` (221296 bytes) |
| Semgrep pack `p/owasp-top-ten` | `983513761ad687c4...` (1499313 bytes) |
| Semgrep pack `p/security-audit` | `6d2f9a77b0372395...` (492566 bytes) |
| Semgrep pack `p/nodejsscan` | `2b224f745f11f624...` (228759 bytes) |
| Uncommitted changes at run time | 10 path(s), listed in results.json |

To repeat: fetch the sources (`python benchmarks/v2/tools/fetch.py`), copy or fetch them to a folder **outside** any git repository that ignores it, then `python benchmarks/v2/tools/baseline.py --cache <that folder>`. Compare with an earlier run using `--compare-run <earlier run folder>`.

## 8. Reproducibility

Compared with an earlier run of the same sources: 35 of 64 sources produced exactly the same findings (same tool, file, line range and issue).

- dvpwa: 0 only in this run, 14 only in the earlier run ({'semgrep': 14})
- oras-g5v4-vuln: 13 only in this run, 0 only in the earlier run ({'gosec': 13})
- oras-g5v4-fix: 14 only in this run, 0 only in the earlier run ({'gosec': 14})
- rclone-2m8m-vuln: 9 only in this run, 0 only in the earlier run ({'gosec': 9})
- rclone-2m8m-fix: 9 only in this run, 0 only in the earlier run ({'gosec': 9})
- dpanel-vh2x-vuln: 5 only in this run, 0 only in the earlier run ({'gosec': 5})
- dpanel-vh2x-fix: 5 only in this run, 0 only in the earlier run ({'gosec': 5})
- goutil-fx2v-vuln: 17 only in this run, 0 only in the earlier run ({'gosec': 17})
- goutil-fx2v-fix: 17 only in this run, 0 only in the earlier run ({'gosec': 17})
- oras-go-jxpm-vuln: 6 only in this run, 0 only in the earlier run ({'gosec': 6})
- oras-go-jxpm-fix: 6 only in this run, 0 only in the earlier run ({'gosec': 6})
- skipper-f2rj-vuln: 4 only in this run, 0 only in the earlier run ({'gosec': 4})
- skipper-f2rj-fix: 4 only in this run, 0 only in the earlier run ({'gosec': 4})
- kestra-34pm-vuln: 14 only in this run, 0 only in the earlier run ({'osv': 14})
- kestra-34pm-fix: 14 only in this run, 0 only in the earlier run ({'osv': 14})
- logkitty-v8v8-vuln: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- logkitty-v8v8-fix: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- calibre-web-h65g-vuln: 9 only in this run, 4 only in the earlier run ({'semgrep': 13})
- calibre-web-h65g-fix: 0 only in this run, 15 only in the earlier run ({'semgrep': 15})
- html2pdf-js-w8x4-vuln: 3 only in this run, 0 only in the earlier run ({'osv': 3})
- html2pdf-js-w8x4-fix: 3 only in this run, 0 only in the earlier run ({'osv': 3})
- cyberchef-h4hv-vuln: 7 only in this run, 0 only in the earlier run ({'osv': 7})
- cyberchef-h4hv-fix: 7 only in this run, 0 only in the earlier run ({'osv': 7})
- framework-7fm6-vuln: 0 only in this run, 9 only in the earlier run ({'semgrep': 9})
- framework-7fm6-fix: 0 only in this run, 2 only in the earlier run ({'semgrep': 2})
- yeswiki-wphc-vuln: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- yeswiki-wphc-fix: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- gogs-r7j8-vuln: 8 only in this run, 0 only in the earlier run ({'gosec': 8})
- gogs-r7j8-fix: 8 only in this run, 0 only in the earlier run ({'gosec': 8})

## 9. Limitations

- No human labels, so no precision, recall or false-positive rate. The fix-region rate above is a different quantity and must not be quoted as either.
- Pair checkouts are sparse: only the directories of each advisory's listed files were fetched. Cross-file flows that leave those directories cannot be seen, so these pairs under-test cross-file analysis.
- 28 pairs is a small sample: the Wilson interval on a hit rate is wide, and the advisories skew to the languages that have GitHub advisories with a clean fix commit.
- Region hits count any security finding near a changed line. They do not check the CWE, and a nearby but unrelated finding would count.
- Semgrep is not deterministic. Three consecutive Semgrep runs on the same folder (calibre-web-h65g-vuln, rules and versions unchanged) returned 85, 89 and 93 findings, with individual findings appearing and disappearing between runs. Differences between two baseline runs in section 8 other than OSV are of this kind. Treat small Semgrep differences (a few findings in a file) as noise, and repeat a run several times before claiming that a rule change moved a number.
- Section 8 shows OSV differing between run 1 and run 2 because run 1 scanned inside a gitignored folder (OSV skipped every manifest). Run 1 is kept only as evidence of that and is not the baseline.
- Semgrep registry packs are downloaded at scan time and OSV is queried live. Both drift; the pack hashes above show whether a rerun used the same rules.
- The 8 application sources (dvna, nodegoat, pygoat, ...) deliberately contain many bugs but have no labels yet, so only finding counts are given for them.
- Scores in `ScanResult` are not part of this baseline.
