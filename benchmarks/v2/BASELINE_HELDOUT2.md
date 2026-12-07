# AegisScan v2 baseline (static mode) - held-out pairs

> **Held-out set.** These pairs were chosen by fixed rules before any scan and are never used to choose a rule change. Every scoring is logged in `benchmarks/v2/HELDOUT_PAIRS_LOG.md`.

> **Second held-out scoring (2026-12-06), after gosec (`ee82d56`) and the JS parameter taint rule (`8cc6f48`).** First scoring: `BASELINE_HELDOUT.md` (kept unchanged). Logged in `HELDOUT_PAIRS_LOG.md`.
>
> **Combined 10 of 75 (13%, 95% CI 7-23%), was 8 of 75 (11%, 6-20%). Without audit notes 4 of 75 (5%, 2-13%), was 3 of 75.** The intervals overlap almost completely: this is not a measurable improvement in detection. Every earlier hit is unchanged; three pairs changed, each checked by hand:
>
> - **ekuiper-526j (Go, SQL injection via a table name): weakness matches, right line, audit note.** gosec G201 "SQL string formatting" fires on `fmt.Sprintf("SELECT key FROM %s ...", table)` (vulnerable line 162), the line the advisory is about. It stays in the fixed code because the fix adds an `isValidTableName` guard gosec cannot see.
> - **apko-5g94 (Go, path traversal): weakness matches, weak evidence, audit note.** gosec G304 fires on `os.OpenFile(filepath.Join(f.base, name), ...)`, the call the fix wraps. But G304 flags every file operation and the fix touched 26 hunks in that file, so a hit was close to certain.
> - **argos-javascript-4x45: relabel, not a new detection.** Already caught by an audit rule; the new JS parameter taint rule now also reports it as a vulnerability (gone in the fixed code). That is the only change in `combined_vuln`, as predicted from the dev pairs.
>
> Go: 2 of 15 combined (was 0), 0 of 15 without audit notes. Both Go hits are presence-only audit notes; gosec's taint rules (G7xx) found nothing, partly because module downloads are off and these sparse checkouts type-check only partly.
>
> ibc-go-33cr: OSV timed out on both sides (dependency scanning only; the pair is still scored for the code tools).

Recorded 2026-12-06T03:47:01+00:00 on `benchmark-credibility` at commit `8cc6f489ce`. Mode: static-only, privacy=standard, no LLM. No detection rule was changed to produce these numbers.

## 1. What this baseline is, and is not

- **Precision, recall and false-positive rate against human labels are NOT reported.** No label file is frozen: `benchmarks/v2/labels/` holds only the schema and guide, and the annotation database has 360 pooled locations with 0 reviews. The spec requires a person to decide every label, so nothing was labelled for this run (an AI-written label set was the weakness of the earlier held-out check).
- What *is* measured: (a) raw output of every tool on all 150 pinned checkouts, (b) a label-free **fix-region detection rate** from the 75 advisory patches, (c) tool failures and timing.
- A **fix-region hit** means a tool reported a security finding on, or within 3 lines of, a line the fix commit changed. It is a detection rate on 75 known, since-fixed bugs. It is not recall over all bugs, it does not check that the finding names the right weakness, and a fix may also change lines unrelated to the vulnerability.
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

## 3. Fix-region detection on the 75 vulnerability/fix pairs

| Scope | Pairs scored | Not applicable | Tool incomplete | Region hit (+/-3 lines) | Hit rate (95% Wilson) | Hit, exact lines only | Hit and gone in fixed code |
|---|---:|---:|---:|---:|---:|---:|---:|
| bandit | 15 | 60 | 0 | 3 | 20% (7%-45%) | 3 | 3 |
| semgrep | 75 | 0 | 0 | 7 | 9% (5%-18%) | 7 | 4 |
| gosec | 15 | 60 | 0 | 2 | 13% (4%-38%) | 2 | 0 |
| gitleaks | 75 | 0 | 0 | 0 | 0% (0%-5%) | 0 | 0 |
| combined | 75 | 0 | 0 | 10 | 13% (7%-23%) | 10 | 5 |
| combined_vuln | 75 | 0 | 0 | 4 | 5% (2%-13%) | 4 | 2 |

`Hit and gone in fixed code` counts pairs where the tool flagged the vulnerable lines and no same-tool finding remains at the matching fixed lines. That is the strongest label-free evidence that a finding was about the fixed bug. Gitleaks and OSV are not expected to find these bugs (secrets and known-CVE dependencies). `combined_vuln` is `combined` without audit notes (a dangerous API flagged by its presence, `scanner/static_analysis/audit.py`): the gap between the two rows is how many real bugs were caught only by audit rules.

### By language

Language of the pair's first listed file. Small groups: read the interval, not the rate.

| Language | Pairs | combined hit | combined (95% Wilson) | combined_vuln hit | combined_vuln (95% Wilson) |
|---|---:|---:|---:|---:|---:|
| go | 15 | 2 | 13% (4%-38%) | 0 | 0% (0%-20%) |
| java | 15 | 2 | 13% (4%-38%) | 1 | 7% (1%-30%) |
| javascript | 6 | 1 | 17% (3%-56%) | 1 | 17% (3%-56%) |
| php | 14 | 1 | 7% (1%-32%) | 1 | 7% (1%-32%) |
| python | 15 | 3 | 20% (7%-45%) | 0 | 0% (0%-20%) |
| typescript | 10 | 1 | 10% (2%-40%) | 1 | 10% (2%-40%) |

### Per pair

| Pair | Changed hunks | Share of listed-file lines inside a hunk | bandit | semgrep | gosec | gitleaks | combined | combined_vuln |
|---|---:|---:|:--:|:--:|:--:|:--:|:--:|:--:|
| apko-5g94 | 26 | 6% | n/a | - | hit | - | hit | - |
| melange-qxx2 | 4 | 1% | n/a | - | - | - | - | - |
| soft-serve-3fvx | 1 | 1% | n/a | - | - | - | - | - |
| ibc-go-33cr | 1 | 2% | n/a | - | - | - | - | - |
| monitoring-f7cq | 2 | 2% | n/a | - | - | - | - | - |
| sftpgo-vj7w | 5 | 1% | n/a | - | - | - | - | - |
| mcp-toolbox-vwxw | 3 | 2% | n/a | - | - | - | - | - |
| ekuiper-526j | 5 | 4% | n/a | - | hit | - | hit | - |
| ech0-8mc6 | 3 | 2% | n/a | - | - | - | - | - |
| 3x-ui-jm48 | 5 | 2% | n/a | - | - | - | - | - |
| praktor-48v2 | 3 | 0% | n/a | - | - | - | - | - |
| navidrome-5wgp | 1 | 0% | n/a | - | - | - | - | - |
| perses-vr5f | 2 | 2% | n/a | - | - | - | - | - |
| seaweedfs-56wq | 2 | 0% | n/a | - | - | - | - | - |
| traefik-8rxv | 2 | 0% | n/a | - | - | - | - | - |
| hive-932v | 10 | 1% | n/a | - | n/a | - | - | - |
| incubator-seata-g358 | 2 | 9% | n/a | - | n/a | - | - | - |
| tika-p72g | 10 | 14% | n/a | - | n/a | - | - | - |
| appsmith-h8cj | 4 | 1% | n/a | - | n/a | - | - | - |
| djl-jcrp | 4 | 4% | n/a | - | n/a | - | - | - |
| cloudbees-jenkins-advisor-plugin-xrpq | 7 | 4% | n/a | - | n/a | - | - | - |
| mpxj-5vvx | 6 | 1% | n/a | hit, fixed | n/a | - | hit, fixed | hit, fixed |
| keycloak-cjm2 | 1 | 0% | n/a | - | n/a | - | - | - |
| emissary-3p24 | 5 | 0% | n/a | - | n/a | - | - | - |
| pf4j-5458 | 4 | 8% | n/a | - | n/a | - | - | - |
| powsybl-core-f5cx | 5 | 2% | n/a | hit | n/a | - | hit | - |
| spring-ai-7cj7 | 2 | 3% | n/a | - | n/a | - | - | - |
| spring-framework-pc63 | 3 | 1% | n/a | - | n/a | - | - | - |
| spring-ws-2mpf | 7 | 6% | n/a | - | n/a | - | - | - |
| c3p0-5476 | 6 | 1% | n/a | - | n/a | - | - | - |
| azuracast-q4ph | 3 | 2% | n/a | - | n/a | - | - | - |
| bacula-web-hq25 | 2 | 1% | n/a | - | n/a | - | - | - |
| ezplatform-richtext-2jqj | 4 | 14% | n/a | - | n/a | - | - | - |
| grav-plugin-form-w4rc | 2 | 0% | n/a | - | n/a | - | - | - |
| ipl-web-55wf | 1 | 0% | n/a | - | n/a | - | - | - |
| mineadmin-59xm | 17 | 11% | n/a | - | n/a | - | - | - |
| neuron-ai-j8g6 | 1 | 1% | n/a | - | n/a | - | - | - |
| nukeviet-64rr | 5 | 0% | n/a | - | n/a | - | - | - |
| connect-cms-cmfh | 1 | 0% | n/a | - | n/a | - | - | - |
| phpcsutils-r6hr | 3 | 1% | n/a | hit | n/a | - | hit | hit |
| php-weasyprint-2fmj | 3 | 1% | n/a | - | n/a | - | - | - |
| mediawiki-extensions-shortdescription-p85q | 1 | 9% | n/a | - | n/a | - | - | - |
| php-textile-95m2 | 1 | 0% | n/a | - | n/a | - | - | - |
| commonmark-f8fg | 5 | 4% | n/a | - | n/a | - | - | - |
| phpmyfaq-289f | 5 | 15% | n/a | - | n/a | - | - | - |
| claude-agent-sdk-python-h4mw | 3 | 0% | - | - | n/a | - | - | - |
| airflow-v3mh | 1 | 0% | - | - | n/a | - | - | - |
| changedetection-io-25g8 | 13 | 7% | - | - | n/a | - | - | - |
| smolagents-6v92 | 3 | 3% | - | - | n/a | - | - | - |
| lmdeploy-2vh9 | 5 | 15% | - | - | n/a | - | - | - |
| agixt-5gfj | 4 | 0% | - | - | n/a | - | - | - |
| pyjwt-9v7f | 2 | 2% | hit, fixed | hit, fixed | n/a | - | hit, fixed | - |
| flask-reuploaded-65mp | 6 | 3% | - | - | n/a | - | - | - |
| mistune-h7ww | 9 | 34% | - | - | n/a | - | - | - |
| mem0-7587 | 18 | 4% | hit, fixed | - | n/a | - | hit, fixed | - |
| mindsdb-4894 | 51 | 22% | - | - | n/a | - | - | - |
| plotai-2hmp | 1 | 6% | hit, fixed | hit, fixed | n/a | - | hit, fixed | - |
| compliance-trestle-h47f | 12 | 3% | - | - | n/a | - | - | - |
| vllm-2pc9 | 5 | 1% | - | - | n/a | - | - | - |
| nicegui-hxp3 | 1 | 1% | - | - | n/a | - | - | - |
| argos-javascript-4x45 | 5 | 5% | n/a | hit, fixed | n/a | - | hit, fixed | hit, fixed |
| aws-cdk-vcrf | 2 | 0% | n/a | - | n/a | - | - | - |
| toml-node-h895 | 25 | 48% | n/a | - | n/a | - | - | - |
| swig-2mf3 | 4 | 10% | n/a | - | n/a | - | - | - |
| clasp-hqjg | 6 | 2% | n/a | - | n/a | - | - | - |
| isomorphic-git-6fxm | 2 | 2% | n/a | - | n/a | - | - | - |
| hashi-vault-js-g956 | 50 | 1% | n/a | - | n/a | - | - | - |
| logto-rxjr | 5 | 18% | n/a | - | n/a | - | - | - |
| mobile-mcp-3p2m | 7 | 1% | n/a | - | n/a | - | - | - |
| defaults-deep-mj3g | 2 | 2% | n/a | - | n/a | - | - | - |
| js-object-utilities-hpqf | 2 | 21% | n/a | - | n/a | - | - | - |
| mcp-package-docs-vf9j | 11 | 1% | n/a | - | n/a | - | - | - |
| js-toml-65fc | 5 | 2% | n/a | - | n/a | - | - | - |
| tinypool-5gmw | 1 | 0% | n/a | - | n/a | - | - | - |
| ghost-347q | 3 | 1% | n/a | hit | n/a | - | hit | hit |

A high share means the fix rewrote much of the listed files, so a hit there is weaker evidence.

## 4. Findings per tool (all 150 checkouts)

| Tool | Findings | Critical | High | Medium | Low | Info |
|---|---:|---:|---:|---:|---:|---:|
| bandit | 2292 | 0 | 34 | 1402 | 856 | 0 |
| semgrep | 317 | 0 | 99 | 184 | 4 | 30 |
| gosec | 182 | 0 | 20 | 162 | 0 | 0 |
| gitleaks | 232 | 2 | 176 | 54 | 0 | 0 |
| osv | 11252 | 574 | 4868 | 4872 | 938 | 0 |
| aegis-opt | 936 | 0 | 0 | 222 | 714 | 0 |
| combined | 5739 | 258 | 1317 | 2562 | 1578 | 24 |

`combined` is the pipeline output after deduplication and correlation; it is not the sum of the rows above it.

### Where each tool's findings come from

Totals can be dominated by one file. These are the three largest single-file contributions per tool. They are observations about concentration, not verdicts: nothing here is labelled a false positive.

| Tool | Largest contributors (source: file, findings, share of the tool's total) |
|---|---|
| bandit | agixt-5gfj-vuln: `agixt/cli.py` (74, 3%); agixt-5gfj-fix: `agixt/cli.py` (74, 3%); agixt-5gfj-vuln: `agixt/extensions/microsoft.py` (69, 3%) |
| semgrep | changedetection-io-25g8-vuln: `changedetectionio/flask_app.py` (10, 3%); changedetection-io-25g8-fix: `changedetectionio/flask_app.py` (10, 3%); argos-javascript-4x45-vuln: `packages/core/src/ci-environment/git.ts` (8, 2%) |
| gosec | 3x-ui-jm48-vuln: `internal/web/service/server.go` (14, 8%); 3x-ui-jm48-fix: `internal/web/service/server.go` (14, 8%); apko-5g94-vuln: `pkg/apk/fs/rwosfs.go` (6, 3%) |
| gitleaks | seaweedfs-56wq-vuln: `weed/s3api/auto_signature_v4_test.go` (20, 9%); seaweedfs-56wq-fix: `weed/s3api/auto_signature_v4_test.go` (20, 9%); navidrome-5wgp-vuln: `persistence/user_repository_test.go` (14, 6%) |
| osv | airflow-v3mh-vuln: `uv.lock` (450, 4%); airflow-v3mh-fix: `uv.lock` (450, 4%); mem0-7587-vuln: `poetry.lock` (448, 4%) |
| aegis-opt | agixt-5gfj-vuln: `agixt/Interactions.py` (56, 6%); agixt-5gfj-fix: `agixt/Interactions.py` (56, 6%); agixt-5gfj-vuln: `agixt/XT.py` (35, 4%) |

## 5. Per source

| Source | Role | Code files | Code lines | Status | Seconds | bandit | semgrep | gosec | gitleaks | osv | aegis-opt | combined |
|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| apko-5g94-vuln | vulnerable | 10 | 3068 | ok | 11.1 | 0 | 0 | 9 | 0 | 73 | 0 | 27 |
| apko-5g94-fix | fixed | 10 | 3263 | ok | 9.7 | 0 | 0 | 9 | 0 | 73 | 0 | 27 |
| melange-qxx2-vuln | vulnerable | 26 | 7568 | ok | 74.8 | 0 | 0 | 8 | 0 | 167 | 0 | 31 |
| melange-qxx2-fix | fixed | 27 | 7945 | ok | 48.5 | 0 | 0 | 8 | 0 | 167 | 0 | 31 |
| soft-serve-3fvx-vuln | vulnerable | 2 | 386 | ok | 10.6 | 0 | 1 | 0 | 0 | 50 | 0 | 9 |
| soft-serve-3fvx-fix | fixed | 2 | 393 | ok | 9.9 | 0 | 1 | 0 | 0 | 50 | 0 | 9 |
| ibc-go-33cr-vuln | vulnerable | 59 | 15351 | partial | 180.0 | 0 | 3 | 0 | 0 | 0 | 0 | 3 |
| ibc-go-33cr-fix | fixed | 59 | 15344 | partial | 325.6 | 0 | 3 | 0 | 0 | 0 | 0 | 3 |
| monitoring-f7cq-vuln | vulnerable | 3 | 348 | ok | 89.1 | 0 | 1 | 4 | 0 | 70 | 0 | 21 |
| monitoring-f7cq-fix | fixed | 3 | 349 | ok | 54.8 | 0 | 1 | 4 | 0 | 70 | 0 | 21 |
| sftpgo-vj7w-vuln | vulnerable | 16 | 18961 | ok | 36.5 | 0 | 2 | 9 | 8 | 55 | 0 | 34 |
| sftpgo-vj7w-fix | fixed | 16 | 19091 | ok | 19.8 | 0 | 2 | 9 | 8 | 55 | 0 | 34 |
| mcp-toolbox-vwxw-vuln | vulnerable | 9 | 1381 | ok | 12.4 | 0 | 0 | 0 | 0 | 61 | 0 | 18 |
| mcp-toolbox-vwxw-fix | fixed | 9 | 1542 | ok | 24.3 | 0 | 0 | 0 | 0 | 61 | 0 | 18 |
| ekuiper-526j-vuln | vulnerable | 13 | 1333 | ok | 11.4 | 0 | 6 | 12 | 0 | 73 | 0 | 40 |
| ekuiper-526j-fix | fixed | 13 | 1336 | ok | 13.1 | 0 | 6 | 12 | 0 | 73 | 0 | 40 |
| ech0-8mc6-vuln | vulnerable | 4 | 649 | ok | 12.2 | 0 | 0 | 0 | 7 | 49 | 0 | 19 |
| ech0-8mc6-fix | fixed | 4 | 654 | ok | 10.2 | 0 | 0 | 0 | 7 | 49 | 0 | 19 |
| 3x-ui-jm48-vuln | vulnerable | 87 | 28803 | ok | 33.0 | 0 | 6 | 21 | 0 | 31 | 0 | 34 |
| 3x-ui-jm48-fix | fixed | 87 | 28793 | ok | 36.0 | 0 | 6 | 21 | 0 | 31 | 0 | 34 |
| praktor-48v2-vuln | vulnerable | 7 | 2827 | ok | 26.7 | 0 | 0 | 0 | 0 | 18 | 0 | 9 |
| praktor-48v2-fix | fixed | 7 | 2832 | ok | 18.3 | 0 | 0 | 0 | 0 | 18 | 0 | 9 |
| navidrome-5wgp-vuln | vulnerable | 48 | 8134 | ok | 12.6 | 0 | 1 | 3 | 14 | 59 | 0 | 26 |
| navidrome-5wgp-fix | fixed | 48 | 8161 | ok | 11.8 | 0 | 1 | 3 | 14 | 59 | 0 | 26 |
| perses-vr5f-vuln | vulnerable | 4 | 960 | ok | 14.6 | 0 | 4 | 0 | 0 | 59 | 0 | 25 |
| perses-vr5f-fix | fixed | 4 | 964 | ok | 15.3 | 0 | 4 | 0 | 0 | 59 | 0 | 25 |
| seaweedfs-56wq-vuln | vulnerable | 354 | 109740 | ok | 92.2 | 0 | 11 | 25 | 62 | 103 | 0 | 114 |
| seaweedfs-56wq-fix | fixed | 354 | 109787 | ok | 101.9 | 0 | 11 | 25 | 62 | 103 | 0 | 114 |
| traefik-8rxv-vuln | vulnerable | 16 | 5463 | ok | 26.0 | 0 | 3 | 0 | 0 | 42 | 0 | 24 |
| traefik-8rxv-fix | fixed | 16 | 5523 | ok | 14.6 | 0 | 3 | 0 | 0 | 42 | 0 | 24 |
| hive-932v-vuln | vulnerable | 576 | 119170 | ok | 37.3 | 0 | 11 | 0 | 0 | 15 | 0 | 12 |
| hive-932v-fix | fixed | 576 | 119186 | ok | 38.2 | 0 | 11 | 0 | 0 | 15 | 0 | 12 |
| incubator-seata-g358-vuln | vulnerable | 2 | 100 | ok | 10.1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| incubator-seata-g358-fix | fixed | 2 | 101 | ok | 9.8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tika-p72g-vuln | vulnerable | 9 | 1724 | ok | 9.7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tika-p72g-fix | fixed | 9 | 1685 | ok | 9.9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| appsmith-h8cj-vuln | vulnerable | 8 | 1072 | ok | 79.5 | 0 | 1 | 0 | 0 | 102 | 0 | 2 |
| appsmith-h8cj-fix | fixed | 8 | 1088 | ok | 64.4 | 0 | 1 | 0 | 0 | 102 | 0 | 2 |
| djl-jcrp-vuln | vulnerable | 34 | 5646 | ok | 9.7 | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| djl-jcrp-fix | fixed | 34 | 5646 | ok | 9.5 | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| cloudbees-jenkins-advisor-plugin-xrpq-vuln | vulnerable | 17 | 1814 | ok | 119.5 | 0 | 0 | 0 | 0 | 81 | 0 | 1 |
| cloudbees-jenkins-advisor-plugin-xrpq-fix | fixed | 17 | 1818 | ok | 112.3 | 0 | 0 | 0 | 0 | 81 | 0 | 1 |
| mpxj-5vvx-vuln | vulnerable | 236 | 63020 | ok | 19.9 | 0 | 1 | 0 | 1 | 22 | 0 | 3 |
| mpxj-5vvx-fix | fixed | 236 | 63036 | ok | 23.5 | 0 | 4 | 0 | 1 | 22 | 0 | 6 |
| keycloak-cjm2-vuln | vulnerable | 41 | 8189 | ok | 12.6 | 0 | 0 | 0 | 0 | 1 | 0 | 1 |
| keycloak-cjm2-fix | fixed | 41 | 8189 | ok | 13.1 | 0 | 0 | 0 | 0 | 1 | 0 | 1 |
| emissary-3p24-vuln | vulnerable | 46 | 8007 | ok | 54.7 | 0 | 2 | 0 | 0 | 70 | 0 | 3 |
| emissary-3p24-fix | fixed | 46 | 8023 | ok | 57.4 | 0 | 2 | 0 | 0 | 70 | 0 | 3 |
| pf4j-5458-vuln | vulnerable | 81 | 9088 | ok | 13.1 | 0 | 0 | 0 | 0 | 3 | 0 | 1 |
| pf4j-5458-fix | fixed | 80 | 9073 | ok | 14.3 | 0 | 0 | 0 | 0 | 3 | 0 | 1 |
| powsybl-core-f5cx-vuln | vulnerable | 16 | 2140 | ok | 9.7 | 0 | 1 | 0 | 0 | 1 | 0 | 2 |
| powsybl-core-f5cx-fix | fixed | 16 | 2150 | ok | 9.7 | 0 | 1 | 0 | 0 | 1 | 0 | 2 |
| spring-ai-7cj7-vuln | vulnerable | 3 | 711 | ok | 9.7 | 0 | 0 | 0 | 0 | 2 | 0 | 1 |
| spring-ai-7cj7-fix | fixed | 3 | 717 | ok | 9.5 | 0 | 0 | 0 | 0 | 2 | 0 | 1 |
| spring-framework-pc63-vuln | vulnerable | 43 | 9997 | ok | 11.4 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| spring-framework-pc63-fix | fixed | 43 | 10001 | ok | 10.4 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| spring-ws-2mpf-vuln | vulnerable | 19 | 1870 | ok | 9.5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| spring-ws-2mpf-fix | fixed | 19 | 1887 | ok | 9.3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| c3p0-5476-vuln | vulnerable | 58 | 11923 | ok | 11.1 | 0 | 4 | 0 | 0 | 0 | 0 | 4 |
| c3p0-5476-fix | fixed | 58 | 12016 | ok | 10.5 | 0 | 4 | 0 | 0 | 0 | 0 | 4 |
| azuracast-q4ph-vuln | vulnerable | 40 | 6672 | ok | 10.6 | 0 | 1 | 0 | 1 | 188 | 0 | 41 |
| azuracast-q4ph-fix | fixed | 40 | 6647 | ok | 10.7 | 0 | 1 | 0 | 1 | 188 | 0 | 41 |
| bacula-web-hq25-vuln | vulnerable | 10 | 1193 | ok | 10.1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| bacula-web-hq25-fix | fixed | 10 | 1195 | ok | 9.8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ezplatform-richtext-2jqj-vuln | vulnerable | 27 | 2490 | ok | 10.5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ezplatform-richtext-2jqj-fix | fixed | 28 | 2699 | ok | 10.6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| grav-plugin-form-w4rc-vuln | vulnerable | 16 | 5097 | ok | 11.2 | 0 | 0 | 0 | 0 | 164 | 0 | 50 |
| grav-plugin-form-w4rc-fix | fixed | 16 | 5116 | ok | 11.8 | 0 | 0 | 0 | 0 | 164 | 0 | 50 |
| ipl-web-55wf-vuln | vulnerable | 17 | 1828 | ok | 9.3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ipl-web-55wf-fix | fixed | 17 | 1830 | ok | 9.2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| mineadmin-59xm-vuln | vulnerable | 6 | 414 | ok | 9.3 | 0 | 0 | 0 | 1 | 0 | 0 | 1 |
| mineadmin-59xm-fix | fixed | 6 | 490 | ok | 9.1 | 0 | 0 | 0 | 1 | 0 | 0 | 1 |
| neuron-ai-j8g6-vuln | vulnerable | 29 | 2610 | ok | 9.2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| neuron-ai-j8g6-fix | fixed | 29 | 2610 | ok | 9.3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| nukeviet-64rr-vuln | vulnerable | 16 | 6107 | ok | 9.4 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| nukeviet-64rr-fix | fixed | 16 | 6130 | ok | 9.9 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| connect-cms-cmfh-vuln | vulnerable | 10 | 1158 | ok | 10.2 | 0 | 1 | 0 | 0 | 279 | 0 | 62 |
| connect-cms-cmfh-fix | fixed | 10 | 1163 | ok | 12.7 | 0 | 1 | 0 | 0 | 279 | 0 | 62 |
| phpcsutils-r6hr-vuln | vulnerable | 2 | 698 | ok | 10.0 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| phpcsutils-r6hr-fix | fixed | 2 | 708 | ok | 9.5 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| php-weasyprint-2fmj-vuln | vulnerable | 8 | 963 | ok | 9.2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| php-weasyprint-2fmj-fix | fixed | 8 | 996 | ok | 9.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| mediawiki-extensions-shortdescription-p85q-vuln | vulnerable | 3 | 45 | ok | 10.0 | 0 | 0 | 0 | 0 | 70 | 0 | 18 |
| mediawiki-extensions-shortdescription-p85q-fix | fixed | 3 | 45 | ok | 9.8 | 0 | 0 | 0 | 0 | 70 | 0 | 18 |
| php-textile-95m2-vuln | vulnerable | 3 | 5474 | ok | 10.4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| php-textile-95m2-fix | fixed | 3 | 5478 | ok | 10.3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| commonmark-f8fg-vuln | vulnerable | 11 | 658 | ok | 10.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| commonmark-f8fg-fix | fixed | 11 | 673 | ok | 9.6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| phpmyfaq-289f-vuln | vulnerable | 110 | 26909 | ok | 11.8 | 0 | 2 | 0 | 4 | 165 | 0 | 44 |
| phpmyfaq-289f-fix | fixed | 111 | 26981 | ok | 11.1 | 0 | 2 | 0 | 4 | 165 | 0 | 44 |
| claude-agent-sdk-python-h4mw-vuln | vulnerable | 22 | 10621 | ok | 12.3 | 8 | 0 | 0 | 0 | 0 | 0 | 6 |
| claude-agent-sdk-python-h4mw-fix | fixed | 22 | 10626 | ok | 12.1 | 8 | 0 | 0 | 0 | 0 | 0 | 6 |
| airflow-v3mh-vuln | vulnerable | 40 | 9886 | ok | 22.4 | 4 | 3 | 0 | 1 | 450 | 2 | 80 |
| airflow-v3mh-fix | fixed | 40 | 9907 | ok | 19.6 | 4 | 3 | 0 | 1 | 450 | 2 | 80 |
| changedetection-io-25g8-vuln | vulnerable | 25 | 8548 | ok | 54.9 | 14 | 12 | 0 | 0 | 123 | 12 | 41 |
| changedetection-io-25g8-fix | fixed | 25 | 8586 | ok | 51.3 | 14 | 12 | 0 | 0 | 123 | 12 | 41 |
| smolagents-6v92-vuln | vulnerable | 17 | 9986 | ok | 12.7 | 16 | 6 | 0 | 0 | 0 | 5 | 25 |
| smolagents-6v92-fix | fixed | 17 | 10027 | ok | 12.3 | 16 | 6 | 0 | 0 | 0 | 5 | 25 |
| lmdeploy-2vh9-vuln | vulnerable | 34 | 9943 | ok | 11.7 | 19 | 1 | 0 | 0 | 0 | 10 | 29 |
| lmdeploy-2vh9-fix | fixed | 34 | 9954 | ok | 11.2 | 19 | 1 | 0 | 0 | 0 | 10 | 29 |
| agixt-5gfj-vuln | vulnerable | 144 | 168309 | ok | 110.3 | 953 | 11 | 0 | 6 | 256 | 391 | 1322 |
| agixt-5gfj-fix | fixed | 144 | 168320 | ok | 104.5 | 953 | 13 | 0 | 6 | 256 | 391 | 1324 |
| pyjwt-9v7f-vuln | vulnerable | 12 | 3053 | ok | 10.8 | 1 | 1 | 0 | 4 | 0 | 0 | 6 |
| pyjwt-9v7f-fix | fixed | 12 | 3068 | ok | 11.5 | 0 | 0 | 0 | 4 | 0 | 0 | 4 |
| flask-reuploaded-65mp-vuln | vulnerable | 5 | 628 | ok | 10.6 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| flask-reuploaded-65mp-fix | fixed | 5 | 665 | ok | 10.6 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| mistune-h7ww-vuln | vulnerable | 20 | 3726 | ok | 14.6 | 0 | 0 | 0 | 0 | 0 | 11 | 11 |
| mistune-h7ww-fix | fixed | 20 | 3763 | ok | 11.8 | 0 | 0 | 0 | 0 | 0 | 11 | 11 |
| mem0-7587-vuln | vulnerable | 29 | 10041 | ok | 13.8 | 38 | 2 | 0 | 0 | 448 | 3 | 81 |
| mem0-7587-fix | fixed | 29 | 10080 | ok | 13.6 | 38 | 2 | 0 | 0 | 448 | 3 | 81 |
| mindsdb-4894-vuln | vulnerable | 50 | 5389 | ok | 13.0 | 9 | 6 | 0 | 2 | 0 | 0 | 17 |
| mindsdb-4894-fix | fixed | 50 | 5385 | ok | 12.3 | 9 | 6 | 0 | 2 | 0 | 0 | 17 |
| plotai-2hmp-vuln | vulnerable | 6 | 174 | ok | 9.8 | 1 | 1 | 0 | 0 | 0 | 1 | 3 |
| plotai-2hmp-fix | fixed | 6 | 179 | ok | 10.4 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| compliance-trestle-h47f-vuln | vulnerable | 34 | 7563 | ok | 10.9 | 4 | 1 | 0 | 0 | 0 | 5 | 10 |
| compliance-trestle-h47f-fix | fixed | 34 | 7637 | ok | 10.7 | 4 | 1 | 0 | 0 | 0 | 5 | 10 |
| vllm-2pc9-vuln | vulnerable | 311 | 163660 | ok | 30.8 | 65 | 7 | 0 | 0 | 0 | 5 | 67 |
| vllm-2pc9-fix | fixed | 311 | 163673 | ok | 28.5 | 65 | 7 | 0 | 0 | 0 | 5 | 67 |
| nicegui-hxp3-vuln | vulnerable | 59 | 7619 | ok | 19.4 | 15 | 7 | 0 | 0 | 335 | 5 | 58 |
| nicegui-hxp3-fix | fixed | 59 | 7620 | ok | 12.7 | 15 | 7 | 0 | 0 | 335 | 5 | 58 |
| argos-javascript-4x45-vuln | vulnerable | 46 | 4364 | ok | 12.3 | 0 | 11 | 0 | 0 | 231 | 0 | 51 |
| argos-javascript-4x45-fix | fixed | 46 | 4424 | ok | 13.3 | 0 | 3 | 0 | 0 | 231 | 0 | 47 |
| aws-cdk-vcrf-vuln | vulnerable | 11 | 2297 | ok | 11.8 | 0 | 4 | 0 | 0 | 276 | 0 | 46 |
| aws-cdk-vcrf-fix | fixed | 11 | 2297 | ok | 12.1 | 0 | 4 | 0 | 0 | 276 | 0 | 46 |
| toml-node-h895-vuln | vulnerable | 5 | 4952 | ok | 19.4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| toml-node-h895-fix | fixed | 5 | 4909 | ok | 21.4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| swig-2mf3-vuln | vulnerable | 16 | 4741 | ok | 14.9 | 0 | 3 | 0 | 0 | 0 | 0 | 3 |
| swig-2mf3-fix | fixed | 16 | 4757 | ok | 13.6 | 0 | 3 | 0 | 0 | 0 | 0 | 3 |
| clasp-hqjg-vuln | vulnerable | 14 | 2828 | ok | 12.5 | 0 | 3 | 0 | 0 | 54 | 0 | 20 |
| clasp-hqjg-fix | fixed | 14 | 2860 | ok | 12.5 | 0 | 3 | 0 | 0 | 54 | 0 | 20 |
| isomorphic-git-6fxm-vuln | vulnerable | 28 | 3368 | ok | 15.3 | 0 | 0 | 0 | 0 | 295 | 1 | 59 |
| isomorphic-git-6fxm-fix | fixed | 28 | 3374 | ok | 14.8 | 0 | 0 | 0 | 0 | 295 | 1 | 59 |
| hashi-vault-js-g956-vuln | vulnerable | 2 | 4214 | ok | 17.0 | 0 | 0 | 0 | 2 | 51 | 0 | 11 |
| hashi-vault-js-g956-fix | fixed | 2 | 4215 | ok | 14.2 | 0 | 0 | 0 | 2 | 51 | 0 | 11 |
| logto-rxjr-vuln | vulnerable | 10 | 494 | ok | 12.4 | 0 | 4 | 0 | 1 | 244 | 0 | 49 |
| logto-rxjr-fix | fixed | 10 | 550 | ok | 15.1 | 0 | 4 | 0 | 1 | 244 | 0 | 49 |
| mobile-mcp-3p2m-vuln | vulnerable | 14 | 3398 | ok | 13.8 | 0 | 1 | 0 | 1 | 124 | 0 | 25 |
| mobile-mcp-3p2m-fix | fixed | 14 | 3485 | ok | 13.1 | 0 | 1 | 0 | 1 | 124 | 0 | 25 |
| defaults-deep-mj3g-vuln | vulnerable | 6 | 691 | ok | 11.9 | 0 | 0 | 0 | 0 | 120 | 0 | 23 |
| defaults-deep-mj3g-fix | fixed | 6 | 722 | ok | 9.0 | 0 | 0 | 0 | 0 | 120 | 0 | 23 |
| js-object-utilities-hpqf-vuln | vulnerable | 15 | 310 | ok | 8.7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| js-object-utilities-hpqf-fix | fixed | 15 | 315 | ok | 8.5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| mcp-package-docs-vf9j-vuln | vulnerable | 18 | 6213 | ok | 15.0 | 0 | 4 | 0 | 0 | 0 | 7 | 11 |
| mcp-package-docs-vf9j-fix | fixed | 18 | 6248 | ok | 13.1 | 0 | 4 | 0 | 0 | 0 | 7 | 11 |
| js-toml-65fc-vuln | vulnerable | 50 | 1553 | ok | 9.3 | 0 | 0 | 0 | 0 | 64 | 10 | 32 |
| js-toml-65fc-fix | fixed | 50 | 1558 | ok | 9.1 | 0 | 0 | 0 | 0 | 64 | 10 | 32 |
| tinypool-5gmw-vuln | vulnerable | 12 | 2141 | ok | 9.5 | 0 | 0 | 0 | 0 | 102 | 0 | 20 |
| tinypool-5gmw-fix | fixed | 12 | 2148 | ok | 9.3 | 0 | 0 | 0 | 0 | 102 | 0 | 20 |
| ghost-347q-vuln | vulnerable | 25 | 4157 | ok | 14.8 | 0 | 5 | 0 | 1 | 380 | 0 | 79 |
| ghost-347q-fix | fixed | 25 | 4182 | ok | 14.1 | 0 | 5 | 0 | 1 | 380 | 0 | 79 |

## 6. Failed, partial and skipped

- **ibc-go-33cr-vuln**: partial. osv-scanner: timed out after 180 s
- **ibc-go-33cr-fix**: partial. osv-scanner: timed out after 180 s
- pair pf4j-5458-vuln: file pf4j/src/main/java/module-info.java left out (missing on one side, e.g. added by the fix); the pair's other files are still scored
- pair ezplatform-richtext-2jqj-vuln: file src/lib/RichText/XMLSanitizer.php left out (missing on one side, e.g. added by the fix); the pair's other files are still scored
- pair phpmyfaq-289f-vuln: file phpmyfaq/src/phpMyFAQ/Setup/InMemoryHtaccessFile.php left out (missing on one side, e.g. added by the fix); the pair's other files are still scored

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
| aegisscan | 8cc6f48 |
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

To repeat: fetch the sources (`python benchmarks/v2/tools/fetch.py`), copy or fetch them to a folder **outside** any git repository that ignores it, then `python benchmarks/v2/tools/baseline.py --cache <that folder>`. Compare with an earlier run using `--compare-run <earlier run folder>`.

## 8. Reproducibility

Compared with an earlier run of the same sources: 90 of 150 sources produced exactly the same findings (same tool, file, line range and issue).

- apko-5g94-vuln: 9 only in this run, 0 only in the earlier run ({'gosec': 9})
- apko-5g94-fix: 9 only in this run, 0 only in the earlier run ({'gosec': 9})
- melange-qxx2-vuln: 8 only in this run, 0 only in the earlier run ({'gosec': 8})
- melange-qxx2-fix: 8 only in this run, 0 only in the earlier run ({'gosec': 8})
- ibc-go-33cr-vuln: 0 only in this run, 78 only in the earlier run ({'osv': 78})
- ibc-go-33cr-fix: 0 only in this run, 78 only in the earlier run ({'osv': 78})
- monitoring-f7cq-vuln: 4 only in this run, 0 only in the earlier run ({'gosec': 4})
- monitoring-f7cq-fix: 4 only in this run, 0 only in the earlier run ({'gosec': 4})
- sftpgo-vj7w-vuln: 9 only in this run, 0 only in the earlier run ({'gosec': 9})
- sftpgo-vj7w-fix: 9 only in this run, 0 only in the earlier run ({'gosec': 9})
- ekuiper-526j-vuln: 12 only in this run, 0 only in the earlier run ({'gosec': 12})
- ekuiper-526j-fix: 12 only in this run, 0 only in the earlier run ({'gosec': 12})
- 3x-ui-jm48-vuln: 21 only in this run, 0 only in the earlier run ({'gosec': 21})
- 3x-ui-jm48-fix: 21 only in this run, 0 only in the earlier run ({'gosec': 21})
- navidrome-5wgp-vuln: 3 only in this run, 0 only in the earlier run ({'gosec': 3})
- navidrome-5wgp-fix: 3 only in this run, 0 only in the earlier run ({'gosec': 3})
- seaweedfs-56wq-vuln: 25 only in this run, 1 only in the earlier run ({'gosec': 25, 'semgrep': 1})
- seaweedfs-56wq-fix: 25 only in this run, 1 only in the earlier run ({'gosec': 25, 'semgrep': 1})
- azuracast-q4ph-vuln: 4 only in this run, 0 only in the earlier run ({'osv': 4})
- azuracast-q4ph-fix: 4 only in this run, 0 only in the earlier run ({'osv': 4})
- grav-plugin-form-w4rc-vuln: 8 only in this run, 0 only in the earlier run ({'osv': 8})
- grav-plugin-form-w4rc-fix: 8 only in this run, 0 only in the earlier run ({'osv': 8})
- connect-cms-cmfh-vuln: 5 only in this run, 0 only in the earlier run ({'osv': 5})
- connect-cms-cmfh-fix: 5 only in this run, 0 only in the earlier run ({'osv': 5})
- mediawiki-extensions-shortdescription-p85q-vuln: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- mediawiki-extensions-shortdescription-p85q-fix: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- phpmyfaq-289f-vuln: 1 only in this run, 0 only in the earlier run ({'osv': 1})
- phpmyfaq-289f-fix: 1 only in this run, 0 only in the earlier run ({'osv': 1})
- airflow-v3mh-vuln: 27 only in this run, 0 only in the earlier run ({'osv': 27})
- airflow-v3mh-fix: 27 only in this run, 0 only in the earlier run ({'osv': 27})
- changedetection-io-25g8-vuln: 27 only in this run, 0 only in the earlier run ({'osv': 27})
- changedetection-io-25g8-fix: 27 only in this run, 0 only in the earlier run ({'osv': 27})
- agixt-5gfj-vuln: 6 only in this run, 2 only in the earlier run ({'semgrep': 8})
- agixt-5gfj-fix: 5 only in this run, 9 only in the earlier run ({'semgrep': 14})
- mem0-7587-vuln: 27 only in this run, 0 only in the earlier run ({'osv': 27})
- mem0-7587-fix: 27 only in this run, 0 only in the earlier run ({'osv': 27})
- nicegui-hxp3-vuln: 55 only in this run, 0 only in the earlier run ({'osv': 55})
- nicegui-hxp3-fix: 55 only in this run, 0 only in the earlier run ({'osv': 55})
- argos-javascript-4x45-vuln: 11 only in this run, 0 only in the earlier run ({'semgrep': 4, 'osv': 7})
- argos-javascript-4x45-fix: 7 only in this run, 0 only in the earlier run ({'osv': 7})
- aws-cdk-vcrf-vuln: 7 only in this run, 0 only in the earlier run ({'osv': 7})
- aws-cdk-vcrf-fix: 7 only in this run, 0 only in the earlier run ({'osv': 7})
- clasp-hqjg-vuln: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- clasp-hqjg-fix: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- isomorphic-git-6fxm-vuln: 7 only in this run, 0 only in the earlier run ({'osv': 7})
- isomorphic-git-6fxm-fix: 7 only in this run, 0 only in the earlier run ({'osv': 7})
- hashi-vault-js-g956-vuln: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- hashi-vault-js-g956-fix: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- logto-rxjr-vuln: 6 only in this run, 0 only in the earlier run ({'osv': 6})
- logto-rxjr-fix: 6 only in this run, 0 only in the earlier run ({'osv': 6})
- mobile-mcp-3p2m-vuln: 3 only in this run, 0 only in the earlier run ({'osv': 3})
- mobile-mcp-3p2m-fix: 3 only in this run, 0 only in the earlier run ({'osv': 3})
- defaults-deep-mj3g-vuln: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- defaults-deep-mj3g-fix: 2 only in this run, 0 only in the earlier run ({'osv': 2})
- js-toml-65fc-vuln: 4 only in this run, 0 only in the earlier run ({'osv': 4})
- js-toml-65fc-fix: 4 only in this run, 0 only in the earlier run ({'osv': 4})
- tinypool-5gmw-vuln: 1 only in this run, 0 only in the earlier run ({'osv': 1})
- tinypool-5gmw-fix: 1 only in this run, 0 only in the earlier run ({'osv': 1})
- ghost-347q-vuln: 13 only in this run, 0 only in the earlier run ({'osv': 13})
- ghost-347q-fix: 13 only in this run, 0 only in the earlier run ({'osv': 13})

## 9. Limitations

- No human labels, so no precision, recall or false-positive rate. The fix-region rate above is a different quantity and must not be quoted as either.
- Pair checkouts are sparse: only the directories of each advisory's listed files were fetched. Cross-file flows that leave those directories cannot be seen, so these pairs under-test cross-file analysis.
- 75 pairs is a small sample: the Wilson interval on a hit rate is wide, and the advisories skew to the languages that have GitHub advisories with a clean fix commit.
- Region hits count any security finding near a changed line. They do not check the CWE, and a nearby but unrelated finding would count.
- Semgrep is not deterministic. Three consecutive Semgrep runs on the same folder (calibre-web-h65g-vuln, rules and versions unchanged) returned 85, 89 and 93 findings, with individual findings appearing and disappearing between runs. Differences between two baseline runs in section 8 other than OSV are of this kind. Treat small Semgrep differences (a few findings in a file) as noise, and repeat a run several times before claiming that a rule change moved a number.
- Section 8 shows OSV differing between run 1 and run 2 because run 1 scanned inside a gitignored folder (OSV skipped every manifest). Run 1 is kept only as evidence of that and is not the baseline.
- Semgrep registry packs are downloaded at scan time and OSV is queried live. Both drift; the pack hashes above show whether a rerun used the same rules.
- Scores in `ScanResult` are not part of this baseline.
