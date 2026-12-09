# Why the dev pairs are missed (run 11, before any rule change)

Recorded 2026-12-08. Dev pairs only; no held-out pair was opened or scored. Default settings: cross-file tracker
off, Semgrep per-rule limit 5 s. Numbers: `BASELINE_RUN11.md`. Reasons below come from reading each fix diff and
the findings near it. They are a reading of the code, not human labels, and no new rule has been tried.

## Baseline

| Scope | Hits |
|---|---:|
| Combined | 6 of 27 scored (1 incomplete) |
| Without audit notes | 4 of 27 |

The 6 hits, checked against the advisory by rule message and CWE: basic-ftp, goutil, logkitty and html2pdf-js name
the fixed weakness. suricata-update (unsafe YAML load) names it too but is an audit note. oras-g5v4 is an audit note
("file inclusion via variable") 3 lines from the fix: the weakest of the six.

## The 22 pairs not counted

| Pair | Language | CWE | Why |
|---|---|---|---|
| agentscope-c4cc | Python | 22 | **Reported, outside the window**: right rule at `os.remove`, 5 lines below the fix |
| node-dns-sync-wh69 | JS | 77, 94 | **Reported, outside the window**: right rule at `shell.exec`, 5 lines below the fix |
| calibre-web-h65g | Python | 918 | Crosses files. Found by the cross-file tracker, which is off by default |
| framework-7fm6 | JS | 94 | Tool gave up (Semgrep rule limit), so the pair is incomplete. See weakness 3 |
| dpanel-vh2x | Go | 22 | Source not seen: gin request bound through the project's own `Validate` wrapper |
| skipper-f2rj | Go | 918 | Source and sink unknown: request header parsed into the proxy URL |
| oras-go-jxpm | Go | 918 | Source unknown: server's `Location` header used for an upload with credentials |
| osm-static-maps-pxcf | JS | 79 | Crosses files into a Handlebars `{{{ }}}` template |
| cyberchef-h4hv | JS | 79 | Sink unknown: HTML built by string joining and returned |
| yeswiki-wphc | PHP | 79 | Source not seen: object property echoed into HTML |
| powerline-gitstatus-w67g | Python | 77, 94 | Needs tool knowledge: `git` run in an untrusted folder without `core.fsmonitor=` |
| xwiki-commons-pv7v | Java | 79 | Regex checked with `find()` instead of `matches()` |
| elfinder-7q88 | PHP | 22 | Logic: path normalisation is wrong |
| vertx-web-vjw7 | Java | 22 | Logic: backslashes not normalised on Windows |
| laravel-mediable-xv8g | PHP | 22 | Logic: the sanitiser keeps `..` |
| openclaw-f6pf | TS | 22 | Logic: the path check accepts `..` |
| rclone-2m8m | Go | 78 | Logic: escaping misses PowerShell's other quote characters |
| codeigniter4-2gr4 | PHP | 434 | Logic: extension check uses the guessed type only |
| kestra-34pm | TS | 79 | Logic: markdown plugin keeps every attribute |
| nebula-mesh-7rx3 | Go | 862, 918 | Missing permission check |
| gogs-r7j8 | Go | 22 | Missing symlink check |
| piccolo-admin-pmww | Python | 79 | Missing Content-Security-Policy on served uploads |

| Group | Pairs |
|---|---:|
| Reported but outside the 3-line window | 2 |
| Found only with the opt-in tracker | 1 |
| Tool gave up | 1 |
| A rule might see it (each needs a different pattern) | 8 |
| Logic error or missing check: not practical for static rules | 10 |

No language is uncovered: Semgrep read every listed file's language.

## Proposal

There is no large cheap group. The 8 reachable bugs are 8 different patterns, and a rule written to match one dev
example would raise this number without helping anyone.

1. **Recommended: one general change, Go data-flow rules.** The bundled Go rules are 4 literal patterns with no data
   flow, and Go is the largest language here (8 pairs). Add taint rules from `net/http` and gin request values
   (including headers) to file paths and outbound URLs, with fixtures. Expected dev gain: 0 to 2 (skipper, maybe
   dpanel). Judge it on those fixtures, on dev, and on the new findings it adds across all 64 checkouts.
2. **Not now:** a JavaScript tracker (one dev candidate, and its sink is in a template); nested functions in the
   Python tracker (helps OWASP, but the tracker is off by default); Java rules (both Java dev bugs are logic errors
   or need a one-off rule); one-off rules for powerline, xwiki, yeswiki or cyberchef.

## About the scoring window

The two "outside the window" cases are real reports scored as misses, because a fix often adds its check above the
dangerous call. The window was fixed before measuring and is unchanged. A second column ("same function, same CWE
family") could be added next to it, never replacing it. That changes how results are reported, so it is the owner's
decision. Whether held-out results have the same effect is not known: they were not examined.

## Variation seen between runs

Compared with run 9, the differences are OSV (live database), the tracker being on there, and Semgrep on
calibre-web and framework. This run gave up on more files in those two projects than run 10 did. Some light
reading scripts ran on the machine during the scan, which may have added to the timeouts.

## Result of the Go data-flow rules (proposal 1)

Written after the numbers above: a taint rule for file paths (replacing the literal one) and one for outbound URLs,
with fixtures in `tests/test_v49_go_taint.py`. Semgrep with the old and the new `go_security.yml` alone, over the 64
checkouts: the same 4 findings both times, all from the unchanged template rule. **Dev gain: 0. New findings: 0.**

This says little about noise on real code: by a text search, only 18 of the non-test Go files (9 on each side of the
pairs) contain both a request value and one of the sinks. The full baseline was not rerun, since the only rule file
that changed gave identical results.

## Semgrep repeat runs on calibre-web (vulnerable side)

Recorded 2026-12-09. Five runs on one checkout, default rule timeout, nothing else running.

| Run | Seconds | Total findings | `admin.py` | `web.py` | `admin.py` line 455 | `web.py` lines 857, 859, 1609 |
|---|---|---|---|---|---|---|
| 1 | 74 | 125 | 9 | 15 | present | all present |
| 2 | 109 | 127 | 7 | 15 | present | all present |
| 3 | 120 | 128 | 9 | 14 | present | 1609 missing |
| 4 | 77 | 123 | 9 | 15 | present | all present |
| 5 | 94 | 125 | 9 | 15 | present | all present |

- Same code, same settings: totals 123 to 128, time 74 to 120 s. Treat about 3 findings of drift as normal.
- `web.py` reported a timeout in all five runs and still kept 14 or 15 findings. A timeout costs some findings, not all.
- 8 or 9 other files time out each run, and the set changes a little between runs.
- Run 2 lost two `admin.py` findings; which two was not recorded.
- Decisions: no retry on timeout (losses vary run to run, so a retry gives no guarantee), and `--timeout-threshold 0` is not made
  the default (no evidence for it, and runs already took up to 120 s).
- A single missed line on `web.py` or `admin.py` should not be read as a rule regression.

## Second scoring column: same function, CWE family (run 11 rescored)

Added 2026-12-09 (owner's decision), next to the +/-3 line window and never replacing it. Rule, fixed before
scoring: a finding counts when it sits in the innermost function around a changed hunk and one of its CWE ids
is in the advisory's CWE family (`cwes` in `MANIFEST.toml`, read from the GitHub advisory; groups in
`_CWE_GROUPS`, `scanner/evaluation/v2_baseline.py`). Run 11's stored findings were rescored, not rescanned; the
first column reproduces run 11 exactly.

| Scope | Line window (+/-3) | Same function, CWE family |
|---|---:|---:|
| combined | 6 of 27 (4 gone in fixed code) | 4 of 27 (2 gone in fixed code) |
| combined without audit notes | 4 of 27 | 4 of 27 |

Where the two columns differ:

| Pair | Line window | Same function, CWE family | Why |
|---|---|---|---|
| agentscope-c4cc | - | hit, gone in fixed code | the right rule at `os.remove`, 5 lines below the fix, in the same function |
| oras-g5v4 | hit, gone | - | an audit note for file inclusion near the change; not the path-traversal family |
| logkitty-v8v8 | hit, gone | - | advisory says code injection (CWE-94); the tool reports command injection (CWE-78) |
| suricata-update-7c4h | hit, gone | - | Bandit tags `yaml.load` as CWE-20, not CWE-502 (unsafe deserialization) |

- node-dns-sync-wh69 stays a miss in both: its `shell.exec` report (line 34) is outside the function the fix
  changed (lines 25-32).
- Two of the losses are CWE-tagging differences, not wrong findings. Bandit's CWE for `yaml.load` is a scanner
  mapping question; changing it would be its own change, judged on its own, not made for this column.
