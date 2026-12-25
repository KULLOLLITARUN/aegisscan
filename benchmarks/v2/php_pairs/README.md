# PHP vulnerability/fix pairs

How many published PHP vulnerabilities does the PHP taint tracker (`aegis-taint`) find? Each pair is the commit before a published security fix and the fix itself. The fix is the answer key, so nothing is labelled by hand.

## Selection rules (written on 2026-12-22, before any of the pairs was scanned)

`select_pairs.py` applies them to the OSV export for Packagist:

1. GitHub-reviewed advisory, not withdrawn, any severity, published on or after 2023-01-01, with exactly one GitHub fix commit.
2. At least one CWE of a weakness the tracker covers: SQL injection, command or code injection, path traversal, SSRF, open redirect, XSS.
3. One advisory per repository. Repositories already in `../MANIFEST.toml` and the applications the PHP rules were tuned on (BookStack, kanboard, monica, DVWA) are left out.
4. The fix has one parent, changes 1 or 2 existing code files (tests, docs and examples not counted), all of them PHP, and the repository has a licence the script recognises.
5. Candidates are shuffled with a fixed seed and checked in that order until each kind has its quota, so XSS does not crowd out the rest. Every second pair of a kind is held out.

Pairs that look hard to find stay in; dropping them would bias the result. `selection.json` records why each checked candidate was rejected.

59 pairs: 30 for development, 29 held out.

## How a pair is scored

`measure.py` runs the tracker on the whole repository before and after the fix. Nothing from the repositories is executed.

| Measure | Counts a pair when |
|---|---|
| `region` | any finding is within three lines of a line the fix changed |
| `function` | a finding of the advisory's weakness is in a function the fix changed |
| `removed` | a finding of that weakness, anywhere in the repository, is gone after the fix |

`removed` is the main measure: the flaw was reported, and the fix was understood. Lines are matched by their place in the file, so editing the reported line does not count as removing the finding. A pair that takes longer than 300 seconds per side counts as missed.

```
python benchmarks/v2/tools/fetch.py --manifest benchmarks/v2/php_pairs/MANIFEST.toml --split dev --full --cache <folder>
python benchmarks/v2/php_pairs/measure.py --cache <folder> --out <report.json>
```

For the held-out split the script prints totals only. **The held-out pairs were scored once, on 2026-12-25 (last section). Which of them were found was not looked at, and their code has not been read.** Rule changes made after looking at the development pairs are tuned on them, so only the held-out score can show whether such changes carry over to other code.

## Result on the development pairs (2026-12-23, tracker at `405facd`)

| | Pairs | `region` | `function` | `removed` |
|---|---|---|---|---|
| SQL injection | 6 | 0 | 0 | 0 |
| Command or code injection | 5 | 0 | 0 | 0 |
| Path traversal | 6 | 0 | 0 | 0 |
| SSRF | 3 | 0 | 0 | 0 |
| Open redirect | 1 | 0 | 0 | 0 |
| XSS | 9 | 0 | 0 | 0 |
| **All** | **30** | **0** | **0** | **0** (95% interval 0 to 11%) |

The full report is `results_dev.json`. One pair, Moodle, ran out of time.

Checked by hand, two of the 30 flaws are reported at the right place, but the finding stays after the fix, so they do not count:

* `cecil-q8hr`: the fix compares the real path with the site's folder, a check the tracker did not know.
* `yourls-f8ff`: the `require_once` in `includes/functions.php` is reported with the right source, but the fix puts its `..` check in a helper function.

### Why the others are missed

| Reason | Pairs |
|---|---|
| The flaw is a gap in an HTML, SVG or URL filter, so there is no request value reaching a dangerous call | core-utility, dom-sanitizer, svg-sanitizer, graby |
| It is in the logic, settings or internals of a framework or library, with no request in the code | livewire, pulse, laradocs, carbon, yii2, sharp, webhooks, chrome, cs_seo, panel, facturascripts, microweber, cockpit |
| The value is stored first and used in a later request | vufind, thinkcmf |
| The source is one the tracker does not treat as controlled by the visitor | cimage (`SERVER_SOFTWARE`) |
| The file is in a folder that is skipped on purpose (`demo/`) | paginationserviceprovider |
| The request reaches the dangerous call or the page, and the tracker lost it on the way | librenms, adminneo, redaxo, silverstripe-seed |
| The value goes into a query object of the framework, which normally quotes or binds what it is given | silverstripe-kapost-bridge, pimcore |
| Out of time | moodle |

Most of these advisories are about libraries. The tracker looks for request values reaching dangerous calls inside one application, which is what the "lost it on the way" row and the two flaws above are about.

### Findings per application

Findings before the fix, one per line of code. They were not all checked, so this is a measure of how much there is to read, not of precision.

| Application | Findings |
|---|---|
| microweber | 571 |
| facturascripts | 35 |
| cockpit | 27 |
| redaxo | 23 |
| adminneo | 22 |
| pimcore, yourls | 19 each |
| librenms | 13 |
| cimage | 9 |
| vufind | 2 |
| cecil, silverstripe-kapost-bridge | 1 each |
| the other 17 that finished | 0 |

## After the tracker was changed (2026-12-25, tracker at `c2b5b71`)

The tracker now follows most of the values it had lost on the way, understands the real-path check, keeps the keys of an array apart, and no longer counts the `Host` header as an XSS source. **Those changes were made while looking at these pairs, so the new score only shows that they work here.** How the tracker does on other code is shown by the held-out pairs, in the last section.

| | At `405facd` | At `c2b5b71` |
|---|---|---|
| `region` | 0 | 1 |
| `function` | 0 | 2 |
| `removed` | 0 | **1 of 30** (95% interval 1 to 17%) |

The full report is `results_dev_after.json`. Moodle still runs out of time.

| Pair | Now |
|---|---|
| cecil | Reported before the fix and gone after it. |
| adminneo | Reported on the advisory's line. Still reported after the fix, so it does not count as removed. |
| silverstripe-seed | Reported in the function the fix changed. Still reported after the fix, because the check it adds belongs to the framework, whose code is not in the repository. |
| librenms | Reported, and the finding also names the advisory's own request value. The query runs in a shared database file, so no measure counts it. |
| yourls | As before: still reported after the fix. Since `879ee51` the answers of check functions are followed, but this one can return a plugin's answer before it does its own check, so its yes proves nothing. |
| redaxo | Still missed: the value passes through a page dispatcher. |

Applications where the number of findings changed:

| Application | At `405facd` | At `c2b5b71` |
|---|---|---|
| microweber | 571 | 68 |
| facturascripts | 35 | 23 |
| redaxo | 23 | 15 |
| adminneo | 22 | 24 |
| pimcore | 19 | 21 |
| yourls | 19 | 18 |
| cimage | 9 | 13 |
| vufind | 2 | 3 |
| silverstripe-seed | 0 | 1 |

Most of the drop in microweber comes from the `Host` header, which the application uses to build its own links: 513 findings went away when it stopped counting as an XSS source.

## Result on the held-out pairs (2026-12-25, tracker at `879ee51`)

| | Pairs | `region` | `function` | `removed` |
|---|---|---|---|---|
| SQL injection | 6 | 0 | 0 | 1 |
| Command or code injection | 5 | 1 | 1 | 0 |
| Path traversal | 6 | 0 | 0 | 0 |
| SSRF | 2 | 0 | 0 | 0 |
| Open redirect | 1 | 0 | 0 | 0 |
| XSS | 9 | 0 | 0 | 0 |
| **All** | **29** | **1** | **1** | **1** (95% interval 1 to 17%) |

The totals are in `results_heldout.json`. No pair ran out of time. No rule was changed because of this result.

**The tracker finds few published PHP flaws: 1 of 29 here, 1 of 30 on the development pairs.** The two scores are alike, so there is no sign that the development score is inflated by tuning, but with one hit on each side the numbers are too small to say more. These pairs were not scored with the older tracker, so they do not show whether the changes helped.

On the development pairs, most misses are flaws inside libraries and frameworks, where no request value appears in the code. The held-out pairs were chosen by the same rules, but why they were missed was not looked at.
