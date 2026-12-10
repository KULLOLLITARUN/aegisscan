# CWE coverage: which Top 25 weaknesses can the scanner's tools report

Status: a measurement of what the rules **can** report, taken on 2026-12-03. It is not a measure of how well they report it. No rule was changed, added or removed to make this table.

## 1. How to read it

- A "Y" means at least one rule in that tool carries that CWE tag for that language. It does **not** mean the rule finds every case, or that its findings are correct. Detection quality on real code is measured only by the label-free fix-pair check (see [BENCHMARK_SPEC.md](BENCHMARK_SPEC.md)); no human labels exist or are planned.
- A "-" means no rule with that tag exists in the tools we run, so the scanner cannot report that weakness in that language. That is a real gap, not a low score.
- Rule tags are what the rule authors wrote, and some are loose.

## 2. Sources and versions

| Source | Version, date | How the CWE list was obtained |
|---|---|---|
| CWE Top 25 | 2025 list, [MITRE](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html), page updated 2025-12-15 | read from the page |
| Bandit | 1.9.4 | CWE constants and the plugin files read from the installed package |
| Semgrep registry packs | Semgrep 1.187.0, downloaded 2026-12-03: `p/python`, `p/javascript`, `p/owasp-top-ten`, `p/security-audit`, `p/nodejsscan` (the packs the scanner loads) | `metadata.cwe` read from each rule. The rule text is not stored in this repo |
| AegisScan's own rules | the files in [scanner/static_analysis/rules/](../scanner/static_analysis/rules) | `metadata.cwe` read from each rule |
| Gitleaks | 8.30.1 | not CWE-tagged. By design it reports committed secrets (conceptually CWE-798, not in the Top 25) |
| OSV | n/a | reports known-vulnerable dependencies, not code weaknesses. Not mapped here |

## 3. Totals

| Rule set | Rules | Rules with a CWE tag | Distinct CWEs |
|---|---:|---:|---:|
| `p/python` | 151 | 151 | 39 |
| `p/javascript` | 74 | 74 | 29 |
| `p/owasp-top-ten` | 560 | 560 | 96 |
| `p/security-audit` | 225 | 225 | 64 |
| `p/nodejsscan` | 114 | **0** | 0 |
| All five packs (unique rule ids) | 811 | 697 | 116 |
| AegisScan's own rules | 45 | 45 | 14 |
| Bandit (CWE constants in use) | n/a | n/a | 23 |

`p/nodejsscan` has no CWE tags at all, so its 114 rules cannot be placed in this table. Whatever it finds is real output but is invisible to a CWE view.

## 4. The 2025 Top 25 against the tools

Semgrep = registry packs plus AegisScan's own rules. Bandit applies to Python only.

| Rank | CWE | Weakness | Python | JS/TS | Java | Go | PHP | C# | Bandit (Python) |
|---:|---|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| 1 | 79 | Cross-site scripting | Y | Y | Y | Y | Y | Y | Y |
| 2 | 89 | SQL injection | Y | Y | Y | Y | Y | Y | Y |
| 3 | 352 | CSRF | Y | Y | Y | Y | - | - | - |
| 4 | 862 | Missing authorization | - | - | - | - | - | Y | - |
| 5 | 787 | Out-of-bounds write | - | - | - | - | - | - | - |
| 6 | 22 | Path traversal | Y | Y | Y | Y | Y | Y | Y |
| 7 | 416 | Use after free | - | - | - | - | - | - | - |
| 8 | 125 | Out-of-bounds read | - | - | - | - | - | - | - |
| 9 | 78 | OS command injection | Y | Y | Y | Y | Y | Y | Y |
| 10 | 94 | Code injection | - | Y | Y | Y | Y | Y | Y |
| 11 | 120 | Classic buffer overflow | - | - | - | - | - | - | - |
| 12 | 434 | Unrestricted file upload | - | - | - | - | - | - | - |
| 13 | 476 | NULL pointer dereference | - | - | - | - | - | - | - |
| 14 | 121 | Stack-based buffer overflow | - | - | - | - | - | - | - |
| 15 | 502 | Deserialization of untrusted data | Y | Y | Y | Y | Y | Y | Y |
| 16 | 122 | Heap-based buffer overflow | - | - | - | - | - | - | - |
| 17 | 863 | Incorrect authorization | - | - | - | - | - | - | - |
| 18 | 20 | Improper input validation | Y | - | - | - | - | - | Y |
| 19 | 284 | Improper access control | - | - | - | - | Y | - | Y |
| 20 | 200 | Sensitive information exposure | Y | - | Y | Y | Y | - | - |
| 21 | 306 | Missing authentication | - | Y | - | - | - | - | - |
| 22 | 918 | SSRF | Y | Y | Y | Y | Y | - | - |
| 23 | 77 | Command injection (general) | - | - | - | - | - | - | - |
| 24 | 639 | Authorization bypass via user-controlled key | - | - | - | - | - | - | - |
| 25 | 770 | Allocation of resources without limits | - | - | - | - | - | - | - |

Summary for the languages the scanner supports (Python, JS/TS, Java, Go, PHP, C#): 7 of the 25 CWEs have a rule in every one of them or nearly (79, 89, 22, 78, 502, plus 94 and 352 in most). 18 are weaker or missing.

## 5. What the gaps are

- **Memory-safety CWEs (787, 416, 125, 120, 121, 122, 476):** the scanner's languages are memory-safe, so these mostly belong to C and C++, which the scanner does not support. They are expected gaps and should be reported as "language not supported", never as misses.
- **Authorization and authentication logic (862, 863, 284, 306, 639):** these are about what the code *should* check, which pattern rules cannot see without knowing the application's design. Nearly empty here, and a known weak spot of this kind of tool. AegisScan's own rules add none.
- **Real gaps in supported languages:** unrestricted file upload (434) and resource limits (770) have no rule anywhere. General command injection (77) has one Terraform rule only. SSRF (918) has no AegisScan rule of its own and relies on the registry packs, which do not cover C#. CSRF (352) has no PHP or C# rule.
- **Python gaps:** Python has no rule for 94 (code injection) in Semgrep, but Bandit covers it. 200 is covered by Semgrep only, and 918 by Semgrep only.
- **Gitleaks and OSV** cover secrets and dependencies, which this table does not.

## 6. Limits of this table

- Rule count is not coverage. One CWE with 53 rules (SQL injection) is not "53 times better" than one with 1 rule, and one rule can be too narrow or too noisy.
- Some packs may not fire on a given language in practice. For example the scanner's own PHP rule file notes the registry PHP pack is not loaded, and PHP rules reach it only through the other packs.
- The same weakness can appear under a parent or child CWE (for example CWE-77 versus CWE-78). A tool that tags only the child shows "-" for the parent here.
- Registry packs change over time. This table is a snapshot, and re-running the extraction on another date can give different counts.
- This is a statement about the tools, not a quality claim about AegisScan. No precision or recall can be derived from it.

## 7. What this does and does not justify

It does justify stating, in the README, which Top 25 weaknesses the scanner has rules for and which it has none for. It does not justify adding rules now: per the project's standing rule, detection rules are not changed to improve numbers, and any new rule must be evaluated on frozen labels before and after. The gaps above are a to-do list for that measured work, not a reason to add patterns blindly.
