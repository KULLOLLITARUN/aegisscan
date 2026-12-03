# Licence notes: rules and tools the scanner uses

Status: notes from 2026-12-03. This is an engineering reading of the published terms, **not legal advice**. Nothing here changes code. Re-check before sharing the scanner widely, hosting it, or selling anything built on it.

## 1. What the scanner does today

- At scan time it downloads five Semgrep registry packs onto the user's machine: `p/python`, `p/javascript`, `p/owasp-top-ten`, `p/security-audit`, `p/nodejsscan` ([semgrep_runner.py](../scanner/static_analysis/semgrep_runner.py)). Registry rules are not copied into this repo.
- It also ships its own Semgrep rules in [scanner/static_analysis/rules/](../scanner/static_analysis/rules) (C#, Go, Java, JavaScript, PHP), headed as AegisScan's own.

## 2. Licence of each registry pack (read from the rule metadata, 2026-12-03)

| Pack | Rules | Licence recorded in the rules |
|---|---:|---|
| `p/python` | 151 | Semgrep Rules License v1.0 |
| `p/javascript` | 74 | Semgrep Rules License v1.0 |
| `p/owasp-top-ten` | 560 | Semgrep Rules License v1.0 |
| `p/security-audit` | 225 | Semgrep Rules License v1.0 |
| `p/nodejsscan` | 114 | LGPL-3.0-or-later |

So 4 of the 5 packs are under the Semgrep Rules License, and `p/nodejsscan` is LGPL-3.0-or-later (an open source licence). The earlier open question about `p/nodejsscan` is closed.

## 3. The Semgrep Rules License v1.0

Read from [semgrep.dev/legal/rules-license](https://semgrep.dev/legal/rules-license) and [docs.semgrep.dev/licensing](https://docs.semgrep.dev/licensing):

- It grants use "only for your own internal business purposes".
- It says the licence does not allow you to "distribute the rules, or to make them available to others as a service".
- You may not remove or obscure its notices. Modified copies must carry a notice that they were modified.
- The docs add: "Vendors cannot use Semgrep-maintained rules in competing products or SaaS offerings."
- Rules from third-party repositories in the registry keep their own licence.
- Semgrep's engine is LGPL 2.1, which is a separate matter from the rules.
- The docs give partnerships@semgrep.com for questions about use in your own code analysis tools.

## 4. My reading for AegisScan (not legal advice)

| Situation | Reading |
|---|---|
| You or a user runs the scanner on their own code, rules downloaded to their machine | Within the terms |
| The repo does not bundle, mirror or host Semgrep's rules | Not distributing them. This holds only while the repo keeps not copying them |
| AegisScan run as a hosted service that scans other people's code with these packs | Close to "available to others as a service". **Risk** |
| Selling AegisScan, or offering it as a product that competes with Semgrep | The "competing products" language in the docs applies. **Risk** |
| Other people installing your open-source scanner and running it on their own code | Not addressed by either page. Unresolved |

## 5. Gaps and what was not checked

- Whether other people running the scanner count as "internal business purposes" is unresolved. Only Semgrep can settle it.
- I did not compare AegisScan's own rule files with the registry rules for copied text. If they were written from scratch they are yours. If any were adapted from a registry rule, the original's licence applies to that part.
- `p/nodejsscan` is LGPL-3.0-or-later. Using it at run time is fine. Copying its rules into the repo would bring LGPL conditions.
- The licences of Bandit, Gitleaks, OSV-Scanner and the tree-sitter grammars were not re-checked in this pass.
- Joern was vetted separately and is Apache-2.0 (see section 10 of [CROSS_FILE_TAINT_DESIGN.md](CROSS_FILE_TAINT_DESIGN.md)). It is a candidate only and is not used.
- CodeQL and SonarQube Community were checked earlier. They do not fit a shipped scanner (CodeQL's terms restrict automated use, and SonarQube's analyzers are source-available, not open source).

## 6. Options, in order of effort

1. **Do nothing** while AegisScan stays personal or research use, and keep not bundling registry rules.
2. **Ask Semgrep** whether an open-source tool that downloads their rules on the user's machine is allowed, before sharing widely or hosting.
3. **Make the registry packs optional**, so the scanner works from AegisScan's own rules plus permissively licensed ones. This reduces coverage (see [CWE_COVERAGE.md](CWE_COVERAGE.md)), so any such change must be measured on frozen labels, not decided by feel.
4. **Switch the engine to Opengrep** (LGPL 2.1 fork of the Semgrep engine) with community-written rules. Its rule licences and the permissive rule repository mentioned in one article are not verified. This needs its own vetting.

Whichever is chosen, none of these changes detection rules to improve numbers.
