# MITRE CWE content: vetting note for fix-prompt mitigation lines

Recorded 2026-12-10 on `reduce-weaknesses`. This is an engineering reading of the published terms, **not legal
advice**. It is a record of what was read and what was not. Nothing from MITRE's CWE text is in AegisScan yet, and
no scanner code was changed. It covers item 4 of `docs/FIX_PROMPTS_DESIGN.md` (mitigation lines per CWE).
Rule: only add third-party material after vetting it.

## Verdict

Using CWE content is allowed, with one condition that matters for copying. Two ways to do item 4:

- **A. Our own one-line mitigations plus links to MITRE's CWE pages (recommended).** No MITRE text is copied, so no
  notice is needed in the prompt. This is what `_CWE_HINT` in `scanner/fix_prompts.py` already does for the common CWEs.
  Item 4 would widen it to more CWEs and add a second short line where it helps.
- **B. Copy extracts of MITRE's "Potential Mitigations" text.** Allowed on the condition below, but it costs prompt
  space (the prompt is capped at 8 KB), needs a notice in every prompt or report, and MITRE's text is written for
  design and architecture phases, not for one flagged line, so it is often too general to help an agent.

## What was read (2026-12-10)

| Source | What it says |
|---|---|
| [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html) (page dated 2023-07-20) | MITRE grants a non-exclusive, royalty-free licence to use CWE for research, development and commercial purposes. "Any copy you make for such purposes is authorized on the condition that you reproduce MITRE's copyright designation and this license in any such copy." |
| [CWE FAQ](https://cwe.mitre.org/about/faq.html) (page dated 2026-10-26) | CWE is free to use for any research, development or commercial purpose, per the Terms. It has no section on reusing content in tools or databases and no attribution rule. |
| Trademark | "CWE", CWSS, CWRAF and the CWE logo are MITRE trademarks. Neither page gives rules for writing the name in a product. Naming a weakness by its CWE id, as the scanner already does, is the normal use. |
| Site footer | "Copyright © 2006–2026, The MITRE Corporation." This is the designation as displayed. The Terms do not give a fixed notice string. |

The Terms have no section on modifying, excerpting or summarising entries, and none on "Potential Mitigations"
fields specifically. The only condition is the one on copies above. A general clause asks users to comply with "the
data source's restrictions". MITRE's general site terms (mitre.org/terms) are stricter ("may not be modified or
altered"); the CWE-specific licence appears to take priority for CWE content, but I could not confirm that.

## What was not checked

- No actual "Potential Mitigations" text was read or compared with our wording. Option B would need that, CWE by CWE.
- Whether a shortened or paraphrased extract counts as a "copy" under the condition is unresolved. Treat any
  paraphrase of MITRE text as a copy.
- The CWE list version in use was not looked up (the pages show none). `docs/CWE_COVERAGE.md` records the Top 25 2025 page.
- Not legal advice. MITRE's contact for questions is cwe@mitre.org.

## If option B is chosen later

- Reproduce "Copyright © The MITRE Corporation" and the licence link (https://cwe.mitre.org/about/termsofuse.html) in
  every place the text appears (the prompt, the Markdown file from `--fix-prompts`, the HTML report).
- Mark MITRE text as MITRE's and keep our own lines separate from it.
- Put it inside the DATA block or the references block as a fixed table, never built from scanned text.
- Add a test for the notice and for the 8 KB cap with the longest extract.

## Decision for the owner

Option A or B? A is smaller, has no licence condition to carry and fits the 8 KB cap. B adds MITRE's wording but I
doubt it improves the fix.
