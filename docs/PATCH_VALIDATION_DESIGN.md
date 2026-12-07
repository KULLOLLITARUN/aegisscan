# AI patch validation: design draft

Status: draft for review. Nothing here is implemented. No detection rule is changed by this document.

## 1. What exists today, and the gap

- With `--generate-patches`, [scanner/llm/patcher.py](../scanner/llm/patcher.py) asks the LLM (Groq only) for a unified diff for each high-confidence finding. Each finding records `patch_source` ("llm" or "template") and `patch_applies` (the result of `git apply --check` on a throw-away copy of the file).
- So the only check today is **"does the diff apply?"** A patch can apply cleanly and still leave the bug, introduce a new one, or break the code. The gap is a check of what the patch *does*.
- This is a quality gate on LLM output. It does not make the LLM a detector, and it changes no detection rule. The LLM remains optional, and static mode never calls it.

## 2. What "no_longer_flagged" will and will not mean

A patch earns the label **no_longer_flagged** (not "no_longer_flagged": that word invites reading it as "safe") only if, on a throw-away copy of the code with the patch applied:

1. **It applies** (`git apply --check` already does this).
2. **The original finding is gone.** The same tool, with the same rule, no longer reports it at the patched location (matched by file, rule and a line window that follows the lines the patch moved).
3. **Nothing new appeared.** No finding exists in the patched copy that was absent from the original copy, by rule and file, outside the lines of the original finding. A new finding blocks "no_longer_flagged".
4. **The code still parses.** The patched files parse with the tree-sitter grammar for their language (or, for Python, `ast.parse`). A syntax error blocks "no_longer_flagged".

It will **not** claim the patch is correct or secure. A scanner reporting nothing is weak evidence: the patch may hide the pattern the rule looks for while leaving the flaw (for example renaming a variable so a regex no longer matches). The label says "the scanner no longer objects", and the report must say exactly that. Where the original finding came from a tool that cannot see the change (a cross-file flow, a dependency), the result is **not checkable**, never "no_longer_flagged".

## 3. Outcomes

Each patch gets exactly one of:

| Outcome | Meaning |
|---|---|
| `no_longer_flagged` | Applies, parses, finding gone, nothing new |
| `finding_remains` | Applies, but the same finding is still reported |
| `introduced_findings` | Original gone but a new finding appeared (listed) |
| `does_not_apply` | `git apply --check` rejects it |
| `does_not_parse` | Patched file has a syntax error |
| `not_checkable` | The tool was unavailable or timed out on either copy, the language is unsupported, or the finding is not local to the patched file |

`not_checkable` is never counted as a pass or a failure. It is reported with its count so a pipeline full of `not_checkable` cannot look like a pipeline full of good patches.

## 4. How it works

1. Copy only the affected file (and, for single-file tools, nothing else) into a temp directory. Nothing from the scanned repository is executed. The tools only read files, as in the existing scan.
2. Apply the patch to the copy with the same `git apply` call the patcher already uses.
3. Re-run only the tool that produced the finding, restricted to that file, on both the original and patched copies. Running both copies in the same session removes tool-version drift between the two sides.
4. **Repeat runs.** Semgrep gave 85, 89 and 93 findings on the same folder across three runs. A finding that "disappears" in one run may be run noise. Run each copy three times and call a finding **gone** only if it is absent in all three patched runs and present in at least two of three original runs. Otherwise the outcome is `not_checkable` with the reason "tool not stable on this file".
5. Compare findings by `(rule, file, normalised line window)`. Line numbers shift after a patch, so the window is mapped through the patch's own hunks, in the same way the baseline's fix-region comparison maps lines.
6. Store the outcome next to `patch_applies` on the finding, with the list of any new findings.

Scope in v1: the finding's own file only. Patches that touch several files, or findings that depend on other files, are `not_checkable` until the cross-file work exists.

## 5. How it is evaluated

Two different questions, never mixed:

1. **Does the validator behave correctly?** Hand-written fixtures: a patch that fixes a known SQL injection, one that does nothing, one that renames the variable but keeps the flaw, one that breaks syntax, one that adds a new `eval`. Each has a known expected outcome. These test the code, and they are not reported as quality figures.
2. **Is "no_longer_flagged" a useful signal?** Use real, human-checked data. The 28 vulnerability/fix pairs give a **known-good patch for each bug**: the vulnerable code, the real fix, and the advisory. Apply each real fix with the validator on the vulnerable checkout and record the outcome. Report, per tool, how many real fixes come out `no_longer_flagged`, `finding_remains` and `not_checkable`.
   - Today only 3 of 28 pairs have a Semgrep finding at the fix region at all, and 25 of 28 have a one-file checkout, so most pairs will be `not_checkable` for lack of an original finding. That is an honest result and gets reported as such.
   - Where the baseline *did* hit and the finding was gone in the fixed code (3 pairs), the validator should agree. Disagreement is a bug to investigate.
3. **LLM patch quality on its own** is a separate measurement and needs human review of a sample: a person reads each LLM patch and rules whether it fixes the flaw. The validator is then scored against those human rulings (does "no_longer_flagged" agree with "a person says it fixes it?"). That needs labels from a person, and nothing is labelled by AI.

Not counted as failures: unsupported languages, scans that failed, patches nobody reviewed.

## 6. Risks

- **Rule evasion looks like a fix.** The main risk, and the reason the label is worded as "the scanner no longer objects". The human-review sample in 5.3 measures how often it happens.
- **Tool noise.** Handled by repeated runs (4.4). Runtime is about 6 scans per patch, so the validator runs only on patches that apply, with a per-patch time limit.
- **Privacy.** Patched code is scanned locally. No code leaves the machine for validation. Only the existing optional LLM call sends (redacted) code, and only to Groq.
- **Scope creep into a test runner.** The validator will not run project tests, build the project or execute any code. It is a static check only.

## 7. Phases and stop points

| Phase | Output | Stop if |
|---|---|---|
| 1 | Validator on one file, fixtures for all outcomes in section 3 | fixtures cannot express an outcome cleanly |
| 2 | Repeat-run logic and line-window mapping | a stable tool still disagrees with itself on a clean file |
| 3 | Run on the real fixes of the 28 pairs (5.2) | agreement with the baseline's "gone in fixed code" is poor |
| 4 | Human-reviewed sample of LLM patches (5.3) | no_longer_flagged patches that a person says do not fix the flaw are common |
| 5 | Wire the outcome into the report and the finding model | none of the above stopped it |

## 8. Decisions (2026-12-03)

Settled:
1. **Name:** the outcome is `no_longer_flagged`, not `validated`, so nobody reads it as "safe". It means the scanner no longer objects, and nothing more.
2. **Repeat runs:** three scans per side, six per patch. They run only on patches that apply, under a per-patch time limit.
4. **`introduced_findings`:** the patch is still shown, with a clear warning and the list of new findings. Hiding it would make the tool look cleaner than it is.

Still open, and only the owner can settle it:
3. **Who reviews the LLM patch sample** in section 5.3. It must be a person.
