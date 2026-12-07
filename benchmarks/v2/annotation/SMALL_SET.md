# Small label set: 20 locations (read this first)

This is a practice-sized set, picked by a fixed random seed (20261203) from the 360-location pool. It was not picked by looking at any tool result. It lives in its own database (`small.db`, dataset `dev-small`), separate from the real 360.

## How to open it

```
python -m scanner.annotation serve --db benchmarks/v2/annotation/small.db --dataset dev-small --version 1 --reviewer tarun --port 8768
```

Then open http://127.0.0.1:8768/ . Reviews are saved as you click. You can stop and come back.

## What you see for each location

A piece of code with some lines marked as the target. Decide about the **marked lines**, using the code around them for context.

## The three answers

| Answer | Use it when |
|---|---|
| **Vulnerable** | Data an attacker can control (a web request, a file name, a form field) reaches something dangerous (a database query, a shell command, a file path, `eval`) with no check on the way. Pick the weakness (CWE) if you can. |
| **Not vulnerable** | The code looks risky but is safe: the value is a constant, the query uses placeholders (`?` or `%s` with arguments), the value is checked against an allowed list, or it is test or example code. |
| **Unsure** | You cannot tell from what you see. This is always allowed and is better than guessing. |

Set **confidence** to `certain` only if you could explain in one sentence why it is exploitable or why it is safe. Otherwise `probable`.

## Quick rules of thumb (no coding needed)

1. **A string being glued into a query or command** (`"... " + name`, `f"... {name}"`, `"%s" % name`) next to `execute`, `query`, `exec`, `system`, `subprocess`, `eval` is the classic danger sign. If the glued-in value comes from the user, it is probably Vulnerable.
2. **A question mark or named placeholder with the value passed separately** (`execute("... WHERE id = ?", (id,))`) is the safe form. Probably Not vulnerable.
3. **A fixed password or key written in the code** that looks real (not `your-key-here`, `changeme` or `example`) is Vulnerable (CWE-798). Example or placeholder values in a tutorial or test: Not vulnerable.
4. **Test files** (`test_*.py`, `*.test.js`, `tests/`) are Not vulnerable unless they are the code under test.
5. **Plain text or HTML with no logic** (documentation, templates with only static text): Not vulnerable.
6. **If you cannot find where the value comes from in the code you can see:** Unsure.

## Rules for yourself

- Judge the code only. Do not run the scanner and do not look up the answer online.
- Do not let comments such as "intentionally vulnerable" decide it. Say so in the evidence box if you noticed one.
- Do not ask an AI to decide a label for you. That would make the labels unverified. Asking an AI to *explain* what a line does is fine, as long as the decision is yours.
- A weak or old hash used only for a checksum is not a vulnerability.

## When you are done

1. Tell me. I will run `python -m scanner.annotation summary --db benchmarks/v2/annotation/small.db --dataset dev-small --version 1`.
2. If all 20 are reviewed, the set can be frozen with `--authored-scanner yes`.
3. Twenty labels are too few to give meaningful precision or recall. The result will be reported as a pipeline check and a very small sample, and nothing from it goes into `BASELINE.md` as a quality claim.
