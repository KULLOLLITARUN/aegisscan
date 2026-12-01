# Label guide (draft)

You label **the code**, not the scanner. Do not run AegisScan or read its output until labels are frozen.

- `vulnerable`: attacker-influenced data reaches a dangerous operation without effective validation, escaping or parameterisation. Name the CWE.
- `not_vulnerable`: a region that looks suspicious but is safe (parameterised query, allow-listed value, constant string). Use it for the clean examples; they are what makes FPR measurable.
- `unsure`: you cannot decide from the code you can see. Prefer `unsure` to guessing.
- `confidence: certain` only when you could explain the exploit or the reason it is safe. Otherwise `probable`.
- `reachable: false` for dead code or code no user input can reach.
- Test fixtures and sample credentials in docs are not actionable: label `not_vulnerable`, and say why in the note.
- A weak hash used for a non-security checksum is a note, not a vulnerability.
- If a comment or name gives the answer away (for example "intentionally vulnerable"), note it; do not let it decide the label on its own.

Corrections after a freeze create a new version with a changelog. A label may not be changed because the scanner disagrees.
