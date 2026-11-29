# Held-out evaluation

A check of AegisScan on code it was never tuned on, so the numbers are not flattered by the project's own corpus.

**Repos:** [vulpy](https://github.com/fportantier/vulpy) and [Vulnerable-Flask-App](https://github.com/we45/Vulnerable-Flask-App), both deliberately vulnerable Python apps. Shallow clones, scanned static-only.

**Files**
- `sheet_key.json`: the 122 findings (AegisScan's, plus the 2 only Semgrep or Bandit reported), with where they are, what tool made them, and whether plain Semgrep or Bandit also reported them. No code is stored.
- `model_labels.json`: a label for each (TP real issue, FP not worth acting on). **Written by the model, not by a person.** The 6 uncertain ones were resolved by reading the repositories. Treat as a first pass.
- `labelling_sheet.md` (not in git: it quotes other projects' code and their sample passwords): the blinded sheet a person can fill in. Tool, severity and confidence are hidden. If you label it, score against your labels instead of `model_labels.json`.

**Method:** findings are matched across tools by file, a line window of 2 and the issue title. "Real issues found" is measured against the real issues that at least one tool reported: planted bugs every tool missed are not counted.

**Limits:** two small apps; one labeller who is the same kind of system as the thing being measured; "best practice" and "performance" findings are judgement calls (test code, localhost URLs and public keys in /tmp were labelled false positives, and a person may disagree).
