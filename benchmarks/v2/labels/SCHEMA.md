# Label file schema (v2)

One JSON file per source in this folder. See `docs/BENCHMARK_SPEC.md` section 4.

```json
{
  "source": "dvna",
  "commit": "<40-character sha>",
  "labeller": "<name or id>",
  "labelled_at": "2026-12-01",
  "workflow": "single-labeller",
  "labeller_authored_scanner": true,
  "unresolved_disputes": 0,
  "line_tolerance": 1,
  "files": [
    {"path": "core/appHandler.js", "scope": "full", "labels": [
      {"id": "dvna-001", "lines": [12, 14], "cwe": "CWE-89", "category": "injection",
       "verdict": "vulnerable", "confidence": "certain", "reachable": true,
       "note": "string concat into raw query"}
    ]}
  ]
}
```

- `workflow`: `single-labeller` (default if missing) or `two-reviewer`.
- `labeller_authored_scanner`: `true` or `false`. If the field is missing, reports say the authorship is not recorded.
- `labeller: "ai-draft"`: the whole file is skipped and counted. A person decides every label.
- `scope`: `full` (exhaustively labelled; a finding on no label is a false positive) or `partial` (findings outside labelled regions are ignored).
- `verdict`: `vulnerable`, `not_vulnerable` or `unsure`. `unsure` is excluded from the primary metrics. A reviewer labels the code, never "true/false positive".
- `confidence`: `certain` (counted) or `probable` (excluded unless `--include-probable`).
- `id` is unique across all files. A file path may be labelled in only one file.
