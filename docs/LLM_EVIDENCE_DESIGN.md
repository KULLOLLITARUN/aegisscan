# Evidence-backed LLM findings

Status: built 2026-12-10 on `reduce-weaknesses`, not yet measured on the fix pairs. Phase 1 of the plan that
followed the first LLM run on the dev pairs (`benchmarks/v2/LLM_PAIRS.md`).

## Why

The first scored run of the LLM pass on the 28 dev fix pairs added one pair to static mode (6 to 7 of 27).
It also showed:

- 48 of its 105 findings were on code that is already fixed;
- 13 of 54 answers were not valid JSON even after the repair retry (24% of answers lost);
- none of its findings carried a CWE, so the same-function, CWE-family column could not count them;
- earlier live runs (Gin, NodeGoat; `Plans/REMAINING_ISSUES_AND_TESTING.md`) had the model re-labelling static
  notes as secrets or access-control problems at confidence 1.00.

The model was asked for findings and trusted to place them. This change makes it show its evidence, and checks
that evidence in code before a finding is kept. Nothing is executed: there is no exploit or sandbox step.
AegisScan still writes no fixes: findings feed the fix prompts for the user's own agent.

## What the model must return

Strict JSON (Groq `response_format` `json_schema`, `strict: true`; supported on `openai/gpt-oss-20b`,
`openai/gpt-oss-120b` and `qwen/qwen3.8-27b`), one object per finding:

| Field | Meaning |
|---|---|
| `kind` | One of a fixed list: `sql`, `command`, `code`, `path`, `ssrf`, `xss`, `redirect`, `deserialization`, `xxe`, `ldap`, `xpath`, `nosql`, `template` (flow kinds), `access_control`, `performance`, `prompt_injection` |
| `source_code` | The line where untrusted input enters, copied exactly (null when there is none) |
| `path_code` | Each line in between that carries the value, copied exactly |
| `sink_code` | The dangerous operation, copied exactly |
| `why_unsafe` | Why nothing on the path makes the input safe; for `access_control`, which check is missing |
| `need_context` | Up to 3 function names the model needs to see before it can trace a flow |

The model is told not to report weak crypto, hardcoded secrets or dependency issues: Bandit, Semgrep, Gitleaks and
OSV cover those.

## What AegisScan checks (`scanner/llm/evidence.py`)

1. Each quote's first non-blank line (at least 8 characters, whitespace normalised) must appear in code that was
   sent to the model: the chunk, or a function sent in answer to `need_context`. The original code is searched
   first; a quote of redacted text is placed only if redaction kept the line count (a private key block collapses
   to one line).
2. Flow kinds need a source and a sink, and every quoted step must be found. `access_control` needs a sink and a
   named missing check; a source is optional but must be found if quoted.
3. A finding that fails is dropped, and the reason is counted (`LLMAuditor.dropped`). An LLM finding with no
   recognised kind is dropped too, except a performance remark or a prompt-injection attempt, which keep the
   older rule (located by its quoted line).
4. A kept finding sits on the real sink line, its evidence is that line from the original file, and it carries
   the path as `flow` steps (source, each call, sink), which the HTML report and fix prompts already show.
5. **CWE:** the model never writes one. AegisScan maps the kind to a CWE (`KIND_CWE`) only when the real sink
   line contains a call of that kind (`SINK_HINTS`, a word list per kind); otherwise the CWE stays empty.

## Asking for code

When the answer has `need_context`, the auditor looks each name up among the chunks the scan already made (no
other file is read): up to two definitions and two callers per name, never the asking chunk, at most 12,000
characters in all. Each piece is redacted with the scan's privacy mode and sent inside its own random fence as
untrusted data; names that were not found are listed. There is one such round: a `need_context` in the second
answer is ignored. Requested names must be plain identifiers (a dotted name keeps its last part).

## JSON

The auditor asks for the strict schema. A provider that does not accept `response_format` is sent the request
without it (the manager checks the provider's signature); a Groq model that rejects it is retried once without it
and is sent plain after that. The repair retry is kept for answers that still do not parse. The completion
budget rose from 2,048 to 4,096 tokens, because gpt-oss models spend part of it on reasoning; whether that was a
cause of the lost answers is not yet known.

## Not changed here

- The trigger (which chunks reach the LLM). The deep run in `benchmarks/v2/LLM_PAIRS.md` decides whether it needs
  widening: on 14 of 28 dev pairs no chunk of the fixed files was sent.
- Patch generation and triage prompts.
- Post-processing (`soften_llm_noise`, `_drop_llm_echoes`, `_bound_llm_severity`).

## How it will be judged

`benchmarks/v2/tools/llm_pairs.py run --mode default` on the same 28 dev pairs, against run 1 of
`benchmarks/v2/LLM_PAIRS.md`: fix-region hits in both columns, findings left on the fixed side, answers lost, and
findings dropped by reason. A held-out scoring only once, at the end.
