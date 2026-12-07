"""
Audit notes: which static rules flag a dangerous API by its presence, not a vulnerability.

A rule like "eval() used", "pickle imported" or "subprocess with shell=True" fires whether or not
attacker input can reach the call. On OWASP BenchmarkPython such rules flagged every safe look-alike
as often as the real cases. They are reported as **audit notes**: the tool's own severity and
confidence are kept, the ``audit`` flag is set and a bracketed note says why. The OWASP scorecard
does not count them as "vulnerability found"; the real-code fix-pair baseline reports detection with
and without them.

Severity is kept on purpose. On the 28 real vulnerability/fix pairs (benchmarks/v2), two of the four
bugs AegisScan flagged were flagged only by audit rules (``yaml.load`` in suricata-update, a function
argument reaching ``child_process`` in logkitty): in CLI and library code the input comes from an
argument or a file, so no taint rule sees a source. Lowering audit notes to low severity would have
let ``--fail-on security:high`` pass those real bugs. Confidence is kept too: lowering it made real
true positives in the project corpus under-confident and broke the calibration gate (ECE 0.218 > 0.20);
the ``audit`` flag and the UI badge carry the "weak evidence" signal instead.

The classification is fixed here, by what each rule checks, and was written before it was scored:

* Semgrep: the registry's own label. A rule whose ``metadata.subcategory`` is ``audit`` or
  ``secure default`` is an audit rule; ``vuln`` and unlabelled rules (including AegisScan's
  bundled rules) are not. Semgrep's label is used as given, never overridden for a score.
* Bandit has no such label, so ``BANDIT_AUDIT_TESTS`` lists the checks whose danger depends on
  where the input comes from: code execution, deserialization, XML parsing, shell and SQL
  building, and every import-only note. Checks where the presence *is* the problem (weak hashes,
  ``random``, TLS ``verify=False``, hardcoded passwords, ``debug=True``, ...) are not audit rules.
"""
from __future__ import annotations

from scanner.models.finding import Finding

AUDIT_NOTE = "[audit note: dangerous API used; no evidence that attacker input reaches it] "

SEMGREP_AUDIT_SUBCATEGORIES: frozenset[str] = frozenset({"audit", "secure default"})

BANDIT_AUDIT_TESTS: frozenset[str] = frozenset({
    "B102",                     # exec used
    "B301", "B302",             # pickle, marshal loads
    "B307",                     # eval
    "B308", "B703",             # Django mark_safe
    "B310",                     # urllib urlopen (scheme depends on the URL's source)
    "B313", "B314", "B315", "B316", "B317", "B318", "B319", "B320",   # XML parsers
    "B506",                     # yaml.load
    "B601", "B602", "B603", "B604", "B605", "B606", "B607", "B609",   # shell / process execution
    "B608",                     # SQL built from strings
    "B610", "B611",             # Django extra() / RawSQL
}) | frozenset(f"B4{n:02d}" for n in range(1, 100))   # every import-only note (B401-B499)


def is_bandit_audit(test_id: str) -> bool:
    return test_id.strip().upper() in BANDIT_AUDIT_TESTS


def is_semgrep_audit(metadata: object) -> bool:
    """True when the rule's own ``subcategory`` metadata names it an audit or secure-default rule."""
    if not isinstance(metadata, dict):
        return False
    sub = metadata.get("subcategory")
    labels = sub if isinstance(sub, list) else [sub]
    return any(isinstance(x, str) and x.strip().lower() in SEMGREP_AUDIT_SUBCATEGORIES for x in labels)


def as_audit(f: Finding) -> Finding:
    """Mark a finding as an audit note: severity and confidence kept, note added to the explanation once."""
    if f.audit:
        return f
    return f.model_copy(update={
        "audit": True,
        "explanation": AUDIT_NOTE + f.explanation,
    })
