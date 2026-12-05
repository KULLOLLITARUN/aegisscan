"""
Audit notes: which static rules flag a dangerous API by its presence, not a vulnerability.

A rule like "eval() used", "pickle imported" or "subprocess with shell=True" fires whether or not
attacker input can reach the call. On OWASP BenchmarkPython such rules flagged every safe look-alike
as often as the real cases. They stay in the report, as **audit notes** at low severity with a
bracketed note, so a reviewer can still look; they do not count as "vulnerability found" in the
benchmarks, and at low severity they do not trip ``--fail-on security:high``.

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

from scanner.models.finding import Finding, Severity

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
    """Mark a finding as an audit note: low severity (never raised), note on the explanation."""
    severity = f.severity if f.severity in (Severity.LOW, Severity.INFO) else Severity.LOW
    explanation = f.explanation if f.explanation.startswith(AUDIT_NOTE) else AUDIT_NOTE + f.explanation
    return f.model_copy(update={"audit": True, "severity": severity, "explanation": explanation})
