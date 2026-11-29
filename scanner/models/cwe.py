"""CWE ids on findings: one normal form ("CWE-89"), parsed from whatever a tool reports."""
from __future__ import annotations

import re

_CWE_RE = re.compile(r"CWE[-_ ]?(\d{1,5})", re.IGNORECASE)
MAX_CWES = 5


def _ids(value: object) -> list[int]:
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, int):
        return [value] if value > 0 else []
    if isinstance(value, dict):                  # Bandit: {"id": 78, "link": "..."}
        return _ids(value.get("id"))
    if isinstance(value, (list, tuple, set)):
        return [n for item in value for n in _ids(item)]
    text = str(value).strip()
    if text.isdigit():
        return [int(text)] if int(text) > 0 else []
    return [int(m) for m in _CWE_RE.findall(text)]


def parse_cwe(*values: object) -> list[str]:
    """Normalised, de-duplicated CWE ids ("CWE-78") from any mix of ints, strings, lists and dicts.

    Accepts 78, "78", "CWE-78: OS Command Injection", ["CWE-78", "CWE-88"] and Bandit's
    ``{"id": 78}``. Anything unrecognised is ignored; at most MAX_CWES are kept.
    """
    seen: list[str] = []
    for value in values:
        for n in _ids(value):
            tag = f"CWE-{n}"
            if tag not in seen:
                seen.append(tag)
    return seen[:MAX_CWES]
