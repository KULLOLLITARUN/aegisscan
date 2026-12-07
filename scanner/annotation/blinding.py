"""Path blinding: what a reviewer is allowed to see of a file path.

The real source id and path stay in the database for the evaluator. The browser only ever gets a
display path with the source dropped and answer-revealing segments replaced by a neutral token.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath

NEUTRAL = "x"
# Segments that hint at the label ("vulnerable/", "tests/", "safe_sql.py"). Matched as substrings.
_BANNED = re.compile(
    r"(vulnerab|vuln|exploit|insecure|secure|unsafe|safe|clean|bad|good|fixture|test|spec|poc|payload|"
    r"malicious|attack|cve|demo|sample|example|benchmark|juice|goat|dvwa|dvna|webgoat)",
    re.IGNORECASE,
)


def redact_path(path: str) -> str:
    """Display path for a reviewer: no source name, banned words replaced, extension kept."""
    parts = [p for p in PurePosixPath(path.replace("\\", "/")).parts if p not in ("/", ".", "..")]
    if not parts:
        return NEUTRAL
    out = [NEUTRAL if _BANNED.search(seg) else seg for seg in parts[:-1]]
    last = PurePosixPath(parts[-1])
    stem = NEUTRAL if _BANNED.search(last.stem) else last.stem
    ext = last.suffix if not _BANNED.search(last.suffix) else ""
    out.append(stem + ext)
    return "/".join(out)


def leaks(text: str, forbidden: list[str]) -> list[str]:
    """Which of *forbidden* (source ids, real paths) appear in *text*. Used by tests and a final guard."""
    low = text.lower()
    return [f for f in forbidden if f and f.lower() in low]
