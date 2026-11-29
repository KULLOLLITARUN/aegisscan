"""Detect minified or bundled JavaScript by its content (the file name does not always say so)."""
from __future__ import annotations

MIN_CHARS = 2000        # shorter files are never treated as minified
LONG_LINE = 1000        # one line this long is machine output, not hand-written code
AVG_LINE = 200          # or very long lines on average


def looks_minified(text: str) -> bool:
    """True for a bundle or minified file: a line over 1000 characters, or 200+ characters per line."""
    if len(text) < MIN_CHARS:
        return False
    lines = text.splitlines() or [text]
    return max(len(line) for line in lines) > LONG_LINE or len(text) / len(lines) > AVG_LINE
