"""
Tool status — lets each runner say "I did not run" or "I ran incompletely", and why.

Every runner returns ``list[Finding]``, and an empty list used to mean four different things:
nothing found, tool not installed, tool timed out, tool errored. A scan where Semgrep silently
failed then looked exactly like a clean scan, with a better score. Runners now call
``problem(tool, reason)`` on each of those paths, and ``run_all_tools`` collects the reasons into
``ScanResult.static_tool_issues`` so the CLI, the HTML report and the web UI can say so.

The collector is a context variable, so concurrent scans in different server threads do not mix
their reports, and a runner called outside ``collect()`` (a unit test, the benchmark) just logs.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_current: ContextVar[dict[str, str] | None] = ContextVar("aegisscan_tool_issues", default=None)
# Per tool: the files it gave up on (it ran, but dropped those files' results), and whether it also had
# a problem that affects the whole run. Kept beside ``_current`` so the benchmark can tell the two apart.
_gave_up: ContextVar[dict[str, set[str]] | None] = ContextVar("aegisscan_tool_gave_up", default=None)
_whole_run: ContextVar[set[str] | None] = ContextVar("aegisscan_tool_whole_run", default=None)
# Per tool and file: the error types the tool reported for that file (diagnosis only, never scored).
_file_errors: ContextVar[dict[str, dict[str, set[str]]] | None] = ContextVar("aegisscan_tool_file_errors",
                                                                            default=None)


def problem(tool: str, reason: str) -> None:
    """Record that *tool* did not run, or ran incompletely, because of *reason*. The first reason
    per tool is kept (a later batch failing the same way adds nothing)."""
    issues = _current.get()
    if issues is not None:
        issues.setdefault(tool, reason)
    whole = _whole_run.get()
    if whole is not None:
        whole.add(tool)


def gave_up_on(tool: str, files: list[str], reason: str) -> None:
    """Record that *tool* ran but dropped the results for *files* (relative paths), e.g. a rule timeout.

    Users see *reason* like any other problem. ``files_only()`` lets a caller that knows which files
    matter (the benchmark) count the run as complete for every other file.
    """
    issues = _current.get()
    if issues is not None:
        issues.setdefault(tool, reason)
    gave_up = _gave_up.get()
    if gave_up is not None:
        gave_up.setdefault(tool, set()).update(files)


def files_only() -> dict[str, list[str]]:
    """Inside ``collect()``: tools whose only problem was giving up on some files, with those files."""
    gave_up, whole = _gave_up.get() or {}, _whole_run.get() or set()
    return {tool: sorted(files) for tool, files in gave_up.items() if tool not in whole}


def file_error(tool: str, file: str, kind: str) -> None:
    """Record that *tool* reported an error of type *kind* for *file* (a relative path).

    For diagnosis only: when a file's results vanish between two runs, this says what the tool
    reported for it. It changes no score and shows nothing to users; ``gave_up_on`` does that.
    """
    errors = _file_errors.get()
    if errors is not None:
        errors.setdefault(tool, {}).setdefault(file, set()).add(kind)


def file_errors() -> dict[str, dict[str, list[str]]]:
    """Inside ``collect()``: per tool, the files it reported errors for, with the sorted error types."""
    return {tool: {file: sorted(kinds) for file, kinds in sorted(files.items())}
            for tool, files in (_file_errors.get() or {}).items()}


@contextmanager
def collect() -> Iterator[dict[str, str]]:
    """Collect ``problem()`` calls made inside the block into the yielded dict (tool -> reason).

    Inside an already open ``collect()`` the same dict is shared, so a caller can open one around
    ``run_all_tools`` and still see what it recorded.
    """
    existing = _current.get()
    if existing is not None:
        yield existing
        return
    issues: dict[str, str] = {}
    token = _current.set(issues)
    gave_up_token = _gave_up.set({})
    whole_token = _whole_run.set(set())
    errors_token = _file_errors.set({})
    try:
        yield issues
    finally:
        _file_errors.reset(errors_token)
        _whole_run.reset(whole_token)
        _gave_up.reset(gave_up_token)
        _current.reset(token)
