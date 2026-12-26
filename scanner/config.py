"""
Per-project configuration, read from ``.aegisscan.toml`` in the scan target.

    # .aegisscan.toml
    exclude_dirs = ["tests", "examples"]   # extra directory names skipped by static tools
    exclude_files = [".env", "*.pem", "config/local.*"]   # file patterns skipped by every stage

    [[suppress]]                       # hide one known finding by its fingerprint (shown in the JSON output)
    fingerprint = "3f9a1c07d2b84e55"
    reason = "Reviewed: the value is a category label, not a credential."   # required
    review_by = "2027-06-30"           # optional, YYYY-MM-DD; after it the entry stops hiding the finding

    [[fix_notes]]                      # project advice added to fix prompts (docs/FIX_PROMPTS_DESIGN.md)
    cwe = "CWE-22"                     # optional scopes: cwe, tool, paths (string or list each);
    paths = ["app/*"]                  # a note with no scope applies to every finding
    note = "Use our safe_path() helper in app/files.py for every user-supplied path."

Missing or malformed files fall back to defaults (graceful degradation, plan §2
rule 6) — a bad config must never abort a scan.
"""
from __future__ import annotations

import fnmatch
import logging
import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from scanner.models.cwe import parse_cwe

log = logging.getLogger(__name__)

CONFIG_FILENAME = ".aegisscan.toml"
MAX_FIX_NOTES = 20
MAX_NOTE_CHARS = 500


def _matches(rel_path: str, patterns: tuple[str, ...]) -> bool:
    """A pattern without ``/`` matches the file name; one with ``/`` the whole relative path. Case-insensitive."""
    rel = rel_path.replace("\\", "/").removeprefix("./").lower()
    name = rel.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatchcase(rel if "/" in p else name, p.replace("\\", "/").lower()) for p in patterns)


@dataclass(frozen=True)
class FixNote:
    """Project advice for fix prompts. Every scope that is set must match; none set = every finding."""
    note: str
    cwe: frozenset[str] = frozenset()
    tools: frozenset[str] = frozenset()
    paths: tuple[str, ...] = ()

    def applies(self, cwe: list[str], tool: str, rel_path: str) -> bool:
        return ((not self.cwe or bool(self.cwe.intersection(cwe)))
                and (not self.tools or tool.lower() in self.tools)
                and (not self.paths or _matches(rel_path, self.paths)))


@dataclass(frozen=True)
class Suppression:
    fingerprint: str
    reason: str
    review_by: date | None = None


@dataclass(frozen=True)
class ScanConfig:
    exclude_dirs: frozenset[str] = field(default_factory=frozenset)
    exclude_files: tuple[str, ...] = ()
    fix_notes: tuple[FixNote, ...] = ()
    suppressions: tuple[Suppression, ...] = ()

    def notes_for(self, cwe: list[str], tool: str, rel_path: str) -> list[str]:
        """The fix notes that apply to a finding, in file order."""
        return [n.note for n in self.fix_notes if n.applies(cwe, tool, rel_path)]

    def is_file_excluded(self, rel_path: str) -> bool:
        """True if *rel_path* (relative to the target) matches an ``exclude_files`` pattern.

        A pattern without ``/`` is matched against the file name (``.env``, ``*.pem``); one with
        ``/`` is matched against the whole relative path (``config/local.*``). Case-insensitive.
        """
        return bool(self.exclude_files) and _matches(rel_path, self.exclude_files)


def _str_list(value: object) -> list[str] | None:
    """A string or a list of strings as a list; None when it is neither."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(x, str) for x in value):
        return value
    return None


def _fix_notes(raw: object, path: Path) -> tuple[FixNote, ...]:
    """Parse ``[[fix_notes]]``; a malformed entry is skipped with a warning, never fatal."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        log.warning("%s: fix_notes must be a list of [[fix_notes]] tables — ignored", path)
        return ()
    notes: list[FixNote] = []
    for i, entry in enumerate(raw, 1):
        if len(notes) == MAX_FIX_NOTES:
            log.warning("%s: only the first %d fix_notes are used", path, MAX_FIX_NOTES)
            break
        text = entry.get("note") if isinstance(entry, dict) else None
        scopes = {k: _str_list(entry.get(k, [])) for k in ("cwe", "tool", "paths")} if isinstance(entry, dict) else {}
        if not isinstance(text, str) or not text.strip() or any(v is None for v in scopes.values()):
            log.warning("%s: fix_notes entry %d needs a note (text) and string scopes — skipped", path, i)
            continue
        text = " ".join(text.split())
        cwe = parse_cwe(scopes["cwe"]) if scopes["cwe"] else []
        if scopes["cwe"] and not cwe:
            log.warning("%s: fix_notes entry %d has no valid CWE id — skipped", path, i)
            continue
        notes.append(FixNote(
            note=text if len(text) <= MAX_NOTE_CHARS else text[: MAX_NOTE_CHARS - 1] + "…",
            cwe=frozenset(cwe),
            tools=frozenset(t.strip().lower() for t in scopes["tool"] or []),
            paths=tuple(scopes["paths"] or []),
        ))
    return tuple(notes)


def _review_date(value: object, path: Path, i: int) -> date | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            pass
    log.warning("%s: suppress entry %d has a review_by that is not YYYY-MM-DD — treated as no date", path, i)
    return None


def _suppressions(raw: object, path: Path) -> tuple[Suppression, ...]:
    """Parse ``[[suppress]]``; an entry needs a fingerprint and a reason, else it is skipped with a warning."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        log.warning("%s: suppress must be a list of [[suppress]] tables — ignored", path)
        return ()
    out: list[Suppression] = []
    for i, entry in enumerate(raw, 1):
        fp = entry.get("fingerprint") if isinstance(entry, dict) else None
        reason = entry.get("reason") if isinstance(entry, dict) else None
        if not (isinstance(fp, str) and re.fullmatch(r"[0-9a-f]{16}", fp.strip().lower())
                and isinstance(reason, str) and reason.strip()):
            log.warning("%s: suppress entry %d needs a 16-character hex fingerprint and a reason — skipped", path, i)
            continue
        out.append(Suppression(fp.strip().lower(), " ".join(reason.split()),
                               _review_date(entry.get("review_by"), path, i)))
    return tuple(out)


def review_suppressions(entries: tuple[Suppression, ...], *, found: set[str], shown: set[str], today: date,
                        complete: bool = True, not_used: Sequence[str] = ()) -> tuple[set[str], list[str]]:
    """Decide which ``[[suppress]]`` entries may hide a finding, and say what needs attention.

    *found* are the fingerprints of all findings of the scan, *shown* those a baseline did not already hide.
    *complete* is False when the scan covered only changed files or a tool did not finish: an entry without a
    finding then means nothing, so it is not mentioned. *not_used* names optional tools the scan left out.

    Returns (fingerprints allowed to hide a finding, notes for the user). A note never blocks a scan; only a past
    ``review_by`` stops an entry from hiding its finding.
    """
    active: set[str] = set()
    notes: list[str] = []
    left_out = f" It could also be a finding of {' or '.join(not_used)}, not used in this scan." if not_used else ""
    in_force = {e.fingerprint for e in entries if e.review_by is None or e.review_by >= today}
    for e in entries:
        name = f"Suppression {e.fingerprint}"
        if e.review_by is not None and e.review_by < today:
            expired = f"{name} expired on {e.review_by.isoformat()}"
            if e.fingerprint in in_force:
                notes.append(f"{expired}, but another entry for the same finding still hides it; remove the expired one.")
            elif e.fingerprint in shown:
                notes.append(f"{expired}; its finding is shown again until the entry is reviewed.")
            elif e.fingerprint in found:
                notes.append(f"{expired}; its finding is still hidden by the baseline.")
            elif complete:
                notes.append(f"{expired} and matches no finding in this scan; remove it if the issue is fixed.{left_out}")
            else:
                notes.append(f"{expired}; review or remove it.")
            continue
        if e.fingerprint not in found:
            if complete:
                notes.append(f"{name} matches no finding in this scan. Remove it if the issue is fixed; if the code "
                             f"moved to other lines, the finding has a new fingerprint.{left_out}")
            continue
        active.add(e.fingerprint)
        if e.review_by is None:
            notes.append(f"{name} has no review_by date; add one so it is looked at again.")
        elif (e.review_by - today).days > 365:
            notes.append(f"{name} has a review_by more than a year away ({e.review_by.isoformat()}).")
    return active, notes


def load_config(target: Path) -> ScanConfig:
    path = target / CONFIG_FILENAME
    if not path.is_file():
        return ScanConfig()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        log.warning("Ignoring invalid %s: %s", path, exc)
        return ScanConfig()

    raw = data.get("exclude_dirs", [])
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        log.warning("%s: exclude_dirs must be a list of strings — ignored", path)
        raw = []
    files = data.get("exclude_files", [])
    if not isinstance(files, list) or not all(isinstance(x, str) for x in files):
        log.warning("%s: exclude_files must be a list of strings — ignored", path)
        files = []
    return ScanConfig(exclude_dirs=frozenset(raw), exclude_files=tuple(files),
                      fix_notes=_fix_notes(data.get("fix_notes"), path),
                      suppressions=_suppressions(data.get("suppress"), path))
