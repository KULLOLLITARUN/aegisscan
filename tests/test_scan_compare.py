"""New versus fixed between two recorded scans, matched by fingerprint. Scores are not touched."""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

import main
from scanner.models.finding import Finding, Severity
from scanner.models.scan import ScanResult
from scanner.storage.history import ScanHistoryDB


def _f(fp: str | None, line: int = 1, issue: str = "Command Injection", source: str = "bandit") -> Finding:
    return Finding(file_path=Path("app.py"), issue_type=issue, category="injection", severity=Severity.HIGH,
                   confidence=0.9, line_start=line, line_end=line, evidence="x", explanation="e",
                   rule_source=source, fingerprint=fp)


def _scan(root: Path, *findings: Finding, **fields: Any) -> ScanResult:
    fields.setdefault("static_tools_run", ["bandit", "semgrep"])
    return ScanResult(target_path=root, security_score=80.0, optimization_score=90.0, findings=list(findings), **fields)


def _record(db: ScanHistoryDB, root: Path, *findings: Finding, changed_only: bool = False, **fields: Any) -> str:
    return db.record_scan(_scan(root, *findings, **fields), changed_only=changed_only)


def test_new_fixed_and_unchanged_are_decided_by_fingerprint(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path, _f("a" * 16, line=3), _f("b" * 16, issue="Weak Hash"))
    new = _record(db, tmp_path, _f("a" * 16, line=4), _f("c" * 16, issue="Open Redirect"))
    cmp = db.compare_scans(old, new)
    assert cmp.comparable
    assert [r["fingerprint"] for r in cmp.new] == ["c" * 16]
    assert [r["fingerprint"] for r in cmp.fixed] == ["b" * 16]
    assert [r["fingerprint"] for r in cmp.unchanged] == ["a" * 16]


def test_duplicates_are_counted(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path, _f("a" * 16), _f("a" * 16), _f("a" * 16))
    new = _record(db, tmp_path, _f("a" * 16), _f("a" * 16))
    cmp = db.compare_scans(old, new)
    assert (len(cmp.new), len(cmp.fixed), len(cmp.unchanged)) == (0, 1, 2)


def test_a_scan_without_fingerprints_is_not_compared_and_says_why(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path, _f(None))
    new = _record(db, tmp_path, _f("a" * 16))
    cmp = db.compare_scans(old, new)
    assert not cmp.comparable
    assert "older version" in cmp.note and not (cmp.new or cmp.fixed or cmp.unchanged)


def test_an_empty_scan_is_comparable(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path)
    new = _record(db, tmp_path, _f("a" * 16))
    cmp = db.compare_scans(old, new)
    assert cmp.comparable and len(cmp.new) == 1 and not cmp.fixed


def _old_database(path: Path) -> None:
    """A history file as it was before fingerprints and coverage were stored."""
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE scans (scan_id TEXT PRIMARY KEY, timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          target_path TEXT NOT NULL, security_score REAL, optimization_score REAL,
          files_analyzed INTEGER NOT NULL DEFAULT 0, files_discovered INTEGER NOT NULL DEFAULT 0,
          total_findings INTEGER NOT NULL DEFAULT 0, critical_count INTEGER NOT NULL DEFAULT 0,
          high_count INTEGER NOT NULL DEFAULT 0, medium_count INTEGER NOT NULL DEFAULT 0,
          low_count INTEGER NOT NULL DEFAULT 0, info_count INTEGER NOT NULL DEFAULT 0,
          llm_requests_count INTEGER NOT NULL DEFAULT 0, llm_latency_seconds REAL NOT NULL DEFAULT 0.0,
          duration_seconds REAL NOT NULL DEFAULT 0.0);
        CREATE TABLE scan_findings (id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT NOT NULL,
          scan_id TEXT NOT NULL, file_path TEXT NOT NULL, issue_type TEXT NOT NULL, category TEXT NOT NULL,
          severity TEXT NOT NULL, confidence REAL NOT NULL, line_start INTEGER NOT NULL, line_end INTEGER NOT NULL,
          rule_source TEXT NOT NULL, has_fix_patch BOOLEAN NOT NULL DEFAULT 0);
    """)
    conn.close()


def test_an_existing_database_without_the_column_is_upgraded(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    _old_database(path)
    db = ScanHistoryDB(path)
    _record(db, tmp_path, _f("a" * 16))
    assert len(db.compare_scans(*[r["scan_id"] for r in db.get_history(limit=1)] * 2).unchanged) == 1


def test_compare_latest_uses_the_last_two_scans_of_that_target(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    other = tmp_path / "other"
    other.mkdir()
    _record(db, tmp_path, _f("a" * 16))
    assert db.compare_latest(tmp_path) is None                      # one scan: nothing to compare
    _record(db, other, _f("z" * 16))                                # a different target must not interfere
    _record(db, tmp_path, _f("b" * 16, issue="Weak Hash"))
    cmp = db.compare_latest(tmp_path)
    assert [r["fingerprint"] for r in cmp.new] == ["b" * 16] and [r["fingerprint"] for r in cmp.fixed] == ["a" * 16]


def test_compare_does_not_change_the_stored_scores(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    _record(db, tmp_path, _f("a" * 16))
    _record(db, tmp_path, _f("b" * 16))
    before = db.get_history(tmp_path)
    db.compare_latest(tmp_path)
    assert db.get_history(tmp_path) == before


def test_the_cli_prints_new_and_fixed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                      capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("AEGISSCAN_HISTORY_DB", str(tmp_path / "h.db"))
    db = ScanHistoryDB()
    _record(db, tmp_path, _f("a" * 16, issue="Old Problem"))
    _record(db, tmp_path, _f("b" * 16, issue="Fresh Problem"))
    assert main._build_parser().parse_args(["--compare", str(tmp_path)]).compare is True
    main._print_compare(tmp_path)
    out = capsys.readouterr().out
    assert "New" in out and "Fresh Problem" in out and "Fixed" in out and "Old Problem" in out


def test_the_cli_says_so_with_fewer_than_two_scans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("AEGISSCAN_HISTORY_DB", str(tmp_path / "h.db"))
    main._print_compare(tmp_path)
    assert "two" in capsys.readouterr().out.lower()


def test_a_scan_of_changed_files_only_is_not_compared(tmp_path: Path) -> None:
    """Found on a real scan: one comment added, then --changed-only, and 43 untouched findings looked fixed."""
    db = ScanHistoryDB(tmp_path / "h.db")
    first = _record(db, tmp_path, _f("a" * 16), _f("b" * 16, issue="Weak Hash"))
    changed = _record(db, tmp_path, _f("a" * 16), changed_only=True)
    assert db.compare_latest(tmp_path) is None                       # only one full scan so far
    direct = db.compare_scans(first, changed)
    assert not direct.comparable and "changed files" in direct.note and not direct.fixed
    second = _record(db, tmp_path, _f("a" * 16))
    cmp = db.compare_latest(tmp_path)
    assert (cmp.old_scan_id, cmp.new_scan_id) == (first, second)
    assert [r["fingerprint"] for r in cmp.fixed] == ["b" * 16]


def test_missing_findings_of_a_tool_that_failed_are_not_called_fixed(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path, _f("a" * 16, source="semgrep"), _f("b" * 16, issue="Weak Hash"))
    new = _record(db, tmp_path, static_tools_run=["bandit"], static_tool_issues={"semgrep": "timed out after 300 s"})
    cmp = db.compare_scans(old, new)
    assert [r["fingerprint"] for r in cmp.fixed] == ["b" * 16]        # Bandit did finish
    assert [r["fingerprint"] for r in cmp.not_confirmed] == ["a" * 16]
    assert cmp.reasons == {"semgrep": "timed out after 300 s"}


def test_findings_of_a_tool_that_failed_in_the_older_scan_are_only_maybe_new(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path, static_tools_run=["bandit"], static_tool_issues={"semgrep": "timed out after 300 s"})
    new = _record(db, tmp_path, _f("a" * 16, source="semgrep"), _f("b" * 16, issue="Weak Hash"))
    cmp = db.compare_scans(old, new)
    assert [r["fingerprint"] for r in cmp.new] == ["b" * 16]
    assert [r["fingerprint"] for r in cmp.maybe_new] == ["a" * 16]
    assert cmp.maybe_new_reasons == {"semgrep": "timed out after 300 s"}


@pytest.mark.parametrize("provider", [None, "groq"])
def test_a_missing_llm_finding_is_never_called_fixed(tmp_path: Path, provider: str | None) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path, _f("a" * 16, source="llm"), llm_provider="groq")
    new = _record(db, tmp_path, llm_provider=provider)
    cmp = db.compare_scans(old, new)
    assert not cmp.fixed and len(cmp.not_confirmed) == 1
    assert ("can miss" if provider else "not used") in cmp.reasons["llm"]


@pytest.mark.parametrize(("source", "tool"), [("osv", "osv-scanner"), ("aegis-opt", "aegis-optimizer")])
def test_tools_whose_findings_use_another_name_are_recognised(tmp_path: Path, source: str, tool: str) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path, _f("a" * 16, source=source), static_tools_run=[tool])
    assert len(db.compare_scans(old, _record(db, tmp_path, static_tools_run=[tool])).fixed) == 1
    # e.g. --privacy strict: OSV-Scanner is left out without being reported as a problem
    assert len(db.compare_scans(old, _record(db, tmp_path)).not_confirmed) == 1


def test_lines_added_above_a_finding_do_not_make_it_new_and_fixed(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path, _f("a" * 16, line=3), _f("b" * 16, line=30))
    new = _record(db, tmp_path, _f("c" * 16, line=43), _f("d" * 16, line=70), _f("e" * 16, line=90))
    cmp = db.compare_scans(old, new)
    assert (len(cmp.new), len(cmp.fixed), len(cmp.unchanged), cmp.moved) == (1, 0, 2, 2)


def test_an_old_scan_with_no_findings_is_not_taken_as_clean(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    _old_database(path)
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO scans (scan_id, target_path) VALUES ('old', ?)", (str(tmp_path.resolve()),))
    conn.commit()
    conn.close()
    db = ScanHistoryDB(path)
    cmp = db.compare_scans("old", _record(db, tmp_path, _f("a" * 16)))
    assert not cmp.comparable and not cmp.new


def test_several_threads_can_open_an_old_database_at_once(tmp_path: Path) -> None:
    for attempt in range(8):
        path = tmp_path / f"old{attempt}.db"
        _old_database(path)
        barrier, errors = threading.Barrier(4), []

        def _open(path: Path = path, barrier: threading.Barrier = barrier, errors: list[str] = errors) -> None:
            barrier.wait()
            try:
                ScanHistoryDB(path)
            except Exception as exc:  # noqa: BLE001 - reported by the assert below
                errors.append(str(exc))

        threads = [threading.Thread(target=_open) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors


def test_the_cli_says_why_a_missing_finding_is_not_confirmed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                            capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("AEGISSCAN_HISTORY_DB", str(tmp_path / "h.db"))
    db = ScanHistoryDB()
    _record(db, tmp_path, _f("a" * 16, source="semgrep"))
    _record(db, tmp_path, static_tools_run=["bandit"], static_tool_issues={"semgrep": "timed out after 300 s"})
    main._print_compare(tmp_path)
    out = capsys.readouterr().out
    assert "Fixed 0" in out and "Not confirmed 1" in out and "semgrep: timed out after 300 s" in out


def test_run_records_whether_only_changed_files_were_scanned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bool] = []
    monkeypatch.setattr(ScanHistoryDB, "record_scan", lambda self, result, changed_only=False: seen.append(changed_only))
    monkeypatch.setattr(main, "run_all_tools", lambda *a, **k: ([], []))
    monkeypatch.setattr(main, "get_changed_files", lambda *a, **k: set())
    main.run(tmp_path, static_only=True)
    main.run(tmp_path, static_only=True, changed_only=True)
    monkeypatch.setattr(main, "get_changed_files", lambda *a, **k: None)   # not a Git repo: everything is scanned
    main.run(tmp_path, static_only=True, changed_only=True)
    assert seen == [False, True, False]
