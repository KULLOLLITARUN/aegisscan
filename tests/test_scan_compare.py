"""New versus fixed between two recorded scans, matched by fingerprint. Scores are not touched."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

import main
from scanner.models.finding import Finding, Severity
from scanner.models.scan import ScanResult
from scanner.storage.history import ScanHistoryDB


def _f(fp: str | None, line: int = 1, issue: str = "Command Injection") -> Finding:
    return Finding(file_path=Path("app.py"), issue_type=issue, category="injection", severity=Severity.HIGH,
                   confidence=0.9, line_start=line, line_end=line, evidence="x", explanation="e",
                   rule_source="bandit", fingerprint=fp)


def _scan(root: Path, *findings: Finding) -> ScanResult:
    return ScanResult(target_path=root, security_score=80.0, optimization_score=90.0, findings=list(findings))


def _record(db: ScanHistoryDB, root: Path, *findings: Finding) -> str:
    return db.record_scan(_scan(root, *findings))


def test_new_fixed_and_unchanged_are_decided_by_fingerprint(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path, _f("a" * 16, line=3), _f("b" * 16))
    new = _record(db, tmp_path, _f("a" * 16, line=40), _f("c" * 16))   # "a" moved lines: still the same finding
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
    assert "fingerprint" in cmp.note and not (cmp.new or cmp.fixed or cmp.unchanged)


def test_an_empty_scan_is_comparable(tmp_path: Path) -> None:
    db = ScanHistoryDB(tmp_path / "h.db")
    old = _record(db, tmp_path)
    new = _record(db, tmp_path, _f("a" * 16))
    cmp = db.compare_scans(old, new)
    assert cmp.comparable and len(cmp.new) == 1 and not cmp.fixed


def test_an_existing_database_without_the_column_is_upgraded(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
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
    _record(db, tmp_path, _f("b" * 16))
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
