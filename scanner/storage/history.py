"""
ScanHistoryDB — V9 SQLite scan history persistence engine.

Manages recording and querying historical scan results and security score trends.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from scanner.models.scan import ScanResult

log = logging.getLogger(__name__)

_DEFAULT_DB_NAME = "history.db"
_SCHEMA_FILE = Path(__file__).parent / "schema.sql"
# Findings name their tool by rule_source; these two differ from the tool's name in static_tools_run.
_TOOL_OF_SOURCE = {"osv": "osv-scanner", "aegis-opt": "aegis-optimizer"}
_TOO_OLD = ("One of these scans was recorded by an older version that did not store enough to match its findings. "
            "Scan again to start a comparable history.")


def default_db_path() -> Path:
    """Where scan history lives: one file in AegisScan's own data folder, never inside a scanned folder.

    Override with AEGISSCAN_HISTORY_DB (a file path).
    """
    override = os.environ.get("AEGISSCAN_HISTORY_DB", "").strip()
    if override:
        return Path(override).expanduser()
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "AegisScan" / _DEFAULT_DB_NAME


@dataclass
class ScanComparison:
    """Findings of two scans matched by fingerprint, then by file and rule for those whose lines moved.

    ``new``, ``unchanged`` and ``maybe_new`` are rows of the newer scan; ``fixed`` and ``not_confirmed`` rows of
    the older one. A missing finding counts as fixed only when its tool finished in the newer scan; otherwise it
    is in ``not_confirmed``. In the same way ``maybe_new`` holds findings of a tool that did not finish in the
    older scan. ``reasons`` and ``maybe_new_reasons`` say why, per tool. Scans recorded before fingerprints and
    coverage were stored are not compared."""

    old_scan_id: str
    new_scan_id: str
    comparable: bool = True
    note: str = ""
    new: list[dict[str, Any]] = field(default_factory=list)
    fixed: list[dict[str, Any]] = field(default_factory=list)
    unchanged: list[dict[str, Any]] = field(default_factory=list)
    moved: int = 0   # how many of ``unchanged`` were matched by file and rule because their lines moved
    maybe_new: list[dict[str, Any]] = field(default_factory=list)
    not_confirmed: list[dict[str, Any]] = field(default_factory=list)
    reasons: dict[str, str] = field(default_factory=dict)
    maybe_new_reasons: dict[str, str] = field(default_factory=dict)


@dataclass
class _Coverage:
    """What one recorded scan looked at."""

    changed_only: bool
    tools_run: set[str]
    tool_issues: dict[str, str]

    def gap(self, rule_source: str) -> str | None:
        """Why this scan says nothing about findings of *rule_source*, or None when their tool finished."""
        tool = _TOOL_OF_SOURCE.get(rule_source, rule_source)
        if tool in self.tool_issues:
            return self.tool_issues[tool]
        return None if tool in self.tools_run else "not used in that scan"


def _move_key(row: dict[str, Any]) -> tuple[Any, ...]:
    return row["file_path"], row["issue_type"], row["category"], row["rule_source"]


class ScanHistoryDB:
    """SQLite engine for storing and analyzing AegisScan history."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        """Initialize database schema from schema.sql if not exists."""
        schema_sql = _SCHEMA_FILE.read_text(encoding="utf-8")
        with self._get_connection() as conn:
            conn.executescript(schema_sql)
            # A database made before fingerprints existed gets the column; its old rows keep NULL.
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(scan_findings)")}
            if "fingerprint" not in columns:
                try:
                    conn.execute("ALTER TABLE scan_findings ADD COLUMN fingerprint TEXT")
                except sqlite3.OperationalError as exc:
                    # Another thread or process opened the same old database and added it first.
                    if "duplicate column name" not in str(exc):
                        raise

    def record_scan(self, result: ScanResult, changed_only: bool = False) -> str:
        """Record a completed ScanResult into the SQLite database.

        *changed_only* marks a scan of the changed files only, which ``compare_latest`` leaves out.
        """
        from scanner.models.finding import Severity

        findings_by_sev = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 0,
            Severity.MEDIUM: 0,
            Severity.LOW: 0,
            Severity.INFO: 0,
        }
        for f in result.findings:
            if f.severity in findings_by_sev:
                findings_by_sev[f.severity] += 1

        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, target_path, security_score, optimization_score,
                    files_analyzed, files_discovered, total_findings,
                    critical_count, high_count, medium_count, low_count, info_count,
                    llm_requests_count, llm_latency_seconds, duration_seconds
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    str(result.target_path.resolve()),
                    result.security_score,
                    result.optimization_score,
                    result.files_analyzed,
                    result.files_discovered,
                    len(result.findings),
                    findings_by_sev[Severity.CRITICAL],
                    findings_by_sev[Severity.HIGH],
                    findings_by_sev[Severity.MEDIUM],
                    findings_by_sev[Severity.LOW],
                    findings_by_sev[Severity.INFO],
                    result.llm_requests_count,
                    result.llm_total_latency_seconds,
                    result.scan_duration_seconds,
                ),
            )

            conn.executemany(
                """
                INSERT INTO scan_findings (
                    finding_id, scan_id, file_path, issue_type, category,
                    severity, confidence, line_start, line_end, rule_source, has_fix_patch, fingerprint
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        f.id,
                        result.scan_id,
                        str(f.file_path),
                        f.issue_type,
                        f.category,
                        f.severity.value,
                        f.confidence,
                        f.line_start,
                        f.line_end,
                        f.rule_source,
                        bool(f.fix_patch),
                        f.fingerprint,
                    )
                    for f in result.findings
                ],
            )
            tools_run = [*result.static_tools_run, *(["llm"] if result.llm_provider else [])]
            conn.execute(
                "INSERT INTO scan_coverage (scan_id, changed_only, tools_run, tool_issues) VALUES (?, ?, ?, ?)",
                (result.scan_id, changed_only, json.dumps(tools_run), json.dumps(result.static_tool_issues)),
            )
        log.info("Recorded scan %s to history DB at %s", result.scan_id, self.db_path)
        return result.scan_id

    def get_history(self, target_path: Path | None = None, limit: int = 20) -> list[dict[str, Any]]:
        """Retrieve recent scan history rows."""
        query = "SELECT * FROM scans"
        params: list[Any] = []
        if target_path:
            query += " WHERE target_path = ?"
            params.append(str(target_path.resolve()))
        query += " ORDER BY timestamp DESC, rowid DESC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def get_latest_score_delta(self, target_path: Path | None = None) -> dict[str, float] | None:
        """Calculate security/optimization score delta between latest scan and previous scan."""
        history = self.get_history(target_path=target_path, limit=2)
        if len(history) < 2:
            return None

        latest = history[0]
        prev = history[1]

        latest_sec = latest["security_score"] or 100.0
        prev_sec = prev["security_score"] or 100.0
        latest_opt = latest["optimization_score"] or 100.0
        prev_opt = prev["optimization_score"] or 100.0

        return {
            "security_delta": round(latest_sec - prev_sec, 1),
            "optimization_delta": round(latest_opt - prev_opt, 1),
        }

    def _scan_findings(self, scan_id: str) -> list[dict[str, Any]]:
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT file_path, issue_type, category, severity, line_start, line_end, rule_source, fingerprint "
                "FROM scan_findings WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
        return [dict(r) for r in rows]

    def _coverage(self, scan_id: str) -> _Coverage | None:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM scan_coverage WHERE scan_id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        return _Coverage(bool(row["changed_only"]), set(json.loads(row["tools_run"])), json.loads(row["tool_issues"]))

    def compare_scans(self, old_scan_id: str, new_scan_id: str) -> ScanComparison:
        """What changed between two recorded scans (count-aware); see ``ScanComparison``."""
        old, new = self._scan_findings(old_scan_id), self._scan_findings(new_scan_id)
        result = ScanComparison(old_scan_id, new_scan_id)
        old_cover, new_cover = self._coverage(old_scan_id), self._coverage(new_scan_id)
        if old_cover is None or new_cover is None or any(not r["fingerprint"] for r in old + new):
            result.comparable = False
            result.note = _TOO_OLD
            return result
        if old_cover.changed_only or new_cover.changed_only:
            result.comparable = False
            result.note = "One of these scans covered only changed files, so it says nothing about the others."
            return result
        left = Counter(r["fingerprint"] for r in old)
        appeared, missing = [], []
        for row in new:
            if left[row["fingerprint"]] > 0:
                left[row["fingerprint"]] -= 1
                result.unchanged.append(row)
            else:
                appeared.append(row)
        for row in old:
            if left[row["fingerprint"]] > 0:
                left[row["fingerprint"]] -= 1
                missing.append(row)

        # A fingerprint includes the rough line number, so lines added above a finding change it. The same rule
        # in the same file, gone from one place and present in another, is taken as the same finding moved.
        gone = Counter(_move_key(r) for r in missing)
        moved: Counter[tuple[Any, ...]] = Counter()
        for row in appeared:
            key = _move_key(row)
            if gone[key] > moved[key]:
                moved[key] += 1
                result.unchanged.append(row)
                continue
            gap = old_cover.gap(row["rule_source"])
            if gap is None:
                result.new.append(row)
            else:
                result.maybe_new.append(row)
                result.maybe_new_reasons[row["rule_source"]] = gap
        result.moved = moved.total()
        for row in missing:
            key = _move_key(row)
            if moved[key] > 0:
                moved[key] -= 1
                continue
            gap = new_cover.gap(row["rule_source"])
            if gap is None and row["rule_source"] == "llm":
                gap = "the LLM can miss a problem it reported before"
            if gap is None:
                result.fixed.append(row)
            else:
                result.not_confirmed.append(row)
                result.reasons[row["rule_source"]] = gap
        return result

    def compare_latest(self, target_path: Path) -> ScanComparison | None:
        """Compare the last two full scans of *target_path*; None when fewer than two exist.

        Scans of changed files only are left out: every finding elsewhere would look fixed.
        """
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT s.scan_id FROM scans s LEFT JOIN scan_coverage c ON c.scan_id = s.scan_id "
                "WHERE s.target_path = ? AND COALESCE(c.changed_only, 0) = 0 "
                "ORDER BY s.timestamp DESC, s.rowid DESC LIMIT 2", (str(target_path.resolve()),)).fetchall()
        if len(rows) < 2:
            return None
        return self.compare_scans(rows[1]["scan_id"], rows[0]["scan_id"])
