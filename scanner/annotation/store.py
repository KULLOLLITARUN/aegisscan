"""
SQLite store for the annotation module: four tables, all append-only.

  locations      what is reviewed (real source and path kept here, never sent to the browser)
  reviews        one row per decision; a reviewer who changes their mind adds a row, latest counts
  adjudications  a third person's resolution of a dispute; never edits the reviews it resolves
  freezes        an immutable, hashed set of final labels

Append-only is enforced by triggers, not only by application code: UPDATE and DELETE abort on every
table, and reviews or adjudications for a frozen dataset version abort on INSERT.
Scanner predictions, severity and location origin have no column anywhere in this schema.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
from collections.abc import Generator, Iterable
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from scanner.annotation.blinding import redact_path
from scanner.annotation.stats import cohen_kappa
from scanner.evaluation.v2 import language_of

VERDICTS = ("vulnerable", "not_vulnerable", "unsure")
CONFIDENCES = ("certain", "probable")
WORKFLOWS = ("two-reviewer", "single-labeller")
CONTEXT_LINES = 25

_SCHEMA = """
CREATE TABLE IF NOT EXISTS locations (
    uid TEXT PRIMARY KEY,
    dataset TEXT NOT NULL, version INTEGER NOT NULL, id TEXT NOT NULL,
    source TEXT NOT NULL, commit_sha TEXT NOT NULL, file_path TEXT NOT NULL,
    line_start INTEGER NOT NULL, line_end INTEGER NOT NULL, language TEXT NOT NULL,
    code TEXT NOT NULL, code_start INTEGER NOT NULL,
    workflow TEXT NOT NULL CHECK (workflow IN ('two-reviewer','single-labeller')),
    assignment TEXT NOT NULL,
    UNIQUE (dataset, version, id)
);
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    location_uid TEXT NOT NULL REFERENCES locations(uid),
    reviewer TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('vulnerable','not_vulnerable','unsure')),
    cwe TEXT, confidence TEXT NOT NULL CHECK (confidence IN ('certain','probable')),
    reachable INTEGER NOT NULL DEFAULT 1, leak INTEGER NOT NULL DEFAULT 0,
    evidence TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS adjudications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    location_uid TEXT NOT NULL REFERENCES locations(uid),
    adjudicator TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('vulnerable','not_vulnerable','unsure')),
    cwe TEXT, confidence TEXT NOT NULL CHECK (confidence IN ('certain','probable')),
    rationale TEXT NOT NULL, review_ids TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS freezes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dataset TEXT NOT NULL, version INTEGER NOT NULL,
    label_path TEXT NOT NULL, sha256 TEXT NOT NULL, locations INTEGER NOT NULL,
    workflow TEXT NOT NULL CHECK (workflow IN ('two-reviewer','single-labeller')),
    authored_scanner INTEGER NOT NULL, unresolved_disputes INTEGER NOT NULL,
    changelog TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
    UNIQUE (dataset, version)
);
"""

# The trigger SQL below is built only from this fixed tuple, never from input (hence the nosec B608).
_TABLES = ("locations", "reviews", "adjudications", "freezes")
_TRIGGERS = "".join(
    f"""
CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t}
BEGIN SELECT RAISE(ABORT, 'append-only: {t} cannot be updated'); END;
CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t}
BEGIN SELECT RAISE(ABORT, 'append-only: {t} cannot be deleted'); END;
"""
    for t in _TABLES
) + "".join(
    f"""
CREATE TRIGGER IF NOT EXISTS {t}_not_frozen BEFORE INSERT ON {t}
WHEN EXISTS (SELECT 1 FROM locations l JOIN freezes f ON f.dataset = l.dataset AND f.version = l.version
             WHERE l.uid = NEW.location_uid)
BEGIN SELECT RAISE(ABORT, 'this dataset version is frozen'); END;
"""  # nosec B608
    for t in ("reviews", "adjudications")
)


class StoreError(ValueError):
    """A rule of the annotation workflow was broken (not a bug): the message is safe to show."""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _order_key(reviewer: str, loc_id: str) -> str:
    """Per-reviewer pseudo-random order: stable, but unrelated to the pool order or the origin."""
    return hashlib.sha256(f"{reviewer}\0{loc_id}".encode()).hexdigest()


class Store:
    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        with self._conn() as c:
            c.executescript(_SCHEMA + _TRIGGERS)

    @contextmanager
    def _conn(self) -> Generator[sqlite3.Connection]:
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        try:
            yield c
            c.commit()
        finally:
            c.close()

    # ------------------------------------------------------------------ import
    def import_pool(
        self,
        dataset: str,
        version: int,
        pool: Iterable[dict],
        cache: Path,
        *,
        workflow: str,
        reviewers: list[str],
    ) -> int:
        """Load pool.json entries as locations. Only whitelisted pool fields are read, so even a pool
        that carried extra keys (such as an origin) cannot leak into the database."""
        if workflow not in WORKFLOWS:
            raise StoreError(f"workflow must be one of {WORKFLOWS}")
        want = 2 if workflow == "two-reviewer" else 1
        if len(set(reviewers)) != want:
            raise StoreError(f"{workflow} needs exactly {want} distinct reviewer name(s)")
        rows = []
        commits: dict[str, str] = {}
        for entry in pool:
            src, rel = entry["source"], entry["file"]
            path = Path(cache) / src / rel
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            lo = max(1, int(entry["line_start"]) - CONTEXT_LINES)
            hi = min(len(lines), int(entry["line_end"]) + CONTEXT_LINES)
            if src not in commits:
                commits[src] = _head(Path(cache) / src)
            rows.append((
                f"{dataset}:{version}:{entry['id']}", dataset, version, entry["id"], src, commits[src], rel,
                int(entry["line_start"]), int(entry["line_end"]), language_of(rel),
                "\n".join(lines[lo - 1:hi]), lo, workflow, ",".join(sorted(reviewers)),
            ))
        with self._conn() as c:
            c.executemany("INSERT INTO locations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        return len(rows)

    # ------------------------------------------------------------------ reading (blinded)
    def _loc(self, c: sqlite3.Connection, dataset: str, version: int, loc_id: str) -> sqlite3.Row:
        row = c.execute("SELECT * FROM locations WHERE dataset=? AND version=? AND id=?",
                        (dataset, version, loc_id)).fetchone()
        if row is None:
            raise StoreError("no such location")
        return row

    def latest_reviews(self, c: sqlite3.Connection, uid: str) -> dict[str, sqlite3.Row]:
        """Each reviewer's most recent review of a location."""
        out: dict[str, sqlite3.Row] = {}
        for r in c.execute("SELECT * FROM reviews WHERE location_uid=? ORDER BY id", (uid,)):
            out[r["reviewer"]] = r
        return out

    def assigned(self, c: sqlite3.Connection, dataset: str, version: int, reviewer: str) -> list[sqlite3.Row]:
        rows = c.execute("SELECT * FROM locations WHERE dataset=? AND version=?", (dataset, version)).fetchall()
        return [r for r in rows if reviewer in r["assignment"].split(",")]

    def queue(self, dataset: str, version: int, reviewer: str) -> list[str]:
        """Location ids this reviewer has not reviewed yet, in a per-reviewer shuffled order."""
        with self._conn() as c:
            done = {r["location_uid"] for r in c.execute("SELECT location_uid FROM reviews WHERE reviewer=?",
                                                         (reviewer,))}
            todo = [r["id"] for r in self.assigned(c, dataset, version, reviewer) if r["uid"] not in done]
        return sorted(todo, key=lambda i: _order_key(reviewer, i))

    def progress(self, dataset: str, version: int, reviewer: str) -> dict[str, int]:
        with self._conn() as c:
            mine = self.assigned(c, dataset, version, reviewer)
            done = {r["location_uid"] for r in c.execute("SELECT location_uid FROM reviews WHERE reviewer=?",
                                                         (reviewer,))}
        reviewed = sum(1 for r in mine if r["uid"] in done)
        return {"total": len(mine), "reviewed": reviewed, "pending": len(mine) - reviewed}

    def view(self, dataset: str, version: int, loc_id: str, reviewer: str) -> dict:
        """Everything the reviewer's browser may receive about a location. Whitelisted by construction."""
        with self._conn() as c:
            loc = self._loc(c, dataset, version, loc_id)
            if reviewer not in loc["assignment"].split(","):
                raise StoreError("not assigned to you")
            mine = self.latest_reviews(c, loc["uid"]).get(reviewer)
        return {
            "id": loc["id"],
            "path": redact_path(loc["file_path"]),
            "language": loc["language"],
            "code": loc["code"],
            "code_start": loc["code_start"],
            "target": [loc["line_start"], loc["line_end"]],
            "mine": None if mine is None else {
                "verdict": mine["verdict"], "cwe": mine["cwe"], "confidence": mine["confidence"],
                "reachable": bool(mine["reachable"]), "leak": bool(mine["leak"]), "evidence": mine["evidence"],
            },
        }

    # ------------------------------------------------------------------ writing
    def submit_review(
        self, dataset: str, version: int, loc_id: str, reviewer: str, *,
        verdict: str, cwe: str | None, confidence: str, reachable: bool, leak: bool, evidence: str,
    ) -> int:
        if verdict not in VERDICTS:
            raise StoreError("verdict must be vulnerable, not_vulnerable or unsure")
        if confidence not in CONFIDENCES:
            raise StoreError("confidence must be certain or probable")
        cwe = (cwe or "").strip().upper() or None
        if cwe and not cwe.startswith("CWE-"):
            cwe = f"CWE-{cwe}"
        if verdict == "vulnerable" and not cwe:
            raise StoreError("name the CWE for a vulnerable verdict")
        if len(evidence) > 5000:
            raise StoreError("evidence is too long (5000 characters at most)")
        with self._conn() as c:
            loc = self._loc(c, dataset, version, loc_id)
            if reviewer not in loc["assignment"].split(","):
                raise StoreError("not assigned to you")
            try:
                cur = c.execute(
                    "INSERT INTO reviews (location_uid, reviewer, verdict, cwe, confidence, reachable, leak,"
                    " evidence, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                    (loc["uid"], reviewer, verdict, cwe if verdict == "vulnerable" else None, confidence,
                     int(reachable), int(leak), evidence, _now()))
            except sqlite3.IntegrityError as e:   # frozen triggers raise IntegrityError
                raise StoreError(str(e)) from e
            return cur.lastrowid or 0

    # ------------------------------------------------------------------ disputes and adjudication

    def _pair(self, c: sqlite3.Connection, loc: sqlite3.Row) -> tuple[sqlite3.Row, sqlite3.Row] | None:
        """The two assigned reviewers' latest reviews, if the location is two-reviewer and both reviewed."""
        if loc["workflow"] != "two-reviewer":
            return None
        latest = self.latest_reviews(c, loc["uid"])
        names = sorted(loc["assignment"].split(","))
        if len(names) != 2 or not all(n in latest for n in names):
            return None
        return latest[names[0]], latest[names[1]]

    def _latest_adjudication(self, c: sqlite3.Connection, uid: str) -> sqlite3.Row | None:
        return c.execute("SELECT * FROM adjudications WHERE location_uid=? ORDER BY id DESC LIMIT 1",
                         (uid,)).fetchone()

    def _resolved(self, c: sqlite3.Connection, loc: sqlite3.Row, pair: tuple[sqlite3.Row, sqlite3.Row]) -> bool:
        """Adjudicated against the reviews as they stand now (a reviewer changing their mind re-opens it)."""
        adj = self._latest_adjudication(c, loc["uid"])
        return adj is not None and json.loads(adj["review_ids"]) == sorted(r["id"] for r in pair)

    def disputes(self, dataset: str, version: int) -> list[dict]:
        out = []
        with self._conn() as c:
            for loc in c.execute("SELECT * FROM locations WHERE dataset=? AND version=? ORDER BY id",
                                 (dataset, version)).fetchall():
                pair = self._pair(c, loc)
                if pair and _differs(*pair):
                    out.append({"id": loc["id"], "path": redact_path(loc["file_path"]),
                                "resolved": self._resolved(c, loc, pair)})
        return out

    def dispute_view(self, dataset: str, version: int, loc_id: str, adjudicator: str) -> dict:
        with self._conn() as c:
            loc = self._loc(c, dataset, version, loc_id)
            _check_third_party(loc, adjudicator)
            pair = self._pair(c, loc)
            if not pair or not _differs(*pair):
                raise StoreError("this location is not in dispute")
            adj = self._latest_adjudication(c, loc["uid"])
            resolved = self._resolved(c, loc, pair)
            return {
                "id": loc["id"], "path": redact_path(loc["file_path"]), "language": loc["language"],
                "code": loc["code"], "code_start": loc["code_start"],
                "target": [loc["line_start"], loc["line_end"]],
                "reviews": [
                    {"label": f"Reviewer {tag}", "verdict": r["verdict"], "cwe": r["cwe"],
                     "confidence": r["confidence"], "reachable": bool(r["reachable"]), "evidence": r["evidence"]}
                    for tag, r in zip("AB", pair, strict=True)
                ],
                "adjudication": None if adj is None or not resolved else {
                    "verdict": adj["verdict"], "cwe": adj["cwe"], "rationale": adj["rationale"]},
            }

    def adjudicate(
        self, dataset: str, version: int, loc_id: str, adjudicator: str, *,
        verdict: str, cwe: str | None, confidence: str, rationale: str,
    ) -> int:
        if verdict not in VERDICTS or confidence not in CONFIDENCES:
            raise StoreError("bad verdict or confidence")
        cwe = (cwe or "").strip().upper() or None
        if cwe and not cwe.startswith("CWE-"):
            cwe = f"CWE-{cwe}"
        if verdict == "vulnerable" and not cwe:
            raise StoreError("name the CWE for a vulnerable verdict")
        if not rationale.strip():
            raise StoreError("a rationale is required")
        with self._conn() as c:
            loc = self._loc(c, dataset, version, loc_id)
            _check_third_party(loc, adjudicator)
            pair = self._pair(c, loc)
            if not pair or not _differs(*pair):
                raise StoreError("this location is not in dispute")
            try:
                cur = c.execute(
                    "INSERT INTO adjudications (location_uid, adjudicator, verdict, cwe, confidence, rationale,"
                    " review_ids, created_at) VALUES (?,?,?,?,?,?,?,?)",
                    (loc["uid"], adjudicator, verdict, cwe if verdict == "vulnerable" else None, confidence,
                     rationale.strip()[:5000], dumps(sorted(r["id"] for r in pair)), _now()))
            except sqlite3.IntegrityError as e:
                raise StoreError(str(e)) from e
            return cur.lastrowid or 0


    # ------------------------------------------------------------------ versions
    def new_version(self, dataset: str, from_version: int, to_version: int) -> int:
        """Copy a version (locations, reviews, adjudications) so corrections can be made after a freeze.
        The copy is a new, unfrozen version; the original stays exactly as it was."""
        if to_version <= from_version:
            raise StoreError("the new version number must be higher")
        with self._conn() as c:
            locs = c.execute("SELECT * FROM locations WHERE dataset=? AND version=?", (dataset, from_version)).fetchall()
            if not locs:
                raise StoreError("no such dataset version")
            if c.execute("SELECT 1 FROM locations WHERE dataset=? AND version=? LIMIT 1", (dataset, to_version)).fetchone():
                raise StoreError("that version already exists")
            uid_map = {loc["uid"]: f"{dataset}:{to_version}:{loc['id']}" for loc in locs}
            for loc in locs:
                row = dict(loc)
                row.update(uid=uid_map[loc["uid"]], version=to_version)
                # Column names come from a row we just read from our own table; values use ? placeholders.
                c.execute(f"INSERT INTO locations ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",  # nosec B608
                          list(row.values()))
            # Two queries for the whole version instead of two per location.
            reviews_by_loc: dict[str, list] = {}
            for r in c.execute(
                    "SELECT r.* FROM reviews r JOIN locations l ON r.location_uid = l.uid"
                    " WHERE l.dataset=? AND l.version=? ORDER BY r.id", (dataset, from_version)).fetchall():
                reviews_by_loc.setdefault(r["location_uid"], []).append(r)
            adjs_by_loc: dict[str, list] = {}
            for a in c.execute(
                    "SELECT a.* FROM adjudications a JOIN locations l ON a.location_uid = l.uid"
                    " WHERE l.dataset=? AND l.version=? ORDER BY a.id", (dataset, from_version)).fetchall():
                adjs_by_loc.setdefault(a["location_uid"], []).append(a)
            review_map: dict[int, int] = {}
            for uid, new_uid in uid_map.items():
                for r in reviews_by_loc.get(uid, []):
                    cur = c.execute(
                        "INSERT INTO reviews (location_uid, reviewer, verdict, cwe, confidence, reachable, leak,"
                        " evidence, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                        (new_uid, r["reviewer"], r["verdict"], r["cwe"], r["confidence"], r["reachable"], r["leak"],
                         r["evidence"], r["created_at"]))
                    review_map[r["id"]] = cur.lastrowid or 0
                for a in adjs_by_loc.get(uid, []):
                    ids = sorted(review_map[i] for i in json.loads(a["review_ids"]) if i in review_map)
                    c.execute(
                        "INSERT INTO adjudications (location_uid, adjudicator, verdict, cwe, confidence, rationale,"
                        " review_ids, created_at) VALUES (?,?,?,?,?,?,?,?)",
                        (new_uid, a["adjudicator"], a["verdict"], a["cwe"], a["confidence"], a["rationale"],
                         dumps(ids), a["created_at"]))
        return len(locs)

    # ------------------------------------------------------------------ progress and agreement
    def summary(self, dataset: str, version: int) -> dict:
        """Progress for everyone, and (two-reviewer only) agreement from the reviewers' own verdicts.

        Kappa uses each reviewer's latest review and never an adjudication. A single-labeller
        summary has no agreement key at all, so nothing can quote one by mistake.
        """
        with self._conn() as c:
            locs = c.execute("SELECT * FROM locations WHERE dataset=? AND version=? ORDER BY id",
                             (dataset, version)).fetchall()
            if not locs:
                raise StoreError("no such dataset version")
            workflow = locs[0]["workflow"]
            reviewers = sorted(locs[0]["assignment"].split(","))
            per_reviewer = {}
            for who in reviewers:
                done = sum(1 for loc in locs if who in self.latest_reviews(c, loc["uid"]))
                per_reviewer[who] = {"total": len(locs), "reviewed": done, "pending": len(locs) - done}
            fully = sum(1 for loc in locs if all(r in self.latest_reviews(c, loc["uid"]) for r in reviewers))
            frozen = c.execute("SELECT 1 FROM freezes WHERE dataset=? AND version=?", (dataset, version)).fetchone()
            out: dict = {
                "dataset": dataset, "version": version, "workflow": workflow, "locations": len(locs),
                "fully_reviewed": fully, "pending": len(locs) - fully, "per_reviewer": per_reviewer,
                "frozen": frozen is not None,
            }
            if workflow == "single-labeller":
                out["disclosure"] = "single-labeller: labels not independently verified"
                return out
            pairs, disputed, resolved = [], 0, 0
            for loc in locs:
                pair = self._pair(c, loc)
                if pair is None:
                    continue
                pairs.append((pair[0]["verdict"], pair[1]["verdict"]))
                if _differs(*pair):
                    disputed += 1
                    resolved += self._resolved(c, loc, pair)
            out.update({"disputed": disputed, "resolved_disputes": resolved,
                        "unresolved_disputes": disputed - resolved,
                        "agreement": cohen_kappa(pairs)})
            return out


def _differs(a: sqlite3.Row, b: sqlite3.Row) -> bool:
    """Two reviews disagree on the verdict, or (both vulnerable) on the CWE."""
    if a["verdict"] != b["verdict"]:
        return True
    return a["verdict"] == "vulnerable" and (a["cwe"] or "") != (b["cwe"] or "")


def _check_third_party(loc: sqlite3.Row, adjudicator: str) -> None:
    """An original reviewer never adjudicates their own dispute."""
    if adjudicator in loc["assignment"].split(","):
        raise StoreError("a reviewer of this location cannot adjudicate it")


def _head(repo: Path) -> str:
    try:
        cmd = ["git", "rev-parse", "HEAD"]
        r = subprocess.run(cmd, cwd=repo, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
        return r.stdout.strip() or "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def dumps(obj: object) -> str:
    return json.dumps(obj, separators=(",", ":"))
