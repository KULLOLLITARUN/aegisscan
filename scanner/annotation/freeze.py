"""
Dataset freeze: turn reviews (and adjudications) into one immutable, hashed label bundle.

Final label per location
  single-labeller   the reviewer's latest review
  two-reviewer      agreed -> that verdict (weaker confidence, reachable only if both say so)
                    disputed and adjudicated by a third person -> the adjudication
                    disputed and not adjudicated -> ``unsure`` (excluded from the primary metrics),
                    counted in ``unresolved_disputes``. Neither original reviewer decides it.

The bundle is the input the evaluator already reads (``scanner.evaluation.v2.load_labels``), plus a
``freeze`` header. A ``<name>.sha256`` file sits beside it, and the evaluator refuses a bundle whose
hash does not match. A frozen version accepts no more reviews or adjudications (database triggers).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from scanner.annotation.store import Store, StoreError, _differs

NOTE_AGREED = "agreed by both reviewers"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _final(store: Store, c: sqlite3.Connection, loc: sqlite3.Row) -> tuple[dict, bool]:
    """(final label fields, was_unresolved_dispute). Raises StoreError if reviews are missing."""
    reviewers = sorted(loc["assignment"].split(","))
    latest = store.latest_reviews(c, loc["uid"])
    if not all(r in latest for r in reviewers):
        raise StoreError("not every location has all its reviews yet")
    if loc["workflow"] == "single-labeller":
        r = latest[reviewers[0]]
        return _fields(r, r["evidence"]), False
    a, b = latest[reviewers[0]], latest[reviewers[1]]
    if not _differs(a, b):
        weaker = "probable" if "probable" in (a["confidence"], b["confidence"]) else "certain"
        out = _fields(a, NOTE_AGREED)
        out["confidence"] = weaker
        out["reachable"] = bool(a["reachable"] and b["reachable"])
        return out, False
    pair = (a, b)
    if store._resolved(c, loc, pair):
        adj = store._latest_adjudication(c, loc["uid"])
        assert adj is not None   # _resolved() is only true when an adjudication exists
        return {"verdict": adj["verdict"], "cwe": adj["cwe"], "confidence": adj["confidence"], "reachable": True,
                "note": "adjudicated: " + adj["rationale"]}, False
    return {"verdict": "unsure", "cwe": None, "confidence": "certain", "reachable": True,
            "note": "unresolved dispute between reviewers"}, True


def _fields(r: sqlite3.Row, note: str) -> dict:
    return {"verdict": r["verdict"], "cwe": r["cwe"], "confidence": r["confidence"],
            "reachable": bool(r["reachable"]), "note": note}


def freeze(
    store: Store, dataset: str, version: int, out_dir: Path, *, authored_scanner: bool, changelog: str = "",
) -> Path:
    """Write the bundle and its hash, and record the freeze. Refuses incomplete or already frozen versions."""
    if version > 1 and not changelog.strip():
        raise StoreError("a new version needs a changelog saying what was corrected and why")
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"{dataset}-v{version}.json"
    if target.exists():
        raise StoreError(f"{target.name} already exists; a frozen version is never overwritten")
    with store._conn() as c:
        locs = c.execute("SELECT * FROM locations WHERE dataset=? AND version=? ORDER BY source, file_path, id",
                         (dataset, version)).fetchall()
        if not locs:
            raise StoreError("no such dataset version")
        if c.execute("SELECT 1 FROM freezes WHERE dataset=? AND version=?", (dataset, version)).fetchone():
            raise StoreError("this version is already frozen")
        workflow = locs[0]["workflow"]
        reviewers = sorted(locs[0]["assignment"].split(","))
        finals: list[tuple[sqlite3.Row, dict, bool]] = []
        missing = 0
        for loc in locs:
            try:
                fin, unresolved = _final(store, c, loc)
            except StoreError:
                missing += 1
                continue
            finals.append((loc, fin, unresolved))
        if missing:
            raise StoreError(f"{missing} of {len(locs)} locations still lack reviews; finish them before freezing")

        now = datetime.now(UTC).isoformat(timespec="seconds")
        per_source: dict[str, dict] = {}
        for loc, fin, unresolved in finals:
            src = per_source.setdefault(loc["source"], {
                "source": loc["source"], "commit": loc["commit_sha"], "labeller": "+".join(reviewers),
                "labelled_at": now[:10], "workflow": workflow, "labeller_authored_scanner": authored_scanner,
                "unresolved_disputes": 0, "files": defaultdict(list)})
            src["unresolved_disputes"] += int(unresolved)
            src["files"][loc["file_path"]].append({
                "id": f"{dataset}-{loc['id']}", "lines": [loc["line_start"], loc["line_end"]], "cwe": fin["cwe"],
                "category": "", "verdict": fin["verdict"], "confidence": fin["confidence"],
                "reachable": fin["reachable"], "note": fin["note"]})
        total_unresolved = sum(s["unresolved_disputes"] for s in per_source.values())
        sources = []
        for s in per_source.values():
            s["files"] = [{"path": p, "scope": "partial", "labels": labs} for p, labs in sorted(s["files"].items())]
            sources.append(s)
        bundle = {
            "freeze": {"dataset": dataset, "version": version, "workflow": workflow, "frozen_at": now,
                       "locations": len(finals), "unresolved_disputes": total_unresolved,
                       "labeller_authored_scanner": authored_scanner, "changelog": changelog.strip()},
            "sources": sources,
        }
        payload = (json.dumps(bundle, indent=1, sort_keys=True) + "\n").encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        c.execute(
            "INSERT INTO freezes (dataset, version, label_path, sha256, locations, workflow, authored_scanner,"
            " unresolved_disputes, changelog, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (dataset, version, target.name, digest, len(finals), workflow, int(authored_scanner),
             total_unresolved, changelog.strip(), now))
        target.write_bytes(payload)
        target.with_suffix(".sha256").write_text(f"{digest}  {target.name}\n", encoding="utf-8")
    return target
