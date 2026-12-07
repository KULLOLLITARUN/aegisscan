"""Annotation module, stage 4: freeze, hash check in the evaluator, new versions."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from scanner.annotation.__main__ import main
from scanner.annotation.freeze import freeze
from scanner.annotation.store import Store, StoreError
from scanner.evaluation.v2 import Hit, evaluate_v2, load_labels

KW = dict(confidence="certain", reachable=True, leak=False, evidence="")


def _cache(tmp: Path) -> Path:
    d = tmp / "cache" / "demo"
    d.mkdir(parents=True, exist_ok=True)
    (d / "app.py").write_text("\n".join(f"x{i} = {i}" for i in range(1, 200)), encoding="utf-8")
    return tmp / "cache"


def _pool(n=5):
    return [{"id": f"l{i}", "source": "demo", "file": "app.py", "line_start": 10 * i, "line_end": 10 * i + 3}
            for i in range(1, n + 1)]


def _rev(s, loc, who, verdict, cwe=None, conf="certain"):
    s.submit_review("d", 1, loc, who, verdict=verdict, cwe=cwe,
                    **{**KW, "confidence": conf})


@pytest.fixture()
def single(tmp_path):
    s = Store(tmp_path / "s.db")
    s.import_pool("d", 1, _pool(), _cache(tmp_path), workflow="single-labeller", reviewers=["amy"])
    return s


@pytest.fixture()
def two(tmp_path):
    s = Store(tmp_path / "t.db")
    s.import_pool("d", 1, _pool(), _cache(tmp_path), workflow="two-reviewer", reviewers=["amy", "bob"])
    return s


def _finish_single(s):
    _rev(s, "l1", "amy", "vulnerable", "CWE-89")
    _rev(s, "l2", "amy", "not_vulnerable")
    _rev(s, "l3", "amy", "unsure")
    _rev(s, "l4", "amy", "vulnerable", "CWE-79", "probable")
    _rev(s, "l5", "amy", "not_vulnerable")


# ------------------------------------------------------------ single-labeller freeze
def test_freeze_writes_bundle_hash_and_record(single, tmp_path):
    _finish_single(single)
    out = freeze(single, "d", 1, tmp_path / "fz", authored_scanner=True)
    assert out.name == "d-v1.json"
    sidecar = out.with_suffix(".sha256").read_text().split()[0]
    assert sidecar == hashlib.sha256(out.read_bytes()).hexdigest()
    with single._conn() as c:
        row = c.execute("SELECT * FROM freezes").fetchone()
    assert row["sha256"] == sidecar and row["workflow"] == "single-labeller" and row["authored_scanner"] == 1
    bundle = json.loads(out.read_text())
    assert bundle["freeze"]["locations"] == 5 and bundle["freeze"]["labeller_authored_scanner"] is True


def test_frozen_bundle_loads_in_the_evaluator_with_disclosures(single, tmp_path):
    _finish_single(single)
    out = freeze(single, "d", 1, tmp_path / "fz", authored_scanner=True)
    ls = load_labels([out])
    assert len(ls.labels) == 5 and ls.freezes[0]["dataset"] == "d"
    assert "single-labeller: labels not independently verified" in ls.disclosures()
    assert "labeller also authored the scanner" in ls.disclosures()
    m = evaluate_v2([Hit("demo/app.py", 10, 13, cwe=("CWE-89",))], ls, include_probable=True)
    assert m.tp == 1 and m.tn == 2 and m.excluded_unsure == 1


def test_modified_bundle_or_missing_hash_is_refused(single, tmp_path):
    _finish_single(single)
    out = freeze(single, "d", 1, tmp_path / "fz", authored_scanner=False)
    out.write_text(out.read_text().replace("not_vulnerable", "vulnerable", 1))
    with pytest.raises(ValueError, match="modified after it was frozen"):
        load_labels([out])
    out.with_suffix(".sha256").unlink()
    with pytest.raises(ValueError, match="no .sha256"):
        load_labels([out])


def test_freeze_refuses_incomplete_repeat_and_overwrite(single, tmp_path):
    _rev(single, "l1", "amy", "unsure")
    with pytest.raises(StoreError, match="still lack reviews"):
        freeze(single, "d", 1, tmp_path / "fz", authored_scanner=True)
    _finish_single(single)
    out = freeze(single, "d", 1, tmp_path / "fz", authored_scanner=True)
    with pytest.raises(StoreError):
        freeze(single, "d", 1, tmp_path / "fz", authored_scanner=True)
    assert out.exists()


def test_frozen_version_accepts_no_more_reviews_or_edits(single, tmp_path):
    _finish_single(single)
    freeze(single, "d", 1, tmp_path / "fz", authored_scanner=True)
    with pytest.raises(StoreError, match="frozen"):
        _rev(single, "l1", "amy", "unsure")
    con = sqlite3.connect(tmp_path / "s.db")
    for stmt in ("UPDATE freezes SET sha256='x'", "DELETE FROM freezes"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            con.execute(stmt)


def test_same_data_freezes_to_the_same_labels(tmp_path):
    outs = []
    for i in range(2):
        s = Store(tmp_path / f"s{i}.db")
        s.import_pool("d", 1, _pool(), _cache(tmp_path), workflow="single-labeller", reviewers=["amy"])
        _finish_single(s)
        out = freeze(s, "d", 1, tmp_path / f"fz{i}", authored_scanner=True)
        data = json.loads(out.read_text())
        data["freeze"].pop("frozen_at")
        for src in data["sources"]:
            src.pop("labelled_at")
        outs.append(data)
    assert outs[0] == outs[1]


# ------------------------------------------------------------ two-reviewer freeze
def test_two_reviewer_agreed_adjudicated_and_unresolved(two, tmp_path):
    _rev(two, "l1", "amy", "vulnerable", "CWE-89")
    _rev(two, "l1", "bob", "vulnerable", "CWE-89")  # agreed
    _rev(two, "l2", "amy", "vulnerable", "CWE-89")
    _rev(two, "l2", "bob", "not_vulnerable")  # adjudicated
    _rev(two, "l3", "amy", "vulnerable", "CWE-79")
    _rev(two, "l3", "bob", "not_vulnerable")  # unresolved
    _rev(two, "l4", "amy", "not_vulnerable", conf="probable")
    _rev(two, "l4", "bob", "not_vulnerable")  # agreed, weaker
    _rev(two, "l5", "amy", "unsure")
    _rev(two, "l5", "bob", "unsure")
    two.adjudicate("d", 1, "l2", "carol", verdict="not_vulnerable", cwe=None, confidence="certain", rationale="const")
    out = freeze(two, "d", 1, tmp_path / "fz", authored_scanner=False)
    bundle = json.loads(out.read_text())
    assert bundle["freeze"]["unresolved_disputes"] == 1 and bundle["freeze"]["workflow"] == "two-reviewer"
    labels = {lab["id"]: lab for f in bundle["sources"][0]["files"] for lab in f["labels"]}
    assert labels["d-l1"]["verdict"] == "vulnerable" and labels["d-l1"]["cwe"] == "CWE-89"
    assert labels["d-l2"]["verdict"] == "not_vulnerable" and labels["d-l2"]["note"].startswith("adjudicated")
    assert labels["d-l3"]["verdict"] == "unsure" and "unresolved" in labels["d-l3"]["note"]
    assert labels["d-l4"]["confidence"] == "probable"
    ls = load_labels([out])
    d = ls.disclosures()
    assert "1 unresolved reviewer disputes frozen as unsure and excluded" in d
    assert "single-labeller: labels not independently verified" not in d
    assert "labeller also authored the scanner" not in d
    m = evaluate_v2([], ls)
    assert m.excluded_unsure == 2                       # the unresolved dispute and the agreed unsure
    assert (m.tp + m.fn, m.tn) == (1, 1)                # l1 is vulnerable; l2 is clean; l4 is probable -> excluded
    assert m.excluded_probable == 1


def test_original_reviewers_never_decide_their_own_dispute_at_freeze(two, tmp_path):
    for loc in ("l1", "l2", "l3", "l4", "l5"):
        _rev(two, loc, "amy", "vulnerable", "CWE-89")
        _rev(two, loc, "bob", "not_vulnerable")
    out = freeze(two, "d", 1, tmp_path / "fz", authored_scanner=True)
    verdicts = {lab["verdict"] for f in json.loads(out.read_text())["sources"][0]["files"] for lab in f["labels"]}
    assert verdicts == {"unsure"}


def test_stale_adjudication_is_not_used(two, tmp_path):
    for loc in ("l1", "l2", "l3", "l4", "l5"):
        _rev(two, loc, "amy", "unsure")
        _rev(two, loc, "bob", "unsure")
    _rev(two, "l1", "amy", "vulnerable", "CWE-89")
    two.adjudicate("d", 1, "l1", "carol", verdict="vulnerable", cwe="CWE-89", confidence="certain", rationale="r")
    _rev(two, "l1", "amy", "not_vulnerable")                  # amy changes her mind after adjudication
    out = freeze(two, "d", 1, tmp_path / "fz", authored_scanner=True)
    lab = next(lab for f in json.loads(out.read_text())["sources"][0]["files"] for lab in f["labels"]
               if lab["id"] == "d-l1")
    assert lab["verdict"] == "unsure" and "unresolved" in lab["note"]


# ------------------------------------------------------------ versions
def test_new_version_needs_changelog_and_keeps_old_one_intact(single, tmp_path):
    _finish_single(single)
    v1 = freeze(single, "d", 1, tmp_path / "fz", authored_scanner=True)
    before = v1.read_bytes()
    assert single.new_version("d", 1, 2) == 5
    single.submit_review("d", 2, "l2", "amy", verdict="vulnerable", cwe="CWE-22", **KW)   # a correction
    with pytest.raises(StoreError, match="changelog"):
        freeze(single, "d", 2, tmp_path / "fz", authored_scanner=True)
    v2 = freeze(single, "d", 2, tmp_path / "fz", authored_scanner=True, changelog="l2 was a path traversal")
    assert v1.read_bytes() == before
    assert json.loads(v2.read_text())["freeze"]["changelog"] == "l2 was a path traversal"
    verdict = {lab["id"]: lab["verdict"] for f in json.loads(v2.read_text())["sources"][0]["files"]
               for lab in f["labels"]}
    assert verdict["d-l2"] == "vulnerable" and verdict["d-l1"] == "vulnerable"
    with pytest.raises(StoreError):
        single.new_version("d", 1, 2)                                                    # already exists


def test_new_version_remaps_adjudications(two, tmp_path):
    for loc in ("l1", "l2", "l3", "l4", "l5"):
        _rev(two, loc, "amy", "unsure")
        _rev(two, loc, "bob", "unsure")
    _rev(two, "l1", "amy", "vulnerable", "CWE-89")
    two.adjudicate("d", 1, "l1", "carol", verdict="vulnerable", cwe="CWE-89", confidence="certain", rationale="r")
    freeze(two, "d", 1, tmp_path / "fz", authored_scanner=True)
    two.new_version("d", 1, 2)
    assert two.disputes("d", 2) == [{"id": "l1", "path": "app.py", "resolved": True}]


# ------------------------------------------------------------ CLI
def test_cli_freeze_requires_authorship_answer(single, tmp_path, capsys):
    _finish_single(single)
    db = str(tmp_path / "s.db")
    with pytest.raises(SystemExit):
        main(["freeze", "--db", db, "--dataset", "d", "--out", str(tmp_path / "fz")])      # no --authored-scanner
    assert main(["freeze", "--db", db, "--dataset", "d", "--out", str(tmp_path / "fz"),
                 "--authored-scanner", "yes"]) == 0
    assert (tmp_path / "fz" / "d-v1.sha256").exists()
    assert main(["freeze", "--db", db, "--dataset", "d", "--out", str(tmp_path / "fz"),
                 "--authored-scanner", "yes"]) == 2
    capsys.readouterr()
