"""Annotation module, stage 2: dispute detection, side-by-side view, adjudication that never edits reviews."""
from __future__ import annotations

import json
import sqlite3
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from scanner.annotation.server import Context, make_server
from scanner.annotation.store import Store, StoreError

SRC = "demo"
KW = dict(confidence="certain", reachable=True, leak=False)


def _cache(tmp: Path) -> Path:
    d = tmp / "cache" / SRC
    d.mkdir(parents=True, exist_ok=True)
    (d / "app.py").write_text("\n".join(f"x{i} = {i}" for i in range(1, 100)), encoding="utf-8")
    return tmp / "cache"


def _pool(n=5):
    return [{"id": f"l{i}", "source": SRC, "file": "app.py", "line_start": 10 * i, "line_end": 10 * i + 3}
            for i in range(1, n + 1)]


@pytest.fixture()
def two(tmp_path):
    s = Store(tmp_path / "t.db")
    s.import_pool("d", 1, _pool(), _cache(tmp_path), workflow="two-reviewer", reviewers=["amy", "bob"])
    return s


def review(s, loc, who, verdict, cwe=None, evidence=""):
    s.submit_review("d", 1, loc, who, verdict=verdict, cwe=cwe, evidence=evidence, **KW)


def test_agreement_is_not_a_dispute_and_verdict_or_cwe_difference_is(two):
    review(two, "l1", "amy", "vulnerable", "CWE-89")
    review(two, "l1", "bob", "vulnerable", "CWE-89")  # agree
    review(two, "l2", "amy", "vulnerable", "CWE-89")
    review(two, "l2", "bob", "not_vulnerable")  # verdict
    review(two, "l3", "amy", "vulnerable", "CWE-89")
    review(two, "l3", "bob", "vulnerable", "CWE-79")  # CWE
    review(two, "l4", "amy", "not_vulnerable")
    review(two, "l4", "bob", "not_vulnerable")  # agree
    review(two, "l5", "amy", "unsure")                                                                   # only one
    assert [d["id"] for d in two.disputes("d", 1)] == ["l2", "l3"]


def test_single_labeller_never_has_disputes(tmp_path):
    s = Store(tmp_path / "s.db")
    s.import_pool("d", 1, _pool(), _cache(tmp_path), workflow="single-labeller", reviewers=["amy"])
    review(s, "l1", "amy", "unsure")
    assert s.disputes("d", 1) == []
    with pytest.raises(StoreError):
        s.dispute_view("d", 1, "l1", "carol")


def _dispute(two):
    review(two, "l2", "amy", "vulnerable", "CWE-89", "concat")
    review(two, "l2", "bob", "not_vulnerable", None, "const")


def test_original_reviewers_cannot_adjudicate_their_own_dispute(two):
    _dispute(two)
    for who in ("amy", "bob"):
        with pytest.raises(StoreError, match="cannot adjudicate"):
            two.adjudicate("d", 1, "l2", who, verdict="unsure", cwe=None, confidence="certain", rationale="x")
        with pytest.raises(StoreError, match="cannot adjudicate"):
            two.dispute_view("d", 1, "l2", who)


def test_adjudication_leaves_both_reviews_untouched(two, tmp_path):
    _dispute(two)
    with two._conn() as c:
        before = [tuple(r) for r in c.execute("SELECT * FROM reviews ORDER BY id")]
    two.adjudicate("d", 1, "l2", "carol", verdict="vulnerable", cwe="89", confidence="certain", rationale="concat is raw")
    with two._conn() as c:
        after = [tuple(r) for r in c.execute("SELECT * FROM reviews ORDER BY id")]
        adj = c.execute("SELECT * FROM adjudications").fetchone()
    assert before == after
    assert adj["cwe"] == "CWE-89" and json.loads(adj["review_ids"]) == [r[0] for r in before]
    assert two.disputes("d", 1) == [{"id": "l2", "path": "app.py", "resolved": True}]


def test_adjudication_rules(two):
    review(two, "l1", "amy", "unsure")
    review(two, "l1", "bob", "unsure")
    with pytest.raises(StoreError, match="not in dispute"):
        two.adjudicate("d", 1, "l1", "carol", verdict="unsure", cwe=None, confidence="certain", rationale="x")
    _dispute(two)
    with pytest.raises(StoreError, match="rationale"):
        two.adjudicate("d", 1, "l2", "carol", verdict="unsure", cwe=None, confidence="certain", rationale="  ")
    with pytest.raises(StoreError, match="CWE"):
        two.adjudicate("d", 1, "l2", "carol", verdict="vulnerable", cwe=None, confidence="certain", rationale="y")


def test_a_reviewer_changing_their_mind_reopens_the_dispute(two):
    _dispute(two)
    two.adjudicate("d", 1, "l2", "carol", verdict="unsure", cwe=None, confidence="certain", rationale="unclear")
    assert two.disputes("d", 1)[0]["resolved"]
    review(two, "l2", "bob", "vulnerable", "CWE-89")            # now they agree
    assert two.disputes("d", 1) == []
    review(two, "l2", "bob", "not_vulnerable")                  # disagree again, with new review ids
    assert two.disputes("d", 1)[0]["resolved"] is False


def test_adjudications_are_append_only(two, tmp_path):
    _dispute(two)
    two.adjudicate("d", 1, "l2", "carol", verdict="unsure", cwe=None, confidence="certain", rationale="r")
    con = sqlite3.connect(tmp_path / "t.db")
    for stmt in ("UPDATE adjudications SET verdict='vulnerable'", "DELETE FROM adjudications"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            con.execute(stmt)


def test_dispute_view_shows_both_answers_with_neutral_labels(two):
    _dispute(two)
    v = two.dispute_view("d", 1, "l2", "carol")
    assert [r["label"] for r in v["reviews"]] == ["Reviewer A", "Reviewer B"]
    assert {r["verdict"] for r in v["reviews"]} == {"vulnerable", "not_vulnerable"}
    assert "amy" not in json.dumps(v) and "bob" not in json.dumps(v)


# ------------------------------------------------------------------ over HTTP
def _serve(store, role, name):
    ctx = Context(store, "d", 1, role, name)
    srv = make_server(ctx)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return ctx, srv


def _call(ctx, path, data=None):
    req = urllib.request.Request(f"http://127.0.0.1:{ctx.port}{path}", method="POST" if data else "GET",
                                 data=json.dumps(data).encode() if data else None,
                                 headers={"X-Token": ctx.token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_reviewers_cannot_reach_disputes_and_adjudicators_cannot_review(two):
    _dispute(two)
    rctx, rs = _serve(two, "reviewer", "amy")
    actx, as_ = _serve(two, "adjudicator", "carol")
    try:
        assert _call(rctx, "/api/disputes")[0] == 404 and _call(rctx, "/api/dispute?id=l2")[0] == 404
        assert _call(rctx, "/api/adjudicate", {"id": "l2", "verdict": "unsure"})[0] == 404
        assert _call(actx, "/api/next")[0] == 404
        assert _call(actx, "/api/review", {"id": "l1", "verdict": "unsure", "confidence": "certain"})[0] == 404
        code, body = _call(actx, "/api/disputes")
        assert code == 200 and [d["id"] for d in body["disputes"]] == ["l2"]
        code, body = _call(actx, "/api/adjudicate", {"id": "l2", "verdict": "not_vulnerable", "confidence": "certain",
                                                      "rationale": "constant string"})
        assert code == 200 and body["disputes"][0]["resolved"]
    finally:
        rs.shutdown()
        rs.server_close()
        as_.shutdown()
        as_.server_close()


def test_adjudicator_named_like_a_reviewer_is_refused_over_http(two):
    _dispute(two)
    actx, srv = _serve(two, "adjudicator", "amy")
    try:
        code, body = _call(actx, "/api/adjudicate", {"id": "l2", "verdict": "unsure", "confidence": "certain",
                                                      "rationale": "x"})
        assert code == 400 and "cannot adjudicate" in body["error"]
    finally:
        srv.shutdown()
        srv.server_close()
