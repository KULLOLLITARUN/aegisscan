"""Annotation module, stage 3: progress counts and Cohen's kappa (two-reviewer only)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanner.annotation.__main__ import main
from scanner.annotation.stats import cohen_kappa
from scanner.annotation.store import Store

KW = dict(confidence="certain", reachable=True, leak=False, evidence="")


def _cache(tmp: Path) -> Path:
    d = tmp / "cache" / "demo"
    d.mkdir(parents=True, exist_ok=True)
    (d / "app.py").write_text("\n".join(f"x{i} = {i}" for i in range(1, 200)), encoding="utf-8")
    return tmp / "cache"


def _pool(n):
    return [{"id": f"l{i:02d}", "source": "demo", "file": "app.py", "line_start": 3 * i, "line_end": 3 * i + 1}
            for i in range(1, n + 1)]


def _rev(s, loc, who, verdict):
    s.submit_review("d", 1, loc, who, verdict=verdict, cwe="CWE-89" if verdict == "vulnerable" else None, **KW)


# ---------------------------------------------------------------- kappa maths (hand-computed)
def test_kappa_perfect_agreement():
    k = cohen_kappa([("vulnerable", "vulnerable")] * 5 + [("not_vulnerable", "not_vulnerable")] * 5)
    assert k["kappa"] == 1.0 and k["raw_agreement"] == 1.0 and k["paired"] == 10


def test_kappa_textbook_example():
    # 20 yes/yes, 5 yes/no, 10 no/yes, 15 no/no  -> po = .7, pe = .5*.6 + .5*.4 = .5, kappa = .4
    pairs = ([("vulnerable", "vulnerable")] * 20 + [("vulnerable", "not_vulnerable")] * 5
             + [("not_vulnerable", "vulnerable")] * 10 + [("not_vulnerable", "not_vulnerable")] * 15)
    k = cohen_kappa(pairs)
    assert k["paired"] == 50 and k["raw_agreement"] == 0.7 and k["kappa"] == 0.4
    assert "warning" not in k


def test_kappa_three_nominal_categories():
    # A: v v v n n u   B: v v n n u u  -> po = 4/6; pa = (.5,.333,.167) pb = (.333,.333,.333)
    pairs = [("vulnerable", "vulnerable"), ("vulnerable", "vulnerable"), ("vulnerable", "not_vulnerable"),
             ("not_vulnerable", "not_vulnerable"), ("not_vulnerable", "unsure"), ("unsure", "unsure")]
    pe = 0.5 * (1 / 3) + (1 / 3) * (1 / 3) + (1 / 6) * (1 / 3)
    expected = round((4 / 6 - pe) / (1 - pe), 4)
    assert cohen_kappa(pairs)["kappa"] == expected


def test_kappa_below_chance_and_degenerate_cases():
    assert cohen_kappa([("vulnerable", "not_vulnerable"), ("not_vulnerable", "vulnerable")])["kappa"] == -1.0
    one = cohen_kappa([("unsure", "unsure")] * 4)
    assert one["kappa"] is None and "undefined" in one["note"] and one["raw_agreement"] == 1.0
    assert cohen_kappa([])["kappa"] is None and cohen_kappa([])["paired"] == 0


def test_small_samples_are_warned():
    assert "warning" in cohen_kappa([("vulnerable", "vulnerable")] * 3 + [("unsure", "unsure")])


# ---------------------------------------------------------------- store summary
@pytest.fixture()
def two(tmp_path):
    s = Store(tmp_path / "t.db")
    s.import_pool("d", 1, _pool(8), _cache(tmp_path), workflow="two-reviewer", reviewers=["amy", "bob"])
    return s


def test_two_reviewer_summary_counts_and_agreement(two):
    for loc in ("l01", "l02", "l03"):                      # both reviewed, agree
        _rev(two, loc, "amy", "not_vulnerable")
        _rev(two, loc, "bob", "not_vulnerable")
    _rev(two, "l04", "amy", "vulnerable")                  # disputed
    _rev(two, "l04", "bob", "not_vulnerable")
    _rev(two, "l05", "amy", "unsure")                      # only amy
    two.adjudicate("d", 1, "l04", "carol", verdict="unsure", cwe=None, confidence="certain", rationale="r")
    s = two.summary("d", 1)
    assert s["locations"] == 8 and s["fully_reviewed"] == 4 and s["pending"] == 4
    assert s["per_reviewer"]["amy"] == {"total": 8, "reviewed": 5, "pending": 3}
    assert s["per_reviewer"]["bob"]["reviewed"] == 4
    assert (s["disputed"], s["resolved_disputes"], s["unresolved_disputes"]) == (1, 1, 0)
    a = s["agreement"]
    assert a["paired"] == 4 and a["raw_agreement"] == 0.75 and "warning" in a
    assert not s["frozen"]


def test_kappa_ignores_adjudication(two):
    _rev(two, "l01", "amy", "vulnerable")
    _rev(two, "l01", "bob", "not_vulnerable")
    before = two.summary("d", 1)["agreement"]
    two.adjudicate("d", 1, "l01", "carol", verdict="vulnerable", cwe="CWE-89", confidence="certain", rationale="r")
    assert two.summary("d", 1)["agreement"] == before and before["raw_agreement"] == 0.0


def test_single_labeller_summary_has_no_agreement_anywhere(tmp_path):
    s = Store(tmp_path / "s.db")
    s.import_pool("d", 1, _pool(4), _cache(tmp_path), workflow="single-labeller", reviewers=["amy"])
    _rev(s, "l01", "amy", "unsure")
    out = s.summary("d", 1)
    assert out["workflow"] == "single-labeller" and out["fully_reviewed"] == 1
    assert out["disclosure"] == "single-labeller: labels not independently verified"
    dumped = json.dumps(out).lower()
    for word in ("agreement", "kappa", "disput"):
        assert word not in dumped


# ---------------------------------------------------------------- CLI and HTTP exposure
def test_cli_summary(two, tmp_path, capsys):
    assert main(["summary", "--db", str(tmp_path / "t.db"), "--dataset", "d"]) == 0
    assert json.loads(capsys.readouterr().out)["workflow"] == "two-reviewer"


def test_summary_endpoint_is_adjudicator_only(two):
    import threading
    import urllib.error
    import urllib.request

    from scanner.annotation.server import Context, make_server

    def get(ctx):
        req = urllib.request.Request(f"http://127.0.0.1:{ctx.port}/api/summary", headers={"X-Token": ctx.token})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    servers = []
    try:
        codes = {}
        for role, name in (("reviewer", "amy"), ("adjudicator", "carol")):
            ctx = Context(two, "d", 1, role, name)
            srv = make_server(ctx)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            servers.append(srv)
            codes[role] = get(ctx)
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()
    assert codes == {"reviewer": 404, "adjudicator": 200}
