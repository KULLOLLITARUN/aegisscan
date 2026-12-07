"""Annotation module, stage 1: blinding, append-only storage, and the reviewer workspace API."""
from __future__ import annotations

import json
import sqlite3
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from scanner.annotation.blinding import redact_path
from scanner.annotation.server import Context, make_server
from scanner.annotation.store import Store, StoreError

SECRET_SRC = "vulnerable-demo-app"
KW = dict(cwe=None, confidence="certain", reachable=True, leak=False, evidence="")


def _cache(tmp: Path) -> Path:
    cache = tmp / "cache"
    d = cache / SECRET_SRC / "tests" / "vuln"
    d.mkdir(parents=True, exist_ok=True)
    (d / "safe_sql.py").write_text("\n".join(f"line{i} = {i}" for i in range(1, 121)), encoding="utf-8")
    (cache / SECRET_SRC / "app.py").write_text("\n".join(f"x{i} = {i}" for i in range(1, 80)), encoding="utf-8")
    return cache


def _pool():
    # "origin" and "severity" keys on purpose: the importer must not carry them into the database
    return [
        {"id": f"loc{i:02d}", "source": SECRET_SRC, "file": "tests/vuln/safe_sql.py",
         "line_start": 10 * i, "line_end": 10 * i + 4, "origin": "flagged", "severity": "high"}
        for i in range(1, 6)
    ] + [{"id": "locapp", "source": SECRET_SRC, "file": "app.py", "line_start": 5, "line_end": 9}]


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "a.db")
    s.import_pool("held", 1, _pool(), _cache(tmp_path), workflow="single-labeller", reviewers=["ann"])
    return s


# ------------------------------------------------------------ path blinding
@pytest.mark.parametrize("raw", [
    "tests/vuln/safe_sql.py", "vulnerable/app/Exploit.java", "src/secure_login.js", "a/b/test_x.py",
    "fixtures/clean/main.go", "src/DVWA/index.php",
])
def test_redacted_paths_contain_no_banned_words(raw):
    out = redact_path(raw)
    for word in ("vuln", "exploit", "secure", "safe", "clean", "test", "fixture", "dvwa"):
        assert word not in out.lower()
    assert out.endswith(Path(raw).suffix)


def test_redaction_keeps_neutral_parts_and_extension():
    assert redact_path("src/models/user.py") == "src/models/user.py"


# ------------------------------------------------------------ database
def test_schema_has_no_scanner_columns_and_pool_extras_are_dropped(store, tmp_path):
    con = sqlite3.connect(tmp_path / "a.db")
    cols = {r[1] for t in ("locations", "reviews", "adjudications", "freezes")
            for r in con.execute(f"PRAGMA table_info({t})")}
    assert not ({"origin", "severity", "prediction", "rule_source", "scanner"} & cols)
    assert not any("flagged" in str(row) for row in con.execute("SELECT * FROM locations"))


def test_tables_are_append_only(store, tmp_path):
    store.submit_review("held", 1, "loc01", "ann", verdict="not_vulnerable", **KW)
    con = sqlite3.connect(tmp_path / "a.db")
    for stmt in ("UPDATE reviews SET verdict='vulnerable'", "DELETE FROM reviews",
                 "UPDATE locations SET assignment='bob'", "DELETE FROM locations"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            con.execute(stmt)


def test_second_review_is_a_new_row_and_latest_wins(store):
    store.submit_review("held", 1, "loc01", "ann", verdict="unsure", **KW)
    store.submit_review("held", 1, "loc01", "ann", verdict="not_vulnerable", **KW)
    assert store.view("held", 1, "loc01", "ann")["mine"]["verdict"] == "not_vulnerable"
    with store._conn() as c:
        assert c.execute("SELECT COUNT(*) FROM reviews").fetchone()[0] == 2


def test_review_validation(store):
    with pytest.raises(StoreError):
        store.submit_review("held", 1, "loc01", "ann", verdict="true_positive", **KW)
    with pytest.raises(StoreError):
        store.submit_review("held", 1, "loc01", "ann", verdict="vulnerable", **KW)   # CWE required
    with pytest.raises(StoreError):
        store.submit_review("held", 1, "loc01", "bob", verdict="unsure", **KW)       # not assigned
    store.submit_review("held", 1, "loc01", "ann", verdict="vulnerable", **{**KW, "cwe": "89"})
    assert store.view("held", 1, "loc01", "ann")["mine"]["cwe"] == "CWE-89"


def test_reviewer_count_must_match_workflow(tmp_path):
    s = Store(tmp_path / "b.db")
    with pytest.raises(StoreError):
        s.import_pool("d", 1, _pool(), _cache(tmp_path), workflow="two-reviewer", reviewers=["a"])
    with pytest.raises(StoreError):
        s.import_pool("d", 1, _pool(), _cache(tmp_path), workflow="single-labeller", reviewers=["a", "b"])


# ------------------------------------------------------------ queue
def test_queue_is_shuffled_per_reviewer_and_excludes_done(tmp_path):
    s = Store(tmp_path / "c.db")
    s.import_pool("d", 1, _pool(), _cache(tmp_path), workflow="two-reviewer", reviewers=["a", "b"])
    qa, qb = s.queue("d", 1, "a"), s.queue("d", 1, "b")
    assert sorted(qa) == sorted(qb) and len(qa) == 6
    assert qa != [p["id"] for p in _pool()]                        # not the pool order
    assert qa != qb                                                # each reviewer gets their own order
    assert s.queue("d", 1, "a") == qa                              # stable
    s.submit_review("d", 1, qa[0], "a", verdict="unsure", **KW)
    assert s.queue("d", 1, "a") == qa[1:] and s.queue("d", 1, "b") == qb
    assert s.progress("d", 1, "a") == {"total": 6, "reviewed": 1, "pending": 5}


# ------------------------------------------------------------ HTTP: blinding and hardening
@pytest.fixture()
def live(store):
    ctx = Context(store, "held", 1, "reviewer", "ann")
    srv = make_server(ctx)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield ctx
    srv.shutdown()
    srv.server_close()


def _get(ctx, path, *, token=True, host=None, data=None):
    req = urllib.request.Request(f"http://127.0.0.1:{ctx.port}{path}", method="POST" if data else "GET",
                                 data=json.dumps(data).encode() if data else None)
    if token:
        req.add_header("X-Token", ctx.token)
    if host:
        req.add_header("Host", host)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_no_response_leaks_source_path_or_origin(live):
    page = _get(live, "/")[1]
    state = _get(live, "/api/state")[1]
    nxt = _get(live, "/api/next")[1]
    loc = _get(live, f"/api/location?id={json.loads(nxt)['id']}")[1]
    for body in (state, nxt, loc):
        low = body.lower()
        for banned in (SECRET_SRC, "vuln/", "tests/", "safe_sql", "flagged", "severity", "origin"):
            assert banned not in low, f"{banned!r} leaked in {body[:150]}"
    assert SECRET_SRC not in page
    assert set(json.loads(loc)) == {"id", "path", "language", "code_start", "target", "mine", "lines"}


def test_code_with_html_is_escaped(live, store, tmp_path):
    (tmp_path / "cache" / SECRET_SRC / "app.py").write_text('x = "<img src=x onerror=alert(1)>"\n' * 20,
                                                          encoding="utf-8")
    s2 = Store(tmp_path / "x.db")
    s2.import_pool("h", 1, [{"id": "z", "source": SECRET_SRC, "file": "app.py", "line_start": 2, "line_end": 3}],
                   tmp_path / "cache", workflow="single-labeller", reviewers=["ann"])
    ctx = Context(s2, "h", 1, "reviewer", "ann")
    srv = make_server(ctx)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        body = _get(ctx, "/api/location?id=z")[1]
    finally:
        srv.shutdown()
        srv.server_close()
    assert "<img" not in body and "&lt;img" in body


def test_api_requires_token_and_local_host(live):
    assert _get(live, "/api/next", token=False)[0] == 403
    assert _get(live, "/api/next", host="evil.example")[0] == 403
    assert _get(live, "/api/next")[0] == 200


def test_submit_over_http_and_adjudicator_endpoints_absent_for_reviewers(live):
    nid = json.loads(_get(live, "/api/next")[1])["id"]
    code, body = _get(live, "/api/review", data={"id": nid, "verdict": "not_vulnerable", "confidence": "certain",
                                                  "evidence": "constant"})
    assert code == 200 and json.loads(body)["progress"]["reviewed"] == 1
    assert _get(live, "/api/review", data={"id": nid, "verdict": "bogus", "confidence": "certain"})[0] == 400
    assert _get(live, "/api/disputes")[0] == 404 and _get(live, "/api/summary")[0] == 404


def test_server_refuses_non_local_bind(store):
    with pytest.raises(ValueError):
        make_server(Context(store, "held", 1, "reviewer", "ann"), host="0.0.0.0")
