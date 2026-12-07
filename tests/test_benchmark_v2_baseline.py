"""Counting rules of the v2 baseline: what is a hit, and what must never be scored as a miss."""
from __future__ import annotations

from pathlib import Path

from scanner.evaluation.v2_baseline import (
    _applies,
    compare_runs,
    diff_regions,
    pair_analysis,
    summarise,
)
from scanner.evaluation.v2_tools import Source


def _src(sid: str, files: tuple[str, ...]) -> Source:
    return Source(id=sid, url="https://example.invalid/x", commit="0" * 40, license="MIT", split="dev", files=files)


def _write(cache: Path, sid: str, rel: str, text: str) -> None:
    f = cache / sid / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text, encoding="utf-8")


def _row(tool: str, rel: str, line: int, category: str = "injection") -> dict:
    return {"file": rel, "line_start": line, "line_end": line, "tool": tool, "category": category,
            "severity": "high", "confidence": 0.8, "cwe": [], "issue": "x"}


def _rec(raw: list[dict], issues: dict | None = None, status: str = "ok") -> dict:
    return {"status": status, "tool_issues": issues or {}, "raw": raw, "combined": raw, "seconds": 1.0,
            "code_files": 1, "code_lines": 10}


def test_whitespace_only_change_is_not_a_hunk(tmp_path):
    (tmp_path / "a").write_text("x = 1\nrun(cmd)\ny = 2\n", encoding="utf-8")
    (tmp_path / "b").write_text("x = 1\n    run(cmd)\ny = 2\n", encoding="utf-8")
    assert diff_regions(tmp_path / "a", tmp_path / "b") == []


def test_insertion_region_is_the_lines_around_the_insertion_point(tmp_path):
    (tmp_path / "a").write_text("a\nb\nc\nd\n", encoding="utf-8")
    (tmp_path / "b").write_text("a\nb\nCHECK\nc\nd\n", encoding="utf-8")
    [r] = diff_regions(tmp_path / "a", tmp_path / "b")
    assert r.vuln == (2, 3)       # the line before and after where the check was inserted
    assert r.fixed == (3, 3)


def test_fixed_side_region_follows_line_shifts(tmp_path):
    old = ["l%d" % i for i in range(1, 21)]
    new = ["added1", "added2", "added3"] + old[:14] + ["CHANGED"] + old[15:]
    (tmp_path / "a").write_text("\n".join(old) + "\n", encoding="utf-8")
    (tmp_path / "b").write_text("\n".join(new) + "\n", encoding="utf-8")
    regions = diff_regions(tmp_path / "a", tmp_path / "b")
    changed = [r for r in regions if r.vuln == (15, 15)]
    assert changed and changed[0].fixed == (18, 18)    # shifted by the three lines added above


def test_language_support():
    assert _applies("bandit", ["a.py"]) and not _applies("bandit", ["a.php", "b.go"])
    assert _applies("semgrep", ["a.php"]) and not _applies("semgrep", ["a.rb"])
    assert _applies("gitleaks", ["anything.rb"])


def test_unsupported_language_and_failed_tool_are_left_out_not_counted_as_misses(tmp_path):
    cache = tmp_path / "cache"
    for sid, text in (("p-vuln", "a\nb\nc\n"), ("p-fix", "a\nSAFE\nc\n")):
        _write(cache, sid, "app.php", text)
    sources = [_src("p-vuln", ("app.php",)), _src("p-fix", ("app.php",))]
    recs = {"p-vuln": _rec([_row("semgrep", "app.php", 2)]),
            "p-fix": _rec([], issues={"semgrep": "timed out"})}
    pairs = pair_analysis(cache, sources, recs)
    tools = pairs["pairs"][0]["tools"]
    assert tools["bandit"]["state"] == "not_applicable"        # Bandit cannot read PHP
    assert tools["semgrep"]["state"] == "tool_incomplete"      # Semgrep timed out on the fixed side
    assert tools["gitleaks"]["state"] == "scored"
    s = summarise(sources, recs, pairs)["pair_detection"]
    assert s["bandit"]["pairs"] == 0 and s["bandit"]["not_applicable"] == 1
    assert s["semgrep"]["pairs"] == 0 and s["semgrep"]["tool_incomplete"] == 1
    assert s["semgrep"]["hit_rate"] is None                    # no rate from zero scored pairs


def test_hit_and_silenced_are_recorded_per_tool(tmp_path):
    cache = tmp_path / "cache"
    _write(cache, "p-vuln", "app.py", "a\nb\nc\nd\n")
    _write(cache, "p-fix", "app.py", "a\nSAFE\nc\nd\n")
    sources = [_src("p-vuln", ("app.py",)), _src("p-fix", ("app.py",))]
    recs = {"p-vuln": _rec([_row("bandit", "app.py", 2)]), "p-fix": _rec([])}
    t = pair_analysis(cache, sources, recs)["pairs"][0]["tools"]
    assert t["bandit"]["hit"] and t["bandit"]["silenced"]
    assert not t["semgrep"]["hit"]


def test_a_finding_that_persists_in_the_fixed_code_is_a_hit_but_not_silenced(tmp_path):
    cache = tmp_path / "cache"
    _write(cache, "p-vuln", "app.py", "a\nb\nc\nd\n")
    _write(cache, "p-fix", "app.py", "a\nSAFE\nc\nd\n")
    sources = [_src("p-vuln", ("app.py",)), _src("p-fix", ("app.py",))]
    recs = {"p-vuln": _rec([_row("bandit", "app.py", 2)]), "p-fix": _rec([_row("bandit", "app.py", 2)])}
    t = pair_analysis(cache, sources, recs)["pairs"][0]["tools"]["bandit"]
    assert t["hit"] and not t["silenced"]


def test_performance_findings_do_not_count_as_hits(tmp_path):
    cache = tmp_path / "cache"
    _write(cache, "p-vuln", "app.py", "a\nb\nc\n")
    _write(cache, "p-fix", "app.py", "a\nSAFE\nc\n")
    sources = [_src("p-vuln", ("app.py",)), _src("p-fix", ("app.py",))]
    recs = {"p-vuln": _rec([_row("bandit", "app.py", 2, category="performance")]), "p-fix": _rec([])}
    assert not pair_analysis(cache, sources, recs)["pairs"][0]["tools"]["bandit"]["hit"]


def test_a_failed_source_scan_skips_the_pair_instead_of_scoring_it(tmp_path):
    cache = tmp_path / "cache"
    _write(cache, "p-vuln", "app.py", "a\nb\n")
    _write(cache, "p-fix", "app.py", "a\nc\n")
    sources = [_src("p-vuln", ("app.py",)), _src("p-fix", ("app.py",))]
    recs = {"p-vuln": _rec([], status="failed"), "p-fix": _rec([])}
    pairs = pair_analysis(cache, sources, recs)
    assert pairs["pairs"] == [] and pairs["skipped"][0]["reason"] == "skipped: a side failed to scan"


def test_compare_runs_lists_only_real_differences(tmp_path):
    import json
    raw = tmp_path / "raw"
    raw.mkdir()
    same, moved = [_row("bandit", "a.py", 1)], [_row("semgrep", "b.py", 5)]
    (raw / "s1.json").write_text(json.dumps({"raw": same}), encoding="utf-8")
    (raw / "s2.json").write_text(json.dumps({"raw": moved}), encoding="utf-8")
    now = {"s1": {"raw": same}, "s2": {"raw": [_row("semgrep", "b.py", 6)]}}
    out = compare_runs(now, raw)
    assert out["sources_compared"] == 2 and out["identical_sources"] == 1
    assert out["differences"][0]["source"] == "s2" and out["differences"][0]["by_tool"] == {"semgrep": 2}


def test_pairs_carry_a_language_and_detection_is_summarised_per_language(tmp_path):
    cache = tmp_path / "cache"
    for p, ext in (("a", "py"), ("b", "go")):
        _write(cache, f"{p}-vuln", f"x.{ext}", "a\nb\nc\nd\n")
        _write(cache, f"{p}-fix", f"x.{ext}", "a\nSAFE\nc\nd\n")
    sources = [_src(f"{p}-{side}", (f"x.{ext}",)) for p, ext in (("a", "py"), ("b", "go")) for side in ("vuln", "fix")]
    recs = {"a-vuln": _rec([_row("semgrep", "x.py", 2)]), "a-fix": _rec([]), "b-vuln": _rec([]), "b-fix": _rec([])}
    pairs = pair_analysis(cache, sources, recs)
    assert {p["pair"]: p["language"] for p in pairs["pairs"]} == {"a": "python", "b": "go"}
    by = summarise(sources, recs, pairs)["by_language"]
    assert (by["python"]["combined"]["pairs"], by["python"]["combined"]["region_hit"]) == (1, 1)
    assert (by["go"]["combined"]["pairs"], by["go"]["combined"]["region_hit"]) == (1, 0)
    assert by["go"]["combined_vuln"]["hit_rate"] == 0


def test_heldout_scoring_is_logged_once_per_run(tmp_path):
    from scanner.evaluation.v2_baseline import log_heldout_pairs
    log = tmp_path / "LOG.md"
    env = {"aegisscan_branch": "b", "aegisscan_commit": "abcdef1234567890"}
    det = {"pairs": 4, "region_hit": 1, "hit_rate": 0.25, "hit_ci95": [0.05, 0.7]}
    summ = {"pair_detection": {"combined": det, "combined_vuln": det | {"region_hit": 0, "hit_rate": 0.0, "hit_ci95": [0.0, 0.49]}}}
    log_heldout_pairs(env, summ, log)
    log_heldout_pairs(env, summ, log)
    rows = [ln for ln in log.read_text(encoding="utf-8").splitlines() if ln.startswith("| 20")]
    assert len(rows) == 2 and "`abcdef1234`" in rows[0] and "25% (5%-70%)" in rows[0] and "0% (0%-49%)" in rows[0]


def test_baseline_scans_only_the_requested_split(tmp_path, monkeypatch):
    import scanner.evaluation.v2_baseline as vb
    manifest = tmp_path / "M.toml"
    manifest.write_text(
        '[[sources]]\nid = "d1"\nurl = "https://example.invalid/d"\ncommit = "' + "0" * 40 + '"\nlicense = "MIT"\nsplit = "dev"\n\n'
        '[[sources]]\nid = "h1"\nurl = "https://example.invalid/h"\ncommit = "' + "1" * 40 + '"\nlicense = "MIT"\nsplit = "heldout"\n',
        encoding="utf-8")
    scanned: list[str] = []
    monkeypatch.setattr(vb, "environment", lambda *a: {"aegisscan_branch": "b", "aegisscan_commit": "c" * 40})
    monkeypatch.setattr(vb, "scan_source", lambda cache, s: scanned.append(s.id) or _rec([]))
    monkeypatch.setattr(vb, "render_markdown", lambda *a, **k: "")
    log = tmp_path / "LOG.md"
    monkeypatch.setattr(vb, "HELDOUT_PAIRS_LOG", log)
    common = ["--manifest", str(manifest), "--cache", str(tmp_path), "--out-md", str(tmp_path / "o.md")]
    vb.main_baseline([*common, "--run-dir", str(tmp_path / "r1")])
    assert scanned == ["d1"] and not log.exists()          # dev by default: held-out never scanned, nothing logged
    vb.main_baseline([*common, "--run-dir", str(tmp_path / "r2"), "--split", "heldout"])
    assert scanned == ["d1", "h1"] and log.exists()


def test_a_tool_that_gave_up_on_other_files_still_scores_the_pair(tmp_path):
    """A Semgrep rule timeout on an unrelated file (vendored JS) must not drop the pair; on a fix-region
    file it must, on either side. Records from before this was tracked score as they always did."""
    cache = tmp_path / "cache"
    for sid, text in (("p-vuln", "a\nb\nc\n"), ("p-fix", "a\nSAFE\nc\n")):
        _write(cache, sid, "app.py", text)
    sources = [_src("p-vuln", ("app.py",)), _src("p-fix", ("app.py",))]

    def state(vuln_gave_up: dict, fix_gave_up: dict, scope: str = "semgrep") -> str:
        vrec, frec = _rec([_row("semgrep", "app.py", 2)]), _rec([])
        vrec["tool_gave_up"], frec["tool_gave_up"] = vuln_gave_up, fix_gave_up
        return pair_analysis(cache, sources, {"p-vuln": vrec, "p-fix": frec})["pairs"][0]["tools"][scope]["state"]

    assert state({"semgrep": ["static/js/viewer.js"]}, {}) == "scored"
    assert state({"semgrep": ["app.py"]}, {}) == "tool_incomplete"
    assert state({}, {"semgrep": ["app.py"]}) == "tool_incomplete"
    assert state({}, {"semgrep": ["app.py"]}, "combined") == "tool_incomplete"
    assert state({}, {"semgrep": ["app.py"]}, "bandit") == "scored"      # Bandit itself was complete
    old = pair_analysis(cache, sources, {"p-vuln": _rec([_row("semgrep", "app.py", 2)]), "p-fix": _rec([])})
    assert old["pairs"][0]["tools"]["semgrep"]["state"] == "scored"


def test_scan_records_keep_the_error_types_tools_reported_per_file(tmp_path, monkeypatch):
    """Run 9 lost one file's Semgrep results with no warning; the raw record now says what Semgrep
    reported for each file, so such a loss can be explained afterwards. It changes no score."""
    import scanner.evaluation.v2_baseline as vb
    from scanner.static_analysis import status
    _write(tmp_path, "s1", "web.py", "x = 1\n")

    def fake_tools(base, privacy):
        status.file_error("semgrep", "web.py", "Stack overflow")
        status.file_error("semgrep", "a.js", "PartialParsing")
        status.gave_up_on("semgrep", ["web.py"], "gave up on 1 file(s)")
        return [], ["bandit"]

    monkeypatch.setattr("scanner.static_analysis.runner.run_all_tools", fake_tools)   # imported inside scan_source
    rec = vb.scan_source(tmp_path, _src("s1", ("web.py",)))
    assert rec["tool_file_errors"] == {"semgrep": {"a.js": ["PartialParsing"], "web.py": ["Stack overflow"]}}
    assert rec["tool_gave_up"] == {"semgrep": ["web.py"]} and rec["status"] == "ok"
