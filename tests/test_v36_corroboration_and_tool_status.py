"""Corroboration survives deduplication, and a tool that did not run is reported, not hidden."""
from __future__ import annotations

import subprocess
import threading
from pathlib import Path

import pytest

from scanner.intelligence.correlator import correlate
from scanner.intelligence.deduplicator import deduplicate
from scanner.models.finding import Finding, Severity
from scanner.static_analysis import bandit_runner, runner, semgrep_runner, status


def _f(source: str, line: int = 10, category: str = "injection", conf: float = 0.80, path: str = "app.py") -> Finding:
    return Finding(
        file_path=Path(path), issue_type="SQL Injection", category=category, severity=Severity.HIGH,
        confidence=conf, line_start=line, line_end=line, evidence="x", explanation="t", rule_source=source,
    )


# ---------------------------------------------------------------- corroboration
def test_dedup_records_who_agreed_and_correlator_boosts_the_kept_finding() -> None:
    kept, removed = deduplicate([_f("bandit", conf=0.80), _f("semgrep", conf=0.75)])
    assert removed == 1 and len(kept) == 1
    assert kept[0].corroborated_by == ["semgrep"]            # bandit won, semgrep agreed

    boosted, groups = correlate(kept)
    assert boosted[0].confidence == pytest.approx(0.85)
    assert groups[0].is_corroborated and set(groups[0].sources) == {"bandit", "semgrep"}


def test_single_tool_finding_is_not_boosted() -> None:
    kept, _ = deduplicate([_f("bandit")])
    boosted, groups = correlate(kept)
    assert boosted[0].confidence == pytest.approx(0.80)
    assert not groups[0].is_corroborated


def test_different_categories_nearby_do_not_corroborate() -> None:
    boosted, groups = correlate([_f("bandit", 10, "secrets"), _f("semgrep", 12, "best_practices")])
    assert all(f.confidence == pytest.approx(0.80) for f in boosted)
    assert not any(g.is_corroborated for g in groups)


def test_same_category_neighbours_from_two_tools_still_corroborate() -> None:
    boosted, groups = correlate([_f("bandit", 10), _f("semgrep", 14)])
    assert all(f.confidence == pytest.approx(0.85) for f in boosted)
    assert groups[0].is_corroborated


def test_neighbours_recorded_agreement_does_not_boost_an_unrelated_finding() -> None:
    merged = _f("bandit", 10).model_copy(update={"corroborated_by": ["semgrep"]})
    boosted, _ = correlate([merged, _f("bandit", 16)])
    by_line = {f.line_start: f for f in boosted}
    assert by_line[10].confidence == pytest.approx(0.85)
    assert by_line[16].confidence == pytest.approx(0.80)      # same tool nearby: no agreement


def test_corroboration_is_not_applied_twice() -> None:
    kept, _ = deduplicate([_f("bandit", conf=0.80), _f("semgrep", conf=0.75), _f("llm", conf=0.70)])
    boosted, _ = correlate(kept)
    assert boosted[0].confidence == pytest.approx(0.85)
    assert boosted[0].corroborated_by == ["llm", "semgrep"]


# ---------------------------------------------------------------- tool status
def test_problem_is_ignored_outside_a_collector_and_first_reason_wins() -> None:
    status.problem("semgrep", "ignored")                      # no collector: must not raise
    with status.collect() as issues:
        status.problem("semgrep", "first")
        status.problem("semgrep", "second")
    assert issues == {"semgrep": "first"}


def test_collect_nests_into_the_outer_collector() -> None:
    with status.collect() as outer:
        with status.collect() as inner:
            status.problem("bandit", "x")
        assert inner is outer
    assert outer == {"bandit": "x"}


def _quiet_tools(monkeypatch) -> None:
    for name in ("run_bandit", "run_semgrep", "run_gitleaks", "run_osv", "run_optimizer"):
        monkeypatch.setattr(runner, name, lambda *a, **k: [])


def _failing_semgrep(*args, **kwargs):
    status.problem("semgrep", "timed out after 300 s")
    return []


def test_a_tool_that_ran_clean_is_listed_and_one_that_failed_is_not(tmp_path: Path, monkeypatch) -> None:
    _quiet_tools(monkeypatch)
    monkeypatch.setattr(runner, "run_semgrep", _failing_semgrep)
    with status.collect() as issues:
        findings, tools = runner.run_all_tools(tmp_path)
    assert findings == []
    assert "bandit" in tools and "aegis-optimizer" in tools   # ran, found nothing
    assert "semgrep" not in tools
    assert issues == {"semgrep": "timed out after 300 s"}


def test_scans_in_other_threads_do_not_share_issue_reports(tmp_path: Path, monkeypatch) -> None:
    _quiet_tools(monkeypatch)
    monkeypatch.setattr(runner, "run_semgrep", _failing_semgrep)
    seen: dict[str, dict] = {}

    def other_scan() -> None:                                  # a new thread starts with no collector
        with status.collect() as issues:
            status.problem("bandit", "other")
        seen["other"] = dict(issues)

    with status.collect() as mine:
        t = threading.Thread(target=other_scan)
        t.start()
        t.join()
        runner.run_all_tools(tmp_path)
    assert mine == {"semgrep": "timed out after 300 s"}
    assert seen["other"] == {"bandit": "other"}


def test_semgrep_timeout_and_missing_binary_are_reported(monkeypatch) -> None:
    def boom(cmd, timeout_s):
        raise subprocess.TimeoutExpired(cmd, timeout_s)

    monkeypatch.setattr(semgrep_runner, "_run_bounded", boom)
    with status.collect() as issues:
        assert semgrep_runner._run_semgrep_once(["semgrep"]) == []
    assert "timed out" in issues["semgrep"]

    monkeypatch.setattr(semgrep_runner, "_find_tool", lambda name: None)
    with status.collect() as issues:
        assert semgrep_runner.run_semgrep(Path(".")) == []
    assert issues["semgrep"] == "not installed"


def test_semgrep_empty_output_and_rule_errors_are_reported(monkeypatch) -> None:
    def fake(out: str):
        return lambda cmd, t: subprocess.CompletedProcess(cmd, 7, out, "boom")

    monkeypatch.setattr(semgrep_runner, "_run_bounded", fake(""))
    with status.collect() as issues:
        semgrep_runner._run_semgrep_once(["semgrep"])
    assert "no report" in issues["semgrep"]

    errors = '{"results": [], "errors": [{"level": "error", "message": "404 pack"}]}'
    monkeypatch.setattr(semgrep_runner, "_run_bounded", fake(errors))
    with status.collect() as issues:
        semgrep_runner._run_semgrep_once(["semgrep"])
    assert "404 pack" in issues["semgrep"]


def test_semgrep_clean_run_reports_nothing(monkeypatch) -> None:
    clean = '{"results": [], "errors": []}'
    monkeypatch.setattr(semgrep_runner, "_run_bounded",
                        lambda cmd, t: subprocess.CompletedProcess(cmd, 0, clean, ""))
    with status.collect() as issues:
        assert semgrep_runner._run_semgrep_once(["semgrep"]) == []
    assert issues == {}


def test_bandit_failures_are_reported(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(bandit_runner, "_find_bandit", lambda: None)
    with status.collect() as issues:
        assert bandit_runner.run_bandit(tmp_path) == []
    assert issues == {"bandit": "not installed"}

    def timeout(*a, **k):
        raise subprocess.TimeoutExpired("bandit", 120)

    monkeypatch.setattr(bandit_runner.subprocess, "run", timeout)
    with status.collect() as issues:
        bandit_runner._run_once(["bandit"], tmp_path)
    assert "timed out" in issues["bandit"]

    monkeypatch.setattr(bandit_runner.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, "not json", ""))
    with status.collect() as issues:
        bandit_runner._run_once(["bandit"], tmp_path)
    assert "unreadable" in issues["bandit"]


def test_scan_result_and_html_report_carry_the_issues(tmp_path: Path, monkeypatch) -> None:
    import main
    from scanner.reporting.html_report import generate_html

    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")

    def fake_tools(*args, **kwargs):
        status.problem("semgrep", "timed out after 300 s")
        return [], ["bandit"]

    monkeypatch.setattr(main, "run_all_tools", fake_tools)
    result, _, _ = main.run(tmp_path, static_only=True, record_history=False)
    assert result.static_tool_issues == {"semgrep": "timed out after 300 s"}
    out = tmp_path / "report.html"
    generate_html(result, out)
    html_text = out.read_text(encoding="utf-8")
    assert "Incomplete:" in html_text and "timed out after 300 s" in html_text


# ---------------------------------------------------------------- dedup determinism and speed
def _spread(n: int) -> list[Finding]:
    import random
    rng = random.Random(7)
    out = []
    for i in range(n):
        line = rng.randint(1, 300)
        out.append(Finding(
            file_path=Path(f"f{i % 400}.py"), issue_type=f"t{i % 5}",
            category=rng.choice(["injection", "secrets", "best_practices"]), severity=Severity.HIGH,
            confidence=rng.random(), line_start=line, line_end=line, evidence="x", explanation="t",
            rule_source=rng.choice(["bandit", "semgrep", "llm"]),
        ))
    return out


def test_deduplicate_gives_the_same_result_whatever_order_the_tools_reported_in() -> None:
    import random
    findings = _spread(1500)
    expected, _ = deduplicate(findings)

    def ident(fs):
        return sorted((str(f.file_path), f.line_start, f.rule_source, f.issue_type, f.confidence) for f in fs)

    for seed in range(4):
        shuffled = findings[:]
        random.Random(seed).shuffle(shuffled)
        again, _ = deduplicate(shuffled)
        assert ident(again) == ident(expected)


def test_deduplicate_scales_to_thousands_of_findings() -> None:
    import time
    findings = _spread(6000)
    start = time.perf_counter()
    deduplicate(findings)
    assert time.perf_counter() - start < 2.0      # about 0.05 s now; it took about 5 s with the old all-pairs scan


# ---- Semgrep files that timed out are reported, not hidden -------------------------------------
def _semgrep_output(monkeypatch, errors: list) -> dict[str, str]:
    import json
    monkeypatch.setattr(semgrep_runner, "_find_tool", lambda name: "semgrep")
    payload = json.dumps({"results": [], "errors": errors})
    monkeypatch.setattr(semgrep_runner, "_run_bounded",
                        lambda cmd, timeout_s=None, **kw: subprocess.CompletedProcess(cmd, 0, stdout=payload, stderr=""))
    with status.collect() as issues:
        semgrep_runner.run_semgrep(Path("."))
    return issues


def test_semgrep_rule_timeouts_mark_the_run_incomplete(monkeypatch) -> None:
    timeout = {"code": 2, "level": "warn", "type": "Timeout", "rule_id": "r", "message": "Timeout when running r"}
    errors = [{**timeout, "path": "/proj/cps/static/js/viewer.js"}, {**timeout, "path": "/proj/cps/kobo.py"},
              {**timeout, "path": "/proj/cps/kobo.py"}, {"level": "warn", "type": ["OutOfMemory"], "path": "big.js"}]
    issues = _semgrep_output(monkeypatch, errors)
    reason = issues["semgrep"]
    assert "gave up on 3 file(s)" in reason
    assert "big.js, kobo.py, viewer.js" in reason
    assert "proj" not in reason   # base names only, no local folders


def test_semgrep_other_warnings_do_not(monkeypatch) -> None:
    issues = _semgrep_output(monkeypatch, [{"level": "warn", "type": "PartialParsing", "path": "a.js"}])
    assert "semgrep" not in issues


def test_semgrep_every_way_of_stopping_early_on_a_file_is_reported(monkeypatch) -> None:
    # Run 9 lost all of one file's results with no warning: only "timeout"/"memory" types were checked.
    # Semgrep writes these types as display names or as class names (in a list).
    kinds = ["Stack overflow", ["StackOverflow"], "Too many matches", ["TooManyMatches_"], "Fatal error",
             ["FatalError"], "Fixpoint timeout", "Out of memory"]
    errors = [{"level": "warn", "type": kind, "path": f"f{i}.py"} for i, kind in enumerate(kinds)]
    reason = _semgrep_output(monkeypatch, errors)["semgrep"]
    assert f"gave up on {len(kinds)} file(s)" in reason
    assert "AEGISSCAN_SEMGREP_RULE_TIMEOUT_S" not in reason   # no rule ran out of time: more time would not help


def test_semgrep_sys_error_on_a_file_is_reported(monkeypatch) -> None:
    err = {"level": "warn", "type": "Other", "path": "/proj/cps/web.py", "message": "Sys_error: web.py: Permission denied"}
    reason = _semgrep_output(monkeypatch, [err])["semgrep"]
    assert "gave up on 1 file(s)" in reason and "web.py" in reason
    assert "AEGISSCAN_SEMGREP_RULE_TIMEOUT_S" not in reason   # more time per rule would not help


def test_semgrep_sys_error_without_a_file_is_still_reported(monkeypatch) -> None:
    err = {"level": "warn", "type": "Other", "message": "Sys_error: No such file or directory"}
    assert "Sys_error" in _semgrep_output(monkeypatch, [err])["semgrep"]


def test_semgrep_syntax_error_with_no_results_is_reported(monkeypatch) -> None:
    err = {"level": "warn", "type": "Other syntax error", "path": "/proj/cps/web.py"}
    reason = _semgrep_output(monkeypatch, [err])["semgrep"]
    assert "gave up on 1 file(s)" in reason and "web.py" in reason


def test_semgrep_syntax_error_with_results_is_not(monkeypatch) -> None:
    import json
    monkeypatch.setattr(semgrep_runner, "_find_tool", lambda name: "semgrep")
    payload = json.dumps({"results": [{"check_id": "r", "path": "a.js", "start": {"line": 1}, "end": {"line": 1},
                                       "extra": {"message": "m", "severity": "WARNING", "metadata": {}}}],
                          "errors": [{"level": "warn", "type": "Syntax error", "path": "a.js"}]})
    monkeypatch.setattr(semgrep_runner, "_run_bounded", lambda cmd, timeout_s=None, **kw:
                        subprocess.CompletedProcess(cmd, 0, stdout=payload, stderr=""))
    with status.collect() as issues:
        semgrep_runner.run_semgrep(Path("."))
    assert "semgrep" not in issues


def test_semgrep_timeout_warning_names_the_setting(monkeypatch) -> None:
    reason = _semgrep_output(monkeypatch, [{"level": "warn", "type": "Timeout", "path": "a.js"}])["semgrep"]
    assert "AEGISSCAN_SEMGREP_RULE_TIMEOUT_S" in reason


def test_semgrep_per_file_errors_are_kept_for_diagnosis(monkeypatch, tmp_path) -> None:
    import json
    target = tmp_path / "proj"
    target.mkdir()
    monkeypatch.setattr(semgrep_runner, "_find_tool", lambda name: "semgrep")
    payload = json.dumps({"results": [], "errors": [
        {"level": "warn", "type": "PartialParsing", "path": str(target / "a.js")},
        {"level": "warn", "type": ["StackOverflow"], "path": str(target / "web.py")},
        {"level": "warn", "type": "Timeout", "path": str(target / "web.py")},
        {"level": "warn", "type": "Timeout", "path": str(target / "web.py")},
        {"level": "warn", "type": "Fatal error", "message": "a warning that names no file"}]})
    monkeypatch.setattr(semgrep_runner, "_run_bounded",
                        lambda cmd, timeout_s=None, **kw: subprocess.CompletedProcess(cmd, 0, stdout=payload, stderr=""))
    with status.collect():
        semgrep_runner.run_semgrep(target)
        assert status.file_errors() == {"semgrep": {"(no path)": ["Fatal error"], "a.js": ["PartialParsing"],
                                                    "web.py": ["StackOverflow", "Timeout"]}}
        assert status.files_only() == {"semgrep": ["web.py"]}   # a warning without a file is kept, not scored
    status.file_error("semgrep", "x.py", "Timeout")          # outside collect(): must not raise


def test_semgrep_many_timeouts_are_summarised(monkeypatch) -> None:
    errors = [{"level": "warn", "type": "Timeout", "path": f"f{i}.js"} for i in range(7)]
    assert "f0.js, f1.js, f2.js and 4 more" in _semgrep_output(monkeypatch, errors)["semgrep"]


def test_giving_up_on_files_is_kept_apart_from_whole_run_problems() -> None:
    with status.collect() as issues:
        status.gave_up_on("semgrep", ["a.js"], "gave up on 1 file(s)")
        status.gave_up_on("semgrep", ["b.js"], "gave up again")
        status.gave_up_on("bandit", ["c.py"], "gave up")
        status.problem("bandit", "crashed")
        assert status.files_only() == {"semgrep": ["a.js", "b.js"]}   # bandit also failed as a whole
    assert issues == {"semgrep": "gave up on 1 file(s)", "bandit": "gave up"}
    status.gave_up_on("semgrep", ["x"], "outside collect(): must not raise")


def test_semgrep_gave_up_files_are_relative_to_the_scanned_folder(monkeypatch, tmp_path) -> None:
    import json
    target = tmp_path / "proj"
    (target / "static").mkdir(parents=True)
    monkeypatch.setattr(semgrep_runner, "_find_tool", lambda name: "semgrep")
    payload = json.dumps({"results": [], "errors": [
        {"level": "warn", "type": "Timeout", "path": str(target / "static" / "viewer.js")}]})
    monkeypatch.setattr(semgrep_runner, "_run_bounded",
                        lambda cmd, timeout_s=None, **kw: subprocess.CompletedProcess(cmd, 0, stdout=payload, stderr=""))
    with status.collect() as issues:
        semgrep_runner.run_semgrep(target)
        assert status.files_only() == {"semgrep": ["static/viewer.js"]}
    assert "static/viewer.js" in issues["semgrep"] and str(tmp_path) not in issues["semgrep"]


def test_semgrep_rule_timeout_is_opt_in(monkeypatch, tmp_path) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(semgrep_runner, "_find_tool", lambda name: "semgrep")
    monkeypatch.setattr(semgrep_runner, "_run_semgrep_once", lambda cmd: seen.append(cmd) or [])
    monkeypatch.delenv("AEGISSCAN_SEMGREP_RULE_TIMEOUT_S", raising=False)
    semgrep_runner.run_semgrep(tmp_path)
    assert "--timeout" not in seen[-1]                     # default: Semgrep's own limit
    for value, expected in (("30", "30"), ("0", "0")):
        monkeypatch.setenv("AEGISSCAN_SEMGREP_RULE_TIMEOUT_S", value)
        semgrep_runner.run_semgrep(tmp_path)
        assert seen[-1][seen[-1].index("--timeout") + 1] == expected
    for bad in ("abc", "-5", ""):
        monkeypatch.setenv("AEGISSCAN_SEMGREP_RULE_TIMEOUT_S", bad)
        semgrep_runner.run_semgrep(tmp_path)
        assert "--timeout" not in seen[-1]
