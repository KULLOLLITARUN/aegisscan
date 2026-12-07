"""Benchmark v2 evaluator: outcome counting, intervals, paired bootstrap, disclosures."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanner.evaluation.v2 import (
    Hit,
    LabelSet,
    Outcome,
    V2Label,
    compatible,
    evaluate_v2,
    language_of,
    load_labels,
    outcomes_from_dict,
    paired_bootstrap,
    render_markdown,
    wilson,
)


def lab(id_, lines, verdict="vulnerable", *, file="s/a.py", cwe="CWE-89", conf="certain", category="injection",
        reachable=True):
    return V2Label(id=id_, file=file, line_start=lines[0], line_end=lines[1], verdict=verdict,
                   confidence=conf, cwe=cwe, category=category, reachable=reachable)


def labelset(labels, scope="full", *, file="s/a.py", workflows=("single-labeller",), authored=(True,)):
    return LabelSet(files={file: (scope, labels)}, line_tolerance=1, workflows=set(workflows),
                    authored_scanner=set(authored), sources=["s"])


def hit(line, *, file="s/a.py", cwe=("CWE-89",), category="injection", conf=0.8, end=None):
    return Hit(file=file, line_start=line, line_end=end or line, cwe=cwe, category=category, confidence=conf,
               rule_source="semgrep")


# ---------------------------------------------------------------- the four outcomes
def test_tp_fn_fp_tn_each_counted():
    labels = labelset([
        lab("v1", (10, 10)),                       # flagged -> TP
        lab("v2", (20, 20)),                       # not flagged -> FN
        lab("c1", (30, 30), "not_vulnerable"),     # flagged -> FP location
        lab("c2", (40, 40), "not_vulnerable"),     # not flagged -> TN
    ])
    m = evaluate_v2([hit(10), hit(30)], labels)
    assert (m.tp, m.fn, m.fp_locations, m.tn) == (1, 1, 1, 1)
    assert m.tpr.value == 0.5 and m.fpr.value == 0.5
    assert m.owasp_score == 0.0
    assert m.fp_findings == 1 and m.precision.value == 0.5
    assert any("v2" in x or ":20" in x for x in m.missed)


def test_perfect_and_flag_everything_scores():
    labels = labelset([lab("v", (10, 10)), lab("c", (30, 30), "not_vulnerable")])
    perfect = evaluate_v2([hit(10)], labels)
    assert perfect.owasp_score == 1.0
    everything = evaluate_v2([hit(10), hit(30)], labels)
    assert everything.tpr.value == 1.0 and everything.owasp_score == 0.0   # flagging all scores zero


def test_duplicate_findings_are_not_false_positives():
    labels = labelset([lab("v", (10, 12))])
    m = evaluate_v2([hit(10, conf=0.9), hit(11, conf=0.5), hit(12, conf=0.4)], labels)
    assert m.tp == 1 and m.duplicate_findings == 2 and m.fp_findings == 0 and m.precision.value == 1.0


def test_unlabelled_finding_in_full_scope_is_fp_finding_but_not_in_fpr():
    labels = labelset([lab("c", (30, 30), "not_vulnerable")])
    m = evaluate_v2([hit(99)], labels)
    assert m.unlabelled_findings == 1 and m.fp_findings == 1
    assert m.fp_locations == 0 and m.fpr.value == 0.0     # no clean location was flagged


def test_partial_scope_ignores_unlabelled_findings():
    labels = labelset([lab("v", (10, 10))], scope="partial")
    m = evaluate_v2([hit(10), hit(99)], labels)
    assert m.fp_findings == 0 and m.unlabelled_findings == 0


def test_unlabelled_files_are_ignored():
    labels = labelset([lab("v", (10, 10))])
    m = evaluate_v2([hit(10), hit(5, file="s/other.py")], labels)
    assert m.fp_findings == 0


# ---------------------------------------------------------------- unsure / probable
def test_unsure_excluded_and_reported():
    labels = labelset([lab("u", (10, 10), "unsure"), lab("v", (20, 20))])
    m = evaluate_v2([hit(10)], labels)
    assert m.excluded_unsure == 1 and m.excluded_findings == 1
    assert m.fp_findings == 0 and m.tp == 0 and m.fn == 1


def test_probable_excluded_by_default_and_included_on_request():
    labels = labelset([lab("v", (10, 10), conf="probable"), lab("w", (20, 20))])
    default = evaluate_v2([hit(10), hit(20)], labels)
    assert default.excluded_probable == 1 and default.tp == 1
    sens = evaluate_v2([hit(10), hit(20)], labels, include_probable=True)
    assert sens.tp == 2 and sens.excluded_probable == 0


# ---------------------------------------------------------------- matching rules
def test_line_tolerance():
    labels = labelset([lab("v", (10, 10))])
    assert evaluate_v2([hit(11)], labels).tp == 1       # within 1
    assert evaluate_v2([hit(12)], labels).tp == 0


def test_cwe_mismatch_is_not_a_match():
    labels = labelset([lab("v", (10, 10), cwe="CWE-89")])
    m = evaluate_v2([hit(10, cwe=("CWE-79",))], labels)
    assert m.tp == 0 and m.fn == 1


def test_category_used_when_cwe_missing():
    a = lab("v", (10, 10), cwe=None, category="injection")
    assert compatible(hit(10, cwe=(), category="Injection"), a)
    assert not compatible(hit(10, cwe=(), category="secrets"), a)
    assert compatible(hit(10, cwe=("89",)), lab("x", (1, 1), cwe="cwe-89"))


def test_vulnerable_label_wins_over_overlapping_clean_label():
    labels = labelset([lab("v", (10, 10)), lab("c", (11, 11), "not_vulnerable")])
    m = evaluate_v2([hit(10)], labels)
    assert m.tp == 1 and m.fp_locations == 0


def test_unscanned_source_not_counted_as_misses():
    labels = labelset([lab("v", (10, 10))])
    m = evaluate_v2([], labels, scanned_sources=set())
    assert m.fn == 0 and m.tpr.value is None


# ---------------------------------------------------------------- breakdowns
def test_breakdowns_and_too_few_flag():
    labels = LabelSet(files={
        "s/a.py": ("full", [lab("p1", (1, 1), file="s/a.py"), lab("p2", (5, 5), "not_vulnerable", file="s/a.py")]),
        "s/b.js": ("full", [lab("j1", (1, 1), file="s/b.js", cwe="CWE-79")]),
    }, workflows={"single-labeller"}, authored_scanner={True})
    m = evaluate_v2([hit(1, file="s/a.py"), hit(1, file="s/b.js", cwe=("CWE-79",))], labels)
    assert set(m.by_language) == {"python", "javascript"}
    assert m.by_language["python"].tp == 1 and m.by_language["python"].tn == 1
    assert m.by_cwe["CWE-79"].tp == 1
    assert all(b.too_few for b in m.by_language.values())
    assert language_of("x/y.tsx") == "typescript" and language_of("README") == "other"


# ---------------------------------------------------------------- Wilson
def test_wilson_known_values():
    lo, hi = wilson(5, 10)
    assert lo == pytest.approx(0.2366, abs=1e-3) and hi == pytest.approx(0.7634, abs=1e-3)
    assert wilson(0, 0) == (0.0, 1.0)
    lo, hi = wilson(10, 10)
    assert hi == 1.0 and lo == pytest.approx(0.7225, abs=1e-3)


# ---------------------------------------------------------------- paired bootstrap
def _outcomes(flags_pos, flags_neg, prefix=""):
    out = [Outcome(f"p{i}", "s", "python", "CWE-89", "injection", True, f) for i, f in enumerate(flags_pos)]
    out += [Outcome(f"n{i}", "s", "python", "CWE-89", "injection", False, f) for i, f in enumerate(flags_neg)]
    return out


def test_bootstrap_detects_clear_improvement():
    old = _outcomes([i % 2 == 0 for i in range(60)], [i % 2 == 0 for i in range(60)])    # TPR .5, FPR .5
    new = _outcomes([True] * 60, [i % 10 == 0 for i in range(60)])                       # TPR 1, FPR .1
    d = paired_bootstrap(old, new, resamples=2000, seed=1)
    assert d["owasp_score"].significant and d["owasp_score"].low > 0
    assert d["tpr"].difference == pytest.approx(0.5) and d["fpr"].high < 0


def test_bootstrap_no_change_is_not_significant_and_deterministic():
    same = _outcomes([i % 2 == 0 for i in range(40)], [i % 3 == 0 for i in range(40)])
    a = paired_bootstrap(same, same, resamples=500, seed=7)
    b = paired_bootstrap(same, same, resamples=500, seed=7)
    assert a["owasp_score"].difference == 0.0 and not a["owasp_score"].significant
    assert a == b


def test_bootstrap_small_noisy_change_not_significant():
    old = _outcomes([True, False, True, False], [False, True, False, False])
    new = _outcomes([True, True, True, False], [False, True, False, False])
    assert not paired_bootstrap(old, new, resamples=1000, seed=3)["owasp_score"].significant


def test_bootstrap_requires_common_locations():
    with pytest.raises(ValueError):
        paired_bootstrap(_outcomes([True], []), [Outcome("zzz", "s", "python", "c", "c", True, True)])


def test_outcomes_roundtrip_through_json():
    labels = labelset([lab("v", (10, 10)), lab("c", (30, 30), "not_vulnerable")])
    m = evaluate_v2([hit(10)], labels)
    back = outcomes_from_dict(json.loads(json.dumps(m.to_dict()))["outcomes"])
    assert back == m.outcomes


# ---------------------------------------------------------------- loading and disclosures
def _write(tmp: Path, name: str, **over) -> Path:
    data = {
        "source": "dvna", "commit": "abc", "labeller": "tarun", "workflow": "single-labeller",
        "labeller_authored_scanner": True,
        "files": [{"path": "core/x.js", "scope": "full", "labels": [
            {"id": f"{name}-1", "lines": [3, 4], "cwe": "CWE-89", "category": "injection",
             "verdict": "vulnerable", "confidence": "certain"}]}],
    }
    data.update(over)
    p = tmp / f"{name}.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def test_load_labels_and_disclosures(tmp_path):
    ls = load_labels([_write(tmp_path, "a", unresolved_disputes=2)])
    assert ls.sources == ["dvna"] and "dvna/core/x.js" in ls.files
    d = ls.disclosures()
    assert "single-labeller: labels not independently verified" in d
    assert "labeller also authored the scanner" in d
    assert any("2 unresolved" in x for x in d)


def test_two_reviewer_independent_has_no_single_labeller_disclosure(tmp_path):
    ls = load_labels([_write(tmp_path, "a", workflow="two-reviewer", labeller_authored_scanner=False)])
    assert ls.disclosures() == []


def test_missing_authorship_is_disclosed(tmp_path):
    p = _write(tmp_path, "a", workflow="two-reviewer")
    data = json.loads(p.read_text())
    del data["labeller_authored_scanner"]
    p.write_text(json.dumps(data))
    assert "labeller authorship of the scanner not recorded" in load_labels([p]).disclosures()


def test_ai_draft_labels_excluded(tmp_path):
    ls = load_labels([_write(tmp_path, "a", labeller="ai-draft")])
    assert ls.labels == [] and ls.excluded_ai_draft == 1
    assert any("AI-drafted" in x for x in ls.disclosures())


def test_loader_rejects_bad_verdict_and_duplicate_ids(tmp_path):
    bad = _write(tmp_path, "a")
    data = json.loads(bad.read_text())
    data["files"][0]["labels"][0]["verdict"] = "true_positive"
    bad.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        load_labels([bad])
    one, two = _write(tmp_path, "x"), _write(tmp_path, "y")
    d2 = json.loads(two.read_text())
    d2["files"][0]["labels"][0]["id"] = "x-1"
    two.write_text(json.dumps(d2))
    with pytest.raises(ValueError):
        load_labels([one, two])


def test_load_labels_from_directory(tmp_path):
    _write(tmp_path, "a")
    _write(tmp_path, "b", source="other")
    assert len(load_labels([tmp_path]).labels) == 2


def test_markdown_report_leads_with_disclosures_and_shows_rates_separately():
    labels = labelset([lab("v", (10, 10)), lab("c", (30, 30), "not_vulnerable")])
    md = render_markdown(evaluate_v2([hit(10), hit(30)], labels), title="T")
    assert md.index("single-labeller: labels not independently verified") < md.index("## Headline")
    for needle in ("TPR (recall)", "FPR (clean locations flagged)", "Precision", "TPR - FPR", "By language", "By CWE"):
        assert needle in md
