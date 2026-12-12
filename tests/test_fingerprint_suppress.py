"""Findings carry a fingerprint, and [[suppress]] in .aegisscan.toml hides one by it (a reason is required)."""
from datetime import date
from pathlib import Path

import main
from scanner.config import Suppression, load_config, review_suppressions

CODE = "import subprocess\nsubprocess.call(user_input, shell=True)\n"   # Bandit B602


def _scan(root: Path):
    result, _files, _groups = main.run(root, static_only=True, privacy="strict", record_history=False)
    return result


def test_suppress_entries_need_a_hex_fingerprint_and_a_reason(tmp_path: Path) -> None:
    (tmp_path / ".aegisscan.toml").write_text(
        '[[suppress]]\nfingerprint = "3F9A1C07D2B84E55"\nreason = "  reviewed   by us "\n'
        '[[suppress]]\nfingerprint = "3f9a1c07d2b84e56"\n'                       # no reason
        '[[suppress]]\nfingerprint = "not-a-fingerprint"\nreason = "x"\n',       # bad id
        encoding="utf-8")
    assert load_config(tmp_path).suppressions == (Suppression("3f9a1c07d2b84e55", "reviewed by us"),)


def test_findings_have_a_fingerprint_and_suppress_hides_exactly_that_one(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(CODE, encoding="utf-8")
    first = _scan(tmp_path)
    assert first.findings and all(f.fingerprint and len(f.fingerprint) == 16 for f in first.findings)
    target = first.findings[0]
    (tmp_path / ".aegisscan.toml").write_text(
        f'[[suppress]]\nfingerprint = "{target.fingerprint}"\nreason = "test"\n', encoding="utf-8")
    second = _scan(tmp_path)
    assert target.fingerprint not in {f.fingerprint for f in second.findings}
    assert len(second.findings) == len(first.findings) - 1
    assert second.findings_suppressed >= 1


def test_the_fingerprint_is_the_same_on_every_scan(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(CODE, encoding="utf-8")
    assert [f.fingerprint for f in _scan(tmp_path).findings] == [f.fingerprint for f in _scan(tmp_path).findings]


# ---- review_by: a stale or unmatched entry must not hide a finding silently ----

TODAY = date(2026, 12, 12)
FP_A, FP_B = "a" * 16, "b" * 16


def _toml(tmp_path: Path, body: str) -> tuple[Suppression, ...]:
    (tmp_path / ".aegisscan.toml").write_text(body, encoding="utf-8")
    return load_config(tmp_path).suppressions


def test_review_by_parses_from_a_string_or_a_toml_date_and_bad_values_count_as_missing(tmp_path: Path) -> None:
    got = _toml(tmp_path,
                f'[[suppress]]\nfingerprint = "{FP_A}"\nreason = "r"\nreview_by = "2027-03-01"\n'
                f'[[suppress]]\nfingerprint = "{FP_B}"\nreason = "r"\nreview_by = 2027-04-02\n'
                f'[[suppress]]\nfingerprint = "{"c" * 16}"\nreason = "r"\nreview_by = "next spring"\n')
    assert [s.review_by for s in got] == [date(2027, 3, 1), date(2027, 4, 2), None]


def test_an_entry_with_a_future_date_hides_its_finding_without_a_note() -> None:
    entries = (Suppression(FP_A, "r", date(2027, 1, 1)),)
    active, notes = review_suppressions(entries, {FP_A}, TODAY)
    assert active == {FP_A} and notes == []


def test_an_entry_without_a_date_still_hides_but_warns() -> None:
    active, notes = review_suppressions((Suppression(FP_A, "r"),), {FP_A}, TODAY)
    assert active == {FP_A}
    assert len(notes) == 1 and FP_A in notes[0] and "no review_by" in notes[0]


def test_a_review_date_more_than_a_year_away_warns_but_still_hides() -> None:
    active, notes = review_suppressions((Suppression(FP_A, "r", date(2028, 1, 1)),), {FP_A}, TODAY)
    assert active == {FP_A}
    assert len(notes) == 1 and "more than a year" in notes[0]


def test_a_past_review_date_stops_hiding_and_says_so() -> None:
    active, notes = review_suppressions((Suppression(FP_A, "r", date(2026, 12, 11)),), {FP_A}, TODAY)
    assert active == set()
    assert len(notes) == 1 and "expired" in notes[0] and "2026-12-11" in notes[0] and "shown again" in notes[0]


def test_the_review_day_itself_still_hides() -> None:
    active, _ = review_suppressions((Suppression(FP_A, "r", TODAY),), {FP_A}, TODAY)
    assert active == {FP_A}


def test_an_entry_that_matches_no_finding_is_reported() -> None:
    active, notes = review_suppressions((Suppression(FP_A, "r", date(2027, 1, 1)),), {FP_B}, TODAY)
    assert active == set()
    assert len(notes) == 1 and "matches no finding" in notes[0]


def test_a_scan_shows_a_finding_again_once_its_suppression_has_expired(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(CODE, encoding="utf-8")
    first = _scan(tmp_path)
    target = first.findings[0]
    (tmp_path / ".aegisscan.toml").write_text(
        f'[[suppress]]\nfingerprint = "{target.fingerprint}"\nreason = "t"\nreview_by = "2020-01-01"\n'
        f'[[suppress]]\nfingerprint = "{FP_B}"\nreason = "t"\nreview_by = "2999-01-01"\n', encoding="utf-8")
    second = _scan(tmp_path)
    assert target.fingerprint in {f.fingerprint for f in second.findings}
    assert len(second.findings) == len(first.findings)
    text = " ".join(second.suppression_notes)
    assert "expired" in text and "matches no finding" in text
