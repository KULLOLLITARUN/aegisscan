"""Depth ablation script (docs/CROSS_FILE_TAINT_DESIGN.md s. 6.6): hand-written fixture pairs only.

These check that the script scores what the design says. They are not detection results.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanner.evaluation import taint_ablation

SHA = "a" * 40


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


# view -> f1 -> f2, sink in f2: two call hops. The fix replaces the sink line (line 5 of m2.py).
VIEW = "from flask import request\nfrom m1 import f1\n\n\ndef view():\n    f1(request.args['c'])\n"
M1 = "from m2 import f2\n\n\ndef f1(x):\n    f2(x)\n"
M2_VULN = "import os\n\n\ndef f2(x):\n    os.system(x)\n"
M2_FIX = "import os\n\n\ndef f2(x):\n    os.system('ls')\n"


def _source(sid: str, split: str, files: list[str]) -> str:
    listed = ", ".join(f'"{f}"' for f in files)
    return (f'[[sources]]\nid = "{sid}"\nurl = "https://example.invalid/{sid}"\ncommit = "{SHA}"\n'
            f'license = "MIT"\nsplit = "{split}"\nfiles = [{listed}]\n\n')


@pytest.fixture
def bench(tmp_path: Path) -> tuple[Path, Path]:
    cache = tmp_path / "cache"
    manifest = tmp_path / "MANIFEST.toml"
    text = ""
    # p1: the scored dev Python pair.
    for side, m2 in (("vuln", M2_VULN), ("fix", M2_FIX)):
        _write(cache / f"p1-{side}", {"view.py": VIEW, "m1.py": M1, "m2.py": m2})
        text += _source(f"p1-{side}", "dev", ["m2.py"])
    # held: the same code, held-out split: never scored here.
    for side, m2 in (("vuln", M2_VULN), ("fix", M2_FIX)):
        _write(cache / f"held-{side}", {"view.py": VIEW, "m1.py": M1, "m2.py": m2})
        text += _source(f"held-{side}", "heldout", ["m2.py"])
    # js: a dev pair whose first file is not Python: out of scope for the Python tracker.
    for side in ("vuln", "fix"):
        _write(cache / f"js-{side}", {"a.js": "x = 1\n"})
        text += _source(f"js-{side}", "dev", ["a.js"])
    # gone: a dev Python pair that is not checked out at all.
    for side in ("vuln", "fix"):
        text += _source(f"gone-{side}", "dev", ["m2.py"])
    manifest.write_text(text, encoding="utf-8")
    return cache, manifest


def test_depth_decides_whether_the_two_hop_flow_is_a_hit(bench):
    cache, manifest = bench
    out = taint_ablation.run(cache, manifest, [1, 2, 4])
    assert out["depths"][1]["hits"] == []
    assert out["depths"][2]["hits"] == ["p1"]
    assert out["depths"][4]["hits"] == ["p1"]
    p1 = out["depths"][2]["per_pair"]["p1"]
    assert p1["state"] == "scored" and p1["hit"] and p1["silenced"]   # gone in the fixed code
    assert out["depths"][1]["per_pair"]["p1"] == {**p1, "hit": False, "hit_strict": False, "silenced": False,
                                                  "regions_hit": 0, "regions_silenced": 0}


def test_only_dev_python_pairs_are_used(bench):
    cache, manifest = bench
    out = taint_ablation.run(cache, manifest, [4])
    assert sorted(out["pairs"]) == ["gone", "p1"]
    assert "held" not in out["depths"][4]["per_pair"] and "js" not in out["depths"][4]["per_pair"]


def test_a_missing_checkout_is_skipped_not_counted_as_a_miss(bench):
    cache, manifest = bench
    d = taint_ablation.run(cache, manifest, [4])["depths"][4]
    assert "gone" not in d["per_pair"]
    assert any(s["pair"] == "gone-vuln" and "failed" in s["reason"] for s in d["skipped"])


def test_a_tracker_error_marks_the_pair_incomplete(bench, monkeypatch):
    cache, manifest = bench

    def broken(root, max_depth):
        raise RuntimeError("grammar unavailable")

    monkeypatch.setattr(taint_ablation, "analyse_repo", broken)
    d = taint_ablation.run(cache, manifest, [4])["depths"][4]
    assert d["per_pair"]["p1"] == {"state": "tool_incomplete"}
    assert d["hits"] == []


def test_findings_are_recorded_per_side(bench):
    cache, manifest = bench
    d = taint_ablation.run(cache, manifest, [2])["depths"][2]
    (row,) = d["findings"]["p1-vuln"]
    assert (row["file"], row["line_start"], row["cwe"], row["hops"]) == ("m2.py", 5, ["CWE-78"], 2)
    assert row["source"] == "view.py:6"
    assert d["findings"]["p1-fix"] == []
    assert d["findings_vuln_side"] == 1


def test_output_is_deterministic(bench):
    cache, manifest = bench

    def strip(out: dict) -> dict:
        for d in out["depths"].values():
            d.pop("seconds")
        return out

    assert strip(taint_ablation.run(cache, manifest, [1, 4])) == strip(taint_ablation.run(cache, manifest, [1, 4]))


def test_main_takes_labelled_caches_and_publishes_every_depth(bench, tmp_path, capsys):
    cache, manifest = bench
    md, js = tmp_path / "ablation.md", tmp_path / "ablation.json"
    rc = taint_ablation.main(["--manifest", str(manifest), "--cache", f"sparse={cache}", "--cache", f"full={cache}",
                              "--depths", "1", "2", "--out", str(md), "--out-json", str(js)])
    assert rc == 0
    table = md.read_text(encoding="utf-8")
    for label in ("sparse", "full"):
        assert f"| {label} | 1 | 1 | 0 (-) |" in table
        assert f"| {label} | 2 | 1 | 1 (p1) |" in table
    data = json.loads(js.read_text(encoding="utf-8"))
    assert set(data) == {"sparse", "full"} and set(data["sparse"]["depths"]) == {"1", "2"}


def test_main_rejects_a_cache_without_a_label(bench, tmp_path):
    cache, manifest = bench
    with pytest.raises(SystemExit):
        taint_ablation.main(["--manifest", str(manifest), "--cache", str(cache), "--out", str(tmp_path / "x.md")])
