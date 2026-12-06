"""Benchmark v2 tooling: manifest validation, review pool blinding, scoring and comparison output."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanner.evaluation.v2 import Hit
from scanner.evaluation.v2_tools import (
    Source,
    _validate,
    build_pool,
    fetch_source,
    load_manifest,
    score_run,
)

SHA = "a" * 40


# ---------------------------------------------------------------- manifest
def _manifest(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "MANIFEST.toml"
    p.write_text(body, encoding="utf-8")
    return p


GOOD = f'''
[[sources]]
id = "dvna"
url = "https://github.com/appsecco/dvna"
commit = "{SHA}"
license = "MIT"
split = "dev"
'''


def test_manifest_loads(tmp_path):
    (s,) = load_manifest(_manifest(tmp_path, GOOD))
    assert s.id == "dvna" and s.split == "dev" and not s.redistributable


@pytest.mark.parametrize("field,value", [
    ("id", "Bad Id"), ("url", "http://example.com/x"), ("url", "git@github.com:a/b.git"),
    ("commit", "main"), ("commit", "abc123"), ("license", ""), ("split", "test"),
])
def test_manifest_rejects_bad_entries(tmp_path, field, value):
    base = dict(id="dvna", url="https://github.com/a/b", commit=SHA, license="MIT", split="dev")
    base[field] = value
    with pytest.raises(ValueError):
        _validate(Source(**base))


def test_manifest_rejects_duplicate_ids(tmp_path):
    with pytest.raises(ValueError):
        load_manifest(_manifest(tmp_path, GOOD + GOOD))


def test_empty_manifest_is_fine(tmp_path):
    assert load_manifest(_manifest(tmp_path, "# nothing yet\n")) == []


def test_fetch_refuses_unpinned_source(tmp_path):
    with pytest.raises(ValueError):
        fetch_source(Source("x", "https://github.com/a/b", "main", "MIT", "dev"), tmp_path)


# ---------------------------------------------------------------- review pool
def _tree(tmp_path: Path) -> Path:
    cache = tmp_path / "cache"
    for name, n in (("app.py", 120), ("db.py", 80), ("tiny.py", 5)):
        d = cache / "src"
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_text("\n".join(f"x{i} = {i}" for i in range(n)), encoding="utf-8")
    return cache


def test_pool_has_no_origin_and_equal_sized_windows(tmp_path):
    cache = _tree(tmp_path)
    flagged = [Hit("src/app.py", 50, 52)]
    pool, origin = build_pool(cache, ["src"], flagged, unflagged_per_source=6, window=15, seed=1)
    assert len(pool) == 7
    for loc in pool:
        assert "origin" not in loc and "flagged" not in json.dumps(loc) and "sampled" not in json.dumps(loc)
        assert loc["line_end"] - loc["line_start"] + 1 == 15
    assert sorted(origin.values()).count("flagged") == 1 and sorted(origin.values()).count("sampled") == 6
    assert set(origin) == {loc["id"] for loc in pool}


def test_pool_samples_do_not_overlap_flagged_or_each_other(tmp_path):
    cache = _tree(tmp_path)
    pool, _ = build_pool(cache, ["src"], [Hit("src/app.py", 50, 50)], unflagged_per_source=8, window=15, seed=2)
    by_file: dict[str, list[tuple[int, int]]] = {}
    for loc in pool:
        by_file.setdefault(loc["file"], []).append((loc["line_start"], loc["line_end"]))
    for spans in by_file.values():
        for i, a in enumerate(spans):
            for b in spans[i + 1:]:
                assert not (a[0] <= b[1] and b[0] <= a[1])


def test_pool_is_reproducible_in_content_and_order_is_not_by_origin(tmp_path):
    cache = _tree(tmp_path)
    a, oa = build_pool(cache, ["src"], [Hit("src/app.py", 50, 50)], unflagged_per_source=6, seed=5)
    b, ob = build_pool(cache, ["src"], [Hit("src/app.py", 50, 50)], unflagged_per_source=6, seed=5)
    key = lambda p: sorted((x["file"], x["line_start"]) for x in p)   # noqa: E731 (ids are random)
    assert key(a) == key(b)
    firsts = {oa[a[0]["id"]]}
    for seed in range(20):
        p, o = build_pool(cache, ["src"], [Hit("src/app.py", 50, 50)], unflagged_per_source=6, seed=seed)
        firsts.add(o[p[0]["id"]])
    assert len(firsts) > 1   # the flagged location is not always first


def test_pool_includes_independent_locations(tmp_path):
    cache = _tree(tmp_path)
    extra = [{"source": "src", "file": "db.py", "line_start": 3, "line_end": 20}]
    pool, origin = build_pool(cache, ["src"], [], extra=extra, unflagged_per_source=0)
    assert [origin[p["id"]] for p in pool] == ["independent"]


# ---------------------------------------------------------------- scoring output
def _labels(tmp_path: Path) -> Path:
    d = tmp_path / "labels"
    d.mkdir()
    (d / "s.json").write_text(json.dumps({
        "source": "s", "commit": SHA, "labeller": "me", "workflow": "single-labeller",
        "labeller_authored_scanner": True,
        "files": [{"path": "a.py", "scope": "full", "labels": [
            {"id": "v1", "lines": [10, 10], "cwe": "CWE-89", "category": "injection", "verdict": "vulnerable"},
            {"id": "v2", "lines": [20, 20], "cwe": "CWE-89", "category": "injection", "verdict": "vulnerable"},
            {"id": "c1", "lines": [30, 30], "cwe": "CWE-89", "category": "injection", "verdict": "not_vulnerable"},
            {"id": "c2", "lines": [40, 40], "cwe": "CWE-89", "category": "injection", "verdict": "not_vulnerable"},
        ]}]}), encoding="utf-8")
    return d


def test_score_run_writes_reports_and_compares(tmp_path):
    labels = _labels(tmp_path)
    old_hits = [Hit("s/a.py", 10, 10, cwe=("CWE-89",), category="injection"),
                Hit("s/a.py", 30, 30, cwe=("CWE-89",), category="injection")]
    new_hits = [Hit("s/a.py", 10, 10, cwe=("CWE-89",), category="injection"),
                Hit("s/a.py", 20, 20, cwe=("CWE-89",), category="injection")]
    first = tmp_path / "old.json"
    score_run(old_hits, [labels], out_json=first, scanned_sources={"s"}, meta={"run": "old"})
    md = tmp_path / "new.md"
    m = score_run(new_hits, [labels], out_json=tmp_path / "new.json", out_md=md, compare_to=first,
                  scanned_sources={"s"}, resamples=300)
    assert (m.tp, m.fn, m.fp_locations, m.tn) == (2, 0, 0, 2)
    text = md.read_text(encoding="utf-8")
    assert "single-labeller: labels not independently verified" in text
    assert "labeller also authored the scanner" in text
    assert "Change since the previous run" in text
    saved = json.loads((tmp_path / "new.json").read_text(encoding="utf-8"))
    assert saved["metrics"]["tpr"]["num"] == 2


# ---------------------------------------------------------------- blinding of file type and size
def _mixed_tree(tmp_path: Path) -> Path:
    cache = tmp_path / "mixed"
    d = cache / "src"
    (d / "docs").mkdir(parents=True)
    for i in range(6):
        (d / f"mod{i}.py").write_text("\n".join(f"v{i}_{n} = {n}" for n in range(600)), encoding="utf-8")
        (d / "docs" / f"note{i}.md").write_text("\n".join(f"line {n}" for n in range(400)), encoding="utf-8")
    (d / "id.key").write_text("secret\n", encoding="utf-8")
    (d / "id2.key").write_text("secret2\n", encoding="utf-8")
    (d / "Dockerfile").write_text("\n".join(f"RUN step{n}" for n in range(30)), encoding="utf-8")
    return cache


def test_sampled_windows_mirror_flagged_file_types_and_sizes(tmp_path):
    cache = _mixed_tree(tmp_path)
    flagged = [Hit("src/id.key", 1, 1), Hit("src/docs/note0.md", 5, 5), Hit("src/Dockerfile", 10, 10)]
    pool, origin = build_pool(cache, ["src"], flagged, unflagged_per_source=25, window=15, seed=3)
    exts = lambda ids: {Path(p["file"]).suffix for p in pool if origin[p["id"]] in ids}   # noqa: E731
    assert exts({"flagged"}) == {".key", ".md", ""}
    assert exts({"sampled"}) <= exts({"flagged"})           # nothing a flagged window could not have
    assert ".py" not in exts({"sampled"})
    # a flagged .key file has one line, so sampled windows copy that size and can only come from .key files
    for p in pool:
        if origin[p["id"]] == "sampled" and p["file"].endswith(".key"):
            assert p["line_end"] - p["line_start"] + 1 == 1


def test_flagged_in_a_short_file_gets_the_whole_file_not_a_fixed_window(tmp_path):
    cache = _mixed_tree(tmp_path)
    pool, origin = build_pool(cache, ["src"], [Hit("src/id.key", 1, 1)], unflagged_per_source=0, window=15)
    assert [(p["line_start"], p["line_end"]) for p in pool] == [(1, 1)]


def test_extension_mix_of_sampled_follows_flagged_mix(tmp_path):
    cache = _mixed_tree(tmp_path)
    flagged = [Hit(f"src/mod{i}.py", 20, 20) for i in range(5)] + [Hit("src/docs/note0.md", 5, 5)]
    pool, origin = build_pool(cache, ["src"], flagged, unflagged_per_source=60, window=15, seed=7)
    sampled = [p for p in pool if origin[p["id"]] == "sampled"]
    py = sum(p["file"].endswith(".py") for p in sampled)
    assert sampled and 0.55 < py / len(sampled) < 0.95      # about 5/6, with room for chance


def test_cap_limits_a_source_without_touching_independent_locations(tmp_path):
    cache = _mixed_tree(tmp_path)
    flagged = [Hit(f"src/mod{i}.py", 20, 20) for i in range(5)]
    extra = [{"source": "src", "file": "mod0.py", "line_start": 50, "line_end": 59}]
    pool, origin = build_pool(cache, ["src"], flagged, extra=extra, unflagged_per_source=10, window=10,
                              seed=2, caps={"src": 6})
    assert len([p for p in pool if origin[p["id"]] != "independent"]) == 6
    assert [origin[p["id"]] for p in pool].count("independent") == 1
    assert set(origin) == {p["id"] for p in pool}


def test_cap_argument_parsing():
    from scanner.evaluation.v2_tools import _parse_caps

    assert _parse_caps(["pygoat=60", "dvna=5"]) == {"pygoat": 60, "dvna": 5}
    for bad in ("pygoat", "pygoat=x", "pygoat=0"):
        with pytest.raises(SystemExit):
            _parse_caps([bad])


# ---------------------------------------------------------------- path-filtered fetch
def _origin_repo(tmp_path: Path) -> tuple[Path, str]:
    import subprocess

    repo = tmp_path / "origin"
    for rel, text in {"app/views.py": "v\n", "app/models.py": "m\n", "docs/big.md": "x\n" * 50,
                      "other/lib.py": "o\n", "README.md": "r\n"}.items():
        f = repo / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    run = lambda *a: subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True)   # noqa: E731
    run("init", "-q")
    run("config", "user.email", "t@example.com")
    run("config", "user.name", "t")
    run("config", "uploadpack.allowFilter", "true")
    run("config", "uploadpack.allowAnySHA1InWant", "true")
    run("add", ".")
    run("commit", "-q", "-m", "x")
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True,
                         encoding="utf-8", errors="replace").stdout.strip()
    return repo, sha


def test_fetch_with_files_checks_out_only_their_directories(tmp_path):
    from scanner.evaluation.v2_tools import _fetch_into

    repo, sha = _origin_repo(tmp_path)
    dest = tmp_path / "work"
    _fetch_into(dest, repo.as_uri(), sha, ["app/views.py"])
    present = {p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file() and ".git" not in p.parts}
    assert {"app/views.py", "app/models.py"} <= present          # the file and its neighbour
    assert "other/lib.py" not in present and "docs/big.md" not in present


def test_fetch_without_files_checks_out_everything(tmp_path):
    from scanner.evaluation.v2_tools import _fetch_into

    repo, sha = _origin_repo(tmp_path)
    dest = tmp_path / "full"
    _fetch_into(dest, repo.as_uri(), sha, [])
    assert (dest / "other" / "lib.py").exists() and (dest / "docs" / "big.md").exists()


def test_full_fetch_ignores_listed_files_and_only_picks_named_sources(tmp_path, monkeypatch):
    # cross-file taint step 0: whole repos for chosen pairs; the listed files still drive scoring
    from scanner.evaluation import v2_tools

    calls = []
    monkeypatch.setattr(v2_tools, "_fetch_into", lambda dest, url, commit, files: calls.append((dest.name, tuple(files))))
    body = "".join(
        f'[[sources]]\nid = "{i}"\nurl = "https://github.com/a/{i}"\ncommit = "{SHA}"\nlicense = "MIT"\n'
        f'split = "dev"\nfiles = ["app/views.py"]\n\n' for i in ("a-vuln", "b-vuln"))
    manifest = _manifest(tmp_path, body)
    cache = tmp_path / "cache"
    assert v2_tools.main_fetch(["--manifest", str(manifest), "--cache", str(cache), "--full", "--only", "a-vuln"]) == 0
    assert calls == [("a-vuln", ())]                     # only the named source, and not sparse
    calls.clear()
    v2_tools.main_fetch(["--manifest", str(manifest), "--cache", str(cache), "--only", "b-vuln"])
    assert calls == [("b-vuln", ("app/views.py",))]      # without --full the listed folders stay sparse
    with pytest.raises(SystemExit):
        v2_tools.main_fetch(["--manifest", str(manifest), "--cache", str(cache), "--only", "nope"])


def test_manifest_files_are_parsed_and_validated(tmp_path):
    body = GOOD + 'files = ["src/a.py", "src/sub/b.py"]\n'
    (s,) = load_manifest(_manifest(tmp_path, body))
    assert s.files == ("src/a.py", "src/sub/b.py")
    for bad in ('"../etc/passwd"', '"/abs/x.py"', '"-rf"', '"a//b.py"', '"a/.git/config"', '"dir/"', '"a b.py"'):
        with pytest.raises(ValueError, match="bad path"):
            load_manifest(_manifest(tmp_path, GOOD + f"files = [{bad}]\n"))


def test_checkout_dirs():
    from scanner.evaluation.v2_tools import _checkout_dirs

    assert _checkout_dirs(["a/b/c.py", "a/b/d.py", "x.py", "z/y.go"]) == ["a/b", "z"]


# ---------------------------------------------------------------- vulnerable side of fix pairs
def _pair_cache(tmp_path: Path) -> tuple[Path, list[Source]]:
    cache = tmp_path / "pc"
    old = [f"line{i} = {i}" for i in range(1, 101)]
    old[49] = 'cur.execute("SELECT * FROM t WHERE n=" + name)'
    new = list(old)
    new[49] = 'cur.execute("SELECT * FROM t WHERE n=?", (name,))'
    new.insert(10, "# a harmless comment added far from the fix")
    for sid, lines in (("acme-1-vuln", old), ("acme-1-fix", new)):
        d = cache / sid / "pkg"
        d.mkdir(parents=True)
        (d / "db.py").write_text("\n".join(lines), encoding="utf-8")
    mk = lambda sid: Source(sid, "https://github.com/a/b", SHA, "MIT", "dev", True, ("pkg/db.py",))   # noqa: E731
    return cache, [mk("acme-1-vuln"), mk("acme-1-fix")]


def test_fix_regions_point_at_what_the_fix_changed(tmp_path):
    from scanner.evaluation.v2_tools import fix_regions

    cache, _ = _pair_cache(tmp_path)
    regions = fix_regions(cache / "acme-1-vuln/pkg/db.py", cache / "acme-1-fix/pkg/db.py", window=15, max_windows=2)
    assert len(regions) == 2
    assert any(r["vuln"][0] <= 50 <= r["vuln"][1] for r in regions)          # the changed query line
    assert all(r["vuln"][1] - r["vuln"][0] + 1 == 15 for r in regions)


def test_pair_pool_has_only_the_vulnerable_side(tmp_path):
    from scanner.evaluation.v2_tools import pair_locations

    cache, sources = _pair_cache(tmp_path)
    extra, meta = pair_locations(cache, sources)
    assert extra and all(e["source"] == "acme-1-vuln" for e in extra)
    assert all(m["fixed_source"] == "acme-1-fix" and m["fixed"] for m in meta)
    pool, origin = build_pool(cache, ["acme-1-vuln"], [], extra=extra, unflagged_per_source=2, window=15, seed=1)
    assert pool and {loc["source"] for loc in pool} == {"acme-1-vuln"}
    assert "acme-1-fix" not in json.dumps(pool)                            # nothing from the fixed side
    assert {"independent", "sampled"} >= set(origin.values())
    assert not any("origin" in loc or "advisory" in loc for loc in pool)


def test_unpaired_sources_are_skipped(tmp_path):
    from scanner.evaluation.v2_tools import pair_locations

    cache, sources = _pair_cache(tmp_path)
    assert pair_locations(cache, sources[:1]) == ([], [])                   # a vuln source with no fix partner
