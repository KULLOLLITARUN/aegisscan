"""
Dataset tooling for benchmark v2: fetch pinned sources, build the blinded review pool, score a run.

The three ``benchmarks/v2/tools/*.py`` scripts are thin wrappers around the functions here, so the
logic can be tested. Nothing here executes code from a fetched source; sources are only read.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import secrets
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scanner.evaluation.v2 import (
    Hit,
    V2Metrics,
    evaluate_v2,
    language_of,
    load_labels,
    outcomes_from_dict,
    paired_bootstrap,
    render_markdown,
)

V2_DIR = Path(__file__).resolve().parents[2] / "benchmarks" / "v2"
_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_TEXT: dict[str, Any] = {"text": True, "encoding": "utf-8", "errors": "replace"}   # every text-mode subprocess names its encoding
_PATH = re.compile(r"^[A-Za-z0-9_.@+/-]+$")
_CWE_ID = re.compile(r"CWE-[1-9]\d*")
_SPLITS = ("dev", "heldout")
_CODE_EXTS = frozenset({".py", ".js", ".jsx", ".mjs", ".ts", ".tsx", ".java", ".go", ".php", ".cs"})
_SKIP_DIRS = frozenset({".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "venv"})


# --------------------------------------------------------------------------- manifest
@dataclass(frozen=True)
class Source:
    id: str
    url: str
    commit: str
    license: str
    split: str
    redistributable: bool = False
    files: tuple[str, ...] = ()       # when set, only the directories of these files are checked out
    cwes: tuple[str, ...] = ()        # a vulnerable pair side: the advisory's CWE ids (from the GitHub advisory)


def load_manifest(path: Path) -> list[Source]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    out: list[Source] = []
    for raw in data.get("sources", []):
        src = Source(
            id=str(raw.get("id", "")), url=str(raw.get("url", "")), commit=str(raw.get("commit", "")),
            license=str(raw.get("license", "")).strip(), split=str(raw.get("split", "")),
            redistributable=bool(raw.get("redistributable", False)),
            files=tuple(str(f) for f in raw.get("files", [])),
            cwes=tuple(str(c) for c in raw.get("cwes", [])),
        )
        _validate(src)
        out.append(src)
    ids = [s.id for s in out]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate source ids in MANIFEST.toml")
    return out


def _validate(s: Source) -> None:
    if not _ID.match(s.id):
        raise ValueError(f"bad source id {s.id!r}: use lowercase letters, digits, - and _")
    if not s.url.startswith("https://"):
        raise ValueError(f"{s.id}: url must be https://")
    if not _SHA.match(s.commit):
        raise ValueError(f"{s.id}: commit must be a full 40-character sha, not a branch or tag")
    if not s.license:
        raise ValueError(f"{s.id}: licence is required (record it even if the code is not redistributed)")
    if s.split not in _SPLITS:
        raise ValueError(f"{s.id}: split must be one of {_SPLITS}")
    for f in s.files:
        _validate_path(s.id, f)
    for c in s.cwes:
        if not _CWE_ID.fullmatch(c):
            raise ValueError(f"{s.id}: bad CWE id {c!r} in cwes (use the form CWE-79)")


def _validate_path(source_id: str, f: str) -> None:
    """A manifest path goes to ``git sparse-checkout``: keep it a plain relative path."""
    parts = f.split("/")
    if (not _PATH.match(f) or f.startswith(("/", "-")) or f.endswith("/") or ".." in parts or "" in parts
            or any(p.startswith(".git") for p in parts)):
        raise ValueError(f"{source_id}: bad path {f!r} in files (use plain relative paths with /)")


# --------------------------------------------------------------------------- fetch
def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, timeout=600, **_TEXT)


def _checkout_dirs(files: Sequence[str]) -> list[str]:
    """Directories to check out for a source: the folder of each listed file, so neighbours come too."""
    return sorted({str(Path(f).parent.as_posix()) for f in files if Path(f).parent.as_posix() != "."})


def _fetch_into(dest: Path, url: str, commit: str, files: Sequence[str]) -> None:
    """Fetch one commit into *dest*. With *files*, fetch no file contents up front and check out only
    their directories (git partial clone plus cone sparse-checkout); otherwise a depth-1 full checkout."""
    dest.mkdir(parents=True, exist_ok=True)
    _git(dest, "init", "-q")
    _git(dest, "remote", "add", "origin", url)
    if files:
        try:
            _git(dest, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit)
        except subprocess.CalledProcessError:   # a server that refuses filters: fetch everything, still check out less
            _git(dest, "fetch", "-q", "--depth", "1", "origin", commit)
        _git(dest, "sparse-checkout", "set", "--cone", "--", *_checkout_dirs(files))
    else:
        _git(dest, "fetch", "-q", "--depth", "1", "origin", commit)
    _git(dest, "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD")


def fetch_source(src: Source, cache: Path, *, full: bool = False) -> Path:
    """Fetch exactly ``src.commit`` into ``cache/<id>``. Idempotent. Never runs repository code.

    ``full`` checks out the whole repository even when the source lists files (the listed files still
    drive scoring). Keep full checkouts in their own cache: a sparse one at the same commit is reused."""
    _validate(src)
    dest = cache / src.id
    if dest.exists() and (dest / ".git").exists():
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=dest, capture_output=True, **_TEXT).stdout.strip()
        if head == src.commit:
            return dest
        shutil.rmtree(dest)
    _fetch_into(dest, src.url, src.commit, () if full else src.files)
    return dest


def main_fetch(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Fetch the pinned benchmark sources into the local cache.")
    p.add_argument("--manifest", type=Path, default=V2_DIR / "MANIFEST.toml")
    p.add_argument("--cache", type=Path, default=V2_DIR / ".cache")
    p.add_argument("--split", choices=_SPLITS, help="Only this split")
    p.add_argument("--only", nargs="+", metavar="ID", help="Only these source ids")
    p.add_argument("--full", action="store_true",
                   help="Check out whole repositories, not only the listed files' folders (use a separate cache)")
    a = p.parse_args(argv)
    sources = [s for s in load_manifest(a.manifest) if not a.split or s.split == a.split]
    if a.only:
        unknown = sorted(set(a.only) - {s.id for s in sources})
        if unknown:
            p.error(f"unknown source id(s): {', '.join(unknown)}")
        sources = [s for s in sources if s.id in set(a.only)]
    if not sources:
        print("No sources in the manifest yet; add [[sources]] entries to MANIFEST.toml.")
        return 0
    for s in sources:
        print(f"fetching {s.id} @ {s.commit[:10]} ({s.license}){' in full' if a.full else ''}")
        fetch_source(s, a.cache, full=a.full)
    return 0


# --------------------------------------------------------------------------- review pool
def _code_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix.lower() in _CODE_EXTS and not (set(p.relative_to(root).parts) & _SKIP_DIRS):
            out.append(p)
    return out


def _text_files(root: Path) -> list[Path]:
    """Every file worth reading as text (not only code), so a sampled window can match a flagged
    window's file type. Binary-looking and very large files are left out."""
    out: list[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or set(p.relative_to(root).parts) & _SKIP_DIRS:
            continue
        try:
            if p.stat().st_size > 512_000 or b"\x00" in p.read_bytes()[:2048]:
                continue
        except OSError:
            continue
        out.append(p)
    return out


def _line_count(p: Path) -> int:
    try:
        return len(p.read_text(encoding="utf-8", errors="ignore").splitlines())
    except OSError:
        return 0


def _window(centre_start: int, centre_end: int, size: int, total: int) -> tuple[int, int]:
    """A window of *size* lines around the given range, clamped to the file."""
    mid = (centre_start + centre_end) // 2
    start = max(1, mid - size // 2)
    end = min(total, start + size - 1)
    start = max(1, end - size + 1)
    return start, end


def _overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] <= b[1] and b[0] <= a[1]


def build_pool(
    cache: Path,
    sources: Iterable[str],
    flagged: Iterable[Hit],
    *,
    extra: Iterable[dict] = (),
    unflagged_per_source: int = 20,
    window: int = 15,
    seed: int = 0,
    caps: dict[str, int] | None = None,
) -> tuple[list[dict], dict[str, str]]:
    """Mixed, shuffled pool of locations to review, plus the separate id -> origin map.

    The pool never carries origin; ``origin`` is returned separately for the evaluator only.
    Origins: ``flagged`` (a scanner finding), ``sampled`` (a random unflagged window), and
    ``independent`` (supplied in *extra*, e.g. code known to be vulnerable from an advisory).

    Blinding: neither file type nor window size may predict origin. Each sampled window copies the
    file extension and size of a randomly chosen flagged window (from the same source when it has
    one), and is cut from a random file of that extension. Flagged windows are ``window`` lines, or
    the whole file when it is shorter, and sampled ones mirror that.

    ``caps`` limits a source to N flagged-plus-sampled locations, dropped at random after both are
    built so the flagged share is not skewed. Independent locations are never dropped.
    """
    rng = random.Random(seed)
    sources = list(sources)
    pool: list[dict] = []
    origin: dict[str, str] = {}
    taken: dict[str, list[tuple[int, int]]] = {}
    sizes: dict[str, int] = {}

    def add(source: str, rel: str, start: int, end: int, how: str) -> None:
        loc_id = secrets.token_hex(6)
        pool.append({"id": loc_id, "source": source, "file": rel, "line_start": start, "line_end": end,
                     "language": language_of(rel)})
        origin[loc_id] = how
        taken.setdefault(f"{source}/{rel}", []).append((start, end))

    def total(source: str, rel: str) -> int:
        key = f"{source}/{rel}"
        if key not in sizes:
            sizes[key] = _line_count(cache / source / rel)
        return sizes[key]

    for h in sorted(set(flagged), key=lambda x: (x.file, x.line_start)):
        source, _, rel = h.file.partition("/")
        if source not in sources or not rel or not total(source, rel):
            continue
        win = _window(h.line_start, h.line_end, window, total(source, rel))
        if any(_overlap(win, t) for t in taken.get(h.file, [])):
            continue
        add(source, rel, win[0], win[1], "flagged")

    for e in extra:
        add(e["source"], e["file"], int(e["line_start"]), int(e["line_end"]), "independent")

    templates: dict[str, list[tuple[str, int]]] = {}      # source -> [(extension, window length)]
    for loc in pool:
        if origin[loc["id"]] == "flagged":
            templates.setdefault(loc["source"], []).append(
                (Path(loc["file"]).suffix.lower(), loc["line_end"] - loc["line_start"] + 1))
    everything = [t for ts in templates.values() for t in ts]

    for source in sources:
        root = cache / source
        by_ext: dict[str, list[tuple[Path, int]]] = {}
        for path in _text_files(root):
            by_ext.setdefault(path.suffix.lower(), []).append((path, _line_count(path)))
        code = [(p, n) for ext, fs in by_ext.items() if ext in _CODE_EXTS for p, n in fs if n >= window]
        pick_from = templates.get(source) or everything or [("", window)]
        want, tries = unflagged_per_source, 0
        while want > 0 and tries < unflagged_per_source * 60:
            tries += 1
            ext, length = rng.choice(pick_from)
            files = [(p, n) for p, n in by_ext.get(ext, []) if n >= length]
            if not files:
                if not code:
                    break
                files, length = code, window
            path, n = rng.choice(files)
            start = rng.randint(1, n - length + 1)
            win = (start, start + length - 1)
            rel = path.relative_to(root).as_posix()
            if any(_overlap(win, t) for t in taken.get(f"{source}/{rel}", [])):
                continue
            add(source, rel, win[0], win[1], "sampled")
            want -= 1

    for source, cap in (caps or {}).items():
        mine = [loc for loc in pool if loc["source"] == source and origin[loc["id"]] != "independent"]
        if len(mine) > cap:
            drop = {loc["id"] for loc in rng.sample(mine, len(mine) - cap)}
            pool = [loc for loc in pool if loc["id"] not in drop]
            for loc_id in drop:
                del origin[loc_id]

    rng.shuffle(pool)
    return pool, origin


def _parse_caps(items: Iterable[str]) -> dict[str, int]:
    caps: dict[str, int] = {}
    for item in items:
        name, sep, num = item.partition("=")
        if not sep or not num.isdigit() or int(num) < 1:
            raise SystemExit(f"--cap expects SOURCE=N with N at least 1, got {item!r}")
        caps[name] = int(num)
    return caps


def _read_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def fix_regions(vuln_file: Path, fixed_file: Path, *, window: int = 15, max_windows: int = 2) -> list[dict]:
    """Windows on the vulnerable file around what the fix changed, with the matching fixed-side lines.

    Returns up to *max_windows* of ``{"vuln": (start, end), "fixed": (start, end)}``, largest change first.
    Only the vulnerable side goes to reviewers; the fixed side is kept so a later, separate batch can
    review it. The regions come from a line diff, so they show where the fix touched, nothing more.
    """
    import difflib

    old, new = _read_lines(vuln_file), _read_lines(fixed_file)
    hunks = [op for op in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes() if op[0] != "equal"]
    hunks.sort(key=lambda op: -((op[2] - op[1]) + (op[4] - op[3])))
    out: list[dict] = []
    for _, i1, i2, j1, j2 in hunks:
        v = _window(i1 + 1, max(i1 + 1, i2), window, len(old))
        f = _window(j1 + 1, max(j1 + 1, j2), window, len(new))
        if any(_overlap(v, o["vuln"]) for o in out):
            continue
        out.append({"vuln": v, "fixed": f})
        if len(out) >= max_windows:
            break
    return out


def pair_locations(cache: Path, sources: Sequence[Source], *, window: int = 15) -> tuple[list[dict], list[dict]]:
    """(extra, meta) for the vulnerable sides of the manifest's pairs.

    ``extra`` feeds ``build_pool``; ``meta`` records advisory, pair and the fixed-side lines for later.
    """
    by_id = {s.id: s for s in sources}
    extra: list[dict] = []
    meta: list[dict] = []
    for s in sources:
        if not s.id.endswith("-vuln"):
            continue
        fixed = by_id.get(s.id[: -len("-vuln")] + "-fix")
        if fixed is None:
            continue
        for rel in s.files:
            vf, ff = cache / s.id / rel, cache / fixed.id / rel
            if not (vf.is_file() and ff.is_file()):
                continue
            for r in fix_regions(vf, ff, window=window):
                extra.append({"source": s.id, "file": rel, "line_start": r["vuln"][0], "line_end": r["vuln"][1]})
                meta.append({"source": s.id, "fixed_source": fixed.id, "file": rel, "vuln": list(r["vuln"]),
                             "fixed": list(r["fixed"])})
    return extra, meta


def main_pairs(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Build a review pool from the vulnerable side of the fix pairs.")
    p.add_argument("--manifest", type=Path, default=V2_DIR / "MANIFEST.toml")
    p.add_argument("--cache", type=Path, default=V2_DIR / ".cache")
    p.add_argument("--out", type=Path, default=V2_DIR / "annotation")
    p.add_argument("--unflagged", type=int, default=2, help="random unflagged windows per vulnerable source")
    p.add_argument("--cap", type=int, default=6,
                   help="most scanner-flagged plus sampled windows kept per source (the fix-region windows are never dropped)")
    p.add_argument("--window", type=int, default=15)
    p.add_argument("--seed", type=int, default=0)
    a = p.parse_args(argv)
    sources = load_manifest(a.manifest)
    extra, meta = pair_locations(a.cache, sources, window=a.window)
    vuln_ids = sorted({e["source"] for e in extra})
    hits: list[Hit] = []
    for sid in vuln_ids:
        hits += scan_to_hits(a.cache, sid, static_only=True)
    hits = [h for h in hits if Path(h.file).suffix.lower() in _CODE_EXTS]   # code only: lockfile findings are a different task
    pool, origin = build_pool(a.cache, vuln_ids, hits, extra=extra, unflagged_per_source=a.unflagged,
                              window=a.window, seed=a.seed, caps=dict.fromkeys(vuln_ids, a.cap))
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "pool_pairs.json").write_text(json.dumps(pool, indent=1), encoding="utf-8")
    (a.out / "origin_pairs.json").write_text(json.dumps(origin, indent=1), encoding="utf-8")
    (a.out / "pairs_meta.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    print(f"Wrote {len(pool)} locations to {a.out / 'pool_pairs.json'}; origins and fixed-side lines are in "
          f"origin_pairs.json and pairs_meta.json (do not open them until labels are frozen).")
    return 0


def main_sheet(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Build the blinded review pool (pool.json) and origin.json.")
    p.add_argument("--cache", type=Path, default=V2_DIR / ".cache")
    p.add_argument("--sources", nargs="+", required=True)
    p.add_argument("--out", type=Path, default=V2_DIR / "annotation")
    p.add_argument("--extra", type=Path, help="JSON list of independently identified locations")
    p.add_argument("--unflagged", type=int, default=20, help="random unflagged windows per source")
    p.add_argument("--window", type=int, default=15)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--cap", action="append", default=[], metavar="SOURCE=N",
                   help="limit a source to N locations (repeatable), e.g. --cap pygoat=60")
    p.add_argument("--static-only", action="store_true", default=True)
    a = p.parse_args(argv)
    hits: list[Hit] = []
    for s in a.sources:
        hits += scan_to_hits(a.cache, s, static_only=a.static_only)
    extra = json.loads(a.extra.read_text(encoding="utf-8")) if a.extra else []
    pool, origin = build_pool(a.cache, a.sources, hits, extra=extra, unflagged_per_source=a.unflagged,
                              window=a.window, seed=a.seed, caps=_parse_caps(a.cap))
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "pool.json").write_text(json.dumps(pool, indent=1), encoding="utf-8")
    (a.out / "origin.json").write_text(json.dumps(origin, indent=1), encoding="utf-8")
    # Counts only: the reviewer may be the person running this, and must not learn which is which.
    print(f"Wrote {len(pool)} locations to {a.out / 'pool.json'} and their origins to origin.json "
          f"(do not open origin.json until labels are frozen).")
    return 0


# --------------------------------------------------------------------------- scoring
def scan_to_hits(cache: Path, source: str, *, static_only: bool = True) -> list[Hit]:
    """Run the scanner on one fetched source and return its findings as Hits keyed "<source>/<path>"."""
    from main import run

    base = (cache / source).resolve()
    result, _, _ = run(base, static_only=static_only, record_history=False)
    hits: list[Hit] = []
    for f in result.findings:
        p = f.file_path if f.file_path.is_absolute() else base / f.file_path
        try:
            rel = p.resolve().relative_to(base).as_posix()
        except (ValueError, OSError):
            continue
        hits.append(Hit(file=f"{source}/{rel}", line_start=f.line_start, line_end=f.line_end,
                        cwe=tuple(f.cwe), category=str(f.category), confidence=f.confidence,
                        rule_source=f.rule_source))
    return hits


def tool_versions() -> dict[str, str]:
    """Best-effort versions of the engines, recorded so a run can be reproduced."""
    out: dict[str, str] = {"python": sys.version.split()[0]}
    for name, cmd in (("semgrep", ["semgrep", "--version"]), ("bandit", ["bandit", "--version"]),
                      ("gosec", ["gosec", "-version"]),
                      ("gitleaks", ["gitleaks", "version"]), ("osv-scanner", ["osv-scanner", "--version"])):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
            out[name] = (r.stdout or r.stderr).strip().splitlines()[0] if r.returncode == 0 else "not available"
        except (OSError, subprocess.TimeoutExpired, IndexError):
            out[name] = "not available"
    try:
        out["aegisscan"] = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True,
                                          text=True, encoding="utf-8", errors="replace", cwd=V2_DIR).stdout.strip() or "unknown"
    except OSError:
        out["aegisscan"] = "unknown"
    return out


def score_run(
    hits: Iterable[Hit],
    label_paths: Sequence[Path],
    *,
    out_json: Path | None = None,
    out_md: Path | None = None,
    compare_to: Path | None = None,
    include_probable: bool = False,
    scanned_sources: set[str] | None = None,
    meta: dict[str, str] | None = None,
    resamples: int = 10_000,
) -> V2Metrics:
    labels = load_labels(label_paths)
    if labels.freezes:
        meta = {**(meta or {}), "frozen_labels": "; ".join(
            f"{f['dataset']} v{f['version']} ({f['workflow']}, frozen {f['frozen_at'][:10]})" for f in labels.freezes)}
    metrics = evaluate_v2(hits, labels, include_probable=include_probable, scanned_sources=scanned_sources)
    comparison = None
    if compare_to is not None:
        previous = json.loads(compare_to.read_text(encoding="utf-8"))
        comparison = paired_bootstrap(outcomes_from_dict(previous["metrics"]["outcomes"]), metrics.outcomes,
                                      resamples=resamples)
    if out_json is not None:
        out_json.write_text(json.dumps({"meta": meta or {}, "metrics": metrics.to_dict()}, indent=2),
                            encoding="utf-8")
    if out_md is not None:
        out_md.write_text(render_markdown(metrics, meta=meta, comparison=comparison), encoding="utf-8")
    return metrics


def main_score(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Scan the fetched sources and score the findings against v2 labels.")
    p.add_argument("--labels", type=Path, nargs="+", default=[V2_DIR / "labels"])
    p.add_argument("--cache", type=Path, default=V2_DIR / ".cache")
    p.add_argument("--out-json", type=Path, default=V2_DIR / "results.json")
    p.add_argument("--out-md", type=Path, default=V2_DIR / "results.md")
    p.add_argument("--compare-to", type=Path, help="A previous results.json, for a paired-bootstrap change interval")
    p.add_argument("--include-probable", action="store_true", help="Sensitivity check: count probable labels too")
    p.add_argument("--static-only", action="store_true", default=True)
    a = p.parse_args(argv)
    labels = load_labels(a.labels)
    hits: list[Hit] = []
    for s in labels.sources:
        hits += scan_to_hits(a.cache, s, static_only=a.static_only)
    meta = {"tools": json.dumps(tool_versions()), "static_only": str(a.static_only),
            "include_probable": str(a.include_probable)}
    m = score_run(hits, a.labels, out_json=a.out_json, out_md=a.out_md, compare_to=a.compare_to,
                  include_probable=a.include_probable, scanned_sources=set(labels.sources), meta=meta)
    for d in m.disclosures:
        print(f"NOTE: {d}")
    print(f"TPR {m.tpr.value}  FPR {m.fpr.value}  precision {m.precision.value}  TPR-FPR {m.owasp_score}")
    print(f"Wrote {a.out_json} and {a.out_md}")
    return 0
