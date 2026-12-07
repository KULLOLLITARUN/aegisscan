"""CLI: python -m scanner.annotation {init,serve,summary,freeze} ... (see docs/BENCHMARK_SPEC.md 5.1)."""
from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from collections.abc import Sequence
from pathlib import Path

from scanner.annotation.freeze import freeze
from scanner.annotation.server import Context, make_server
from scanner.annotation.store import Store, StoreError

V2_DIR = Path(__file__).resolve().parents[2] / "benchmarks" / "v2"
DEFAULT_DB = V2_DIR / "annotation" / "annotation.db"


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--db", type=Path, default=DEFAULT_DB)
    p.add_argument("--dataset", required=True)
    p.add_argument("--version", type=int, default=1)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m scanner.annotation")
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init", help="Import a review pool as a new dataset version")
    _common(i)
    i.add_argument("--pool", type=Path, default=V2_DIR / "annotation" / "pool.json")
    i.add_argument("--cache", type=Path, default=V2_DIR / ".cache")
    i.add_argument("--workflow", choices=("two-reviewer", "single-labeller"), required=True)
    i.add_argument("--reviewers", nargs="+", required=True, help="one name, or two for two-reviewer")

    m = sub.add_parser("summary", help="Progress, disputes and (two-reviewer only) agreement")
    _common(m)

    f = sub.add_parser("freeze", help="Freeze a dataset version into a hashed label bundle")
    _common(f)
    f.add_argument("--out", type=Path, default=V2_DIR / "annotation" / "freezes")
    f.add_argument("--authored-scanner", choices=("yes", "no"), required=True,
                   help="did a labeller also write the scanner? (required, recorded in the bundle)")
    f.add_argument("--changelog", default="", help="required for version 2 and later")

    n = sub.add_parser("new-version", help="Copy a version so corrections can be made after a freeze")
    _common(n)
    n.add_argument("--to", type=int, required=True)

    s = sub.add_parser("serve", help="Start the local review page (127.0.0.1 only)")
    _common(s)
    who = s.add_mutually_exclusive_group(required=True)
    who.add_argument("--reviewer", metavar="NAME")
    who.add_argument("--adjudicator", metavar="NAME")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--no-browser", action="store_true")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        if a.cmd == "init":
            a.db.parent.mkdir(parents=True, exist_ok=True)
            pool = json.loads(a.pool.read_text(encoding="utf-8"))
            n = Store(a.db).import_pool(a.dataset, a.version, pool, a.cache, workflow=a.workflow,
                                        reviewers=a.reviewers)
            print(f"Imported {n} locations into {a.dataset} v{a.version} ({a.workflow}).")
            return 0
        if a.cmd == "summary":
            print(json.dumps(Store(a.db).summary(a.dataset, a.version), indent=2))
            return 0
        if a.cmd == "freeze":
            out = freeze(Store(a.db), a.dataset, a.version, a.out, authored_scanner=a.authored_scanner == "yes",
                         changelog=a.changelog)
            print(f"Frozen: {out} (hash in {out.with_suffix('.sha256').name})")
            return 0
        if a.cmd == "new-version":
            n = Store(a.db).new_version(a.dataset, a.version, a.to)
            print(f"Copied {n} locations to {a.dataset} v{a.to}.")
            return 0
        if a.cmd == "serve":
            role, name = ("reviewer", a.reviewer) if a.reviewer else ("adjudicator", a.adjudicator)
            ctx = Context(Store(a.db), a.dataset, a.version, role, name)
            srv = make_server(ctx, port=a.port)
            url = f"http://127.0.0.1:{ctx.port}/"
            print(f"{role} {name}: {url}   (Ctrl+C to stop)")
            if not a.no_browser:
                webbrowser.open(url)
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            return 0
    except StoreError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
