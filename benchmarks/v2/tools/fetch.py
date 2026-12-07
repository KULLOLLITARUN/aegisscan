"""Thin wrapper: run from the repository root, e.g. python benchmarks/v2/tools/fetch.py --help"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from scanner.evaluation.v2_tools import main_fetch  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main_fetch())
