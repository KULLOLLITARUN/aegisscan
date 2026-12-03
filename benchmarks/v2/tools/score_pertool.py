"""Thin wrapper: python benchmarks/v2/tools/score_pertool.py --run-dir benchmarks/v2/runs/run2 --labels <frozen bundle>"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from scanner.evaluation.v2_pertool import main_pertool  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main_pertool())
