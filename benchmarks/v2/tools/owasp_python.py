"""Thin wrapper: run from the repository root, e.g. python benchmarks/v2/tools/owasp_python.py --help"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from scanner.evaluation.owasp_python import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
