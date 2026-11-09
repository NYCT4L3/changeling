"""
CLI entry point for running the full detection pipeline on a capture.
Usage: python scripts/run_detection.py path/to/file.pcap [--audit A.jsonl] [--report R.md] [--reference data/reference_table.json]

Thin wrapper over `python -m src.cli analyze` -- all logic lives in src/cli.py.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(["analyze", *sys.argv[1:]]))
