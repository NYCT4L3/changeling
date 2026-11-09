"""
CLI entry point for generating the evaluation report from the labeled scenarios.
Usage: python scripts/generate_report.py [--audit A.jsonl] [--report reports/generated_reports/report.md]

Runs the synthetic labeled scenarios (crosslayer/dataset/scenarios.py) through the
pipeline and writes a Markdown report with the evaluation metrics. Thin
wrapper over `python -m crosslayer.cli demo`. Defaults the report path so running it
with no arguments always produces a file.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from crosslayer.cli import main  # noqa: E402

if __name__ == "__main__":
    args = sys.argv[1:]
    if "--report" not in args:
        args += ["--report", str(ROOT / "reports" / "generated_reports" / "report.md")]
    sys.exit(main(["demo", *args]))
