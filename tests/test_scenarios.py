"""The detector must reach the verdict a human labeled for every synthetic scenario."""

import ast
import json
from pathlib import Path

import pytest

from crosslayer.dataset.scenarios import build_scenarios, write_dataset
from crosslayer.detection.session_grouping import group_into_sessions
from crosslayer.detection.session_scoring import analyze_session

SCENARIOS = build_scenarios()


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.scenario_id)
def test_detector_matches_ground_truth(scenario):
    sessions = group_into_sessions(list(scenario.bundles))
    assert len(sessions) == scenario.expected_session_count
    for session in sessions:
        result = analyze_session(session)
        assert result.verdict == scenario.expected_verdict, result.summary()


def test_scenario_ids_unique_and_categories_valid():
    ids = [s.scenario_id for s in SCENARIOS]
    assert len(ids) == len(set(ids))
    assert {s.category for s in SCENARIOS} <= {"benign", "spoofed", "anomalous", "unknown"}
    assert {"benign", "spoofed", "anomalous", "unknown"} == {s.category for s in SCENARIOS}


def test_write_dataset_round_trips(tmp_path):
    out = tmp_path / "ds.jsonl"
    assert write_dataset(out) == len(SCENARIOS)
    first = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
    assert first["scenario_id"] == SCENARIOS[0].scenario_id and first["bundles"]


def test_dataset_module_never_imports_reference():
    path = Path(__file__).resolve().parent.parent / "crosslayer" / "dataset" / "scenarios.py"
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
        assert not any(m.startswith("crosslayer.reference") for m in mods)