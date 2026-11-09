"""Report graphs 2-5 (spec 20) and the report's statistics section (spec 21/22)."""

from crosslayer.dataset.scenarios import build_scenarios
from crosslayer.evaluation.metrics import evaluate
from crosslayer.pipeline import run_pipeline
from crosslayer.reporting.graphs import render_flow_timeline, render_mismatch_chart, render_session_scores
from tests.test_run_view import NOW, _demo_bundles, _view


def test_new_charts_written(tmp_path):
    report = tmp_path / "R.md"
    run_pipeline(_demo_bundles(), report_path=report, evaluation=evaluate(build_scenarios()), now=NOW)
    text = report.read_text()
    for name in ("mismatch", "timeline", "session_scores", "metrics"):
        assert (tmp_path / "R_graphs" / f"{name}.png").is_file(), name
        assert f"R_graphs/{name}.png" in text
    for title in ("Layer-pair mismatches", "Flows over time", "Score per session", "Evaluation metrics"):
        assert title in text


def test_report_has_statistics_section():
    out = run_pipeline(_demo_bundles(), now=NOW)
    assert "## Statistics" in out.report_text
    assert "alert rate (no labels; not a detection rate)" in out.report_text


def test_empty_inputs_return_none(tmp_path):
    assert render_mismatch_chart({}, tmp_path / "m.png") is None
    assert render_flow_timeline([], tmp_path / "t.png") is None
    assert render_session_scores([], 40, tmp_path / "s.png") is None


def test_session_scores_threshold_line(tmp_path):
    view = _view(_demo_bundles())
    path = render_session_scores(view.sessions[:3], 40, tmp_path / "s.png")
    assert path.is_file() and path.stat().st_size > 1000
