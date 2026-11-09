"""RunView: one display-only view of a run, live or read back from the results DB."""

import ast
import datetime
from pathlib import Path

import pytest

from changeling.dataset.scenarios import build_scenarios
from changeling.detection.scoring import ScoringConfig
from changeling.models.flow_fingerprint import FlowFingerprint
from changeling.pipeline import run_pipeline
from changeling.reporting.run_view import CheckRow, build_live_run_view, build_stored_run_view
from changeling.reporting.subscores import mismatch_class, split_points
from changeling.storage.results_db import ResultsDB

ROOT = Path(__file__).resolve().parent.parent
FOXIO = ROOT / "tests/data/foxio_ja4/pcap/chrome-cloudflare-quic-with-secrets.pcapng"
NOW = datetime.datetime(2026, 11, 5, 12, 0, tzinfo=datetime.timezone.utc)


def _demo_bundles():
    return [b for s in build_scenarios() for b in s.bundles]


def _foxio_bundles():
    from changeling.capture.flow_manager import create_flows
    from changeling.capture.traffic_capture import load_pcap
    from changeling.fingerprinting.bundle import build_flow_fingerprints
    from changeling.fingerprinting.tls_decrypt import resolve_keylog

    keylog, _ = resolve_keylog(str(FOXIO), None, use_embedded=True)
    return build_flow_fingerprints(list(create_flows(load_pcap(str(FOXIO))).values()), keylog)


def _view(bundles, scoring=ScoringConfig()):
    out = run_pipeline(bundles, scoring=scoring, now=NOW)
    return build_live_run_view(out, bundles, scoring, created_at=NOW)


def _row(name, layers, applicable=True, passed=False, points=10):
    return CheckRow(name, applicable, passed, "minor", tuple(layers), points, "", {})


def _assert_subscores_sum(view):
    assert view.sessions
    for s in view.sessions:
        assert round(sum(g.points for g in s.subscores.values()), 2) == s.score, s.session_id


def test_split_points_even_and_weighted():
    assert split_points(40, ("tls", "http"), {}) == {"TLS": 20, "HTTP": 20}
    assert split_points(40, ("tls", "http"), {"tls": 3.0}) == {"TLS": 30, "HTTP": 10}
    assert split_points(40, ("tls", "server_tls"), {}) == {"TLS": 40}


def test_subscores_sum_to_session_score_demo():
    _assert_subscores_sum(_view(_demo_bundles()))


def test_subscores_sum_with_custom_weights():
    scoring = ScoringConfig(layer_weights={"tls": 2.0, "certificate": 0.5})
    _assert_subscores_sum(_view(_demo_bundles(), scoring))


def test_subscores_sum_foxio():
    _assert_subscores_sum(_view(_foxio_bundles()))


def test_subscore_groups_and_behavior():
    view = _view(_demo_bundles())
    for s in view.sessions:
        assert list(s.subscores) == ["TLS", "TCP", "HTTP", "Certificate", "DNS", "Behavior"]
    drifted = [s for s in view.sessions if s.drift_events]
    assert drifted and all(s.subscores["Behavior"].points > 0 for s in drifted)


def test_mismatch_classes():
    assert mismatch_class([_row("sni_matches_host_header", ("tls", "http"))]) == "TLS/HTTP"
    assert mismatch_class([_row("certificate_cn_matches_requested_host", ("certificate", "tls"))]) == "TLS/Cert"
    assert mismatch_class([_row("client_ttl_is_stable", ("tcp",))]) == "TCP-only"
    assert mismatch_class([_row("server_choice_within_client_offer", ("tls", "server_tls"))]) == "TLS-only"
    assert mismatch_class([_row("client_os_consistent_across_layers", ("tcp", "tls", "http"))]) == "Multiple"
    assert mismatch_class([_row("a", ("tls", "http")), _row("b", ("tcp",))]) == "Multiple"
    assert mismatch_class([_row("a", ("tls", "http"), passed=True), _row("b", ("tcp",), applicable=False)]) == "None"
    assert mismatch_class([]) == "None"


@pytest.mark.parametrize("source", ["demo", "foxio"])
def test_live_equals_stored_view(tmp_path, source):
    bundles = _demo_bundles() if source == "demo" else _foxio_bundles()
    scoring = ScoringConfig()
    with ResultsDB(tmp_path / "r.db") as db:
        out = run_pipeline(bundles, scoring=scoring, results_db=db, now=NOW, source=source)
        live = build_live_run_view(out, bundles, scoring, source=source, created_at=NOW, history_db=db)
        stored = build_stored_run_view(db, out.run_id)
        assert live.to_dict() == stored.to_dict()


def test_stored_v1_session_has_no_subscores(tmp_path):
    from tests.test_results_db import make_v1_db

    path = tmp_path / "old.db"
    make_v1_db(path)
    with ResultsDB(path) as db:
        view = build_stored_run_view(db, "oldrun")
        assert view.sessions[0].subscores is None
        assert view.summary == ""


def test_unattributed_flow_in_view():
    orphan = FlowFingerprint("orphan", "tcp", datetime.datetime(2026, 1, 1), src_ip="10.9.9.9")
    view = _view([orphan])
    row = next(f for f in view.flows if f.flow_id == "orphan")
    assert row.verdict is None and row.session_id is None and row.mismatch_class == "None"


def test_run_view_imports_stay_out_of_core():
    # M4: labels (storage), the dataset builder/importer and the stored-label
    # evaluation never reach the decision path either.
    banned = ("changeling.reporting.run_view", "changeling.reporting.subscores", "changeling.storage", "changeling.dataset.builder",
              "changeling.dataset.import_labeled", "changeling.evaluation.corpus")
    for path in (ROOT / "changeling/detection").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(banned), path
            if isinstance(node, ast.Import):
                assert not any(a.name.startswith(banned) for a in node.names), path


def test_behavior_includes_session_check_points(tmp_path):
    """The mitm fixture fails certificates_not_minted_on_the_fly: its points
    must land in Behavior, live and stored alike."""
    from dataclasses import replace
    from tests.test_session_checks import _mitm_session

    bundles = [replace(b, ja4="t13d1516h2_8daaf6152771_e5627efa2ab1", ja4t="64240_2-4-8-1-3_1460_7")
               for b in _mitm_session().flows]
    with ResultsDB(tmp_path / "r.db") as db:
        out = run_pipeline(bundles, results_db=db, now=NOW)
        for view in (build_live_run_view(out, bundles, ScoringConfig(), created_at=NOW, history_db=db),
                     build_stored_run_view(db, out.run_id)):
            session = view.sessions[0]
            assert "certificates_not_minted_on_the_fly" in session.failed_checks
            assert session.subscores["Behavior"].points > 0
            assert session.subscores["Behavior"].applicable == 1 and session.subscores["Behavior"].passed == 0
            _assert_subscores_sum(view)


@pytest.mark.parametrize("weights", [{}, {"tcp": 0.5, "tls": 0.5, "http": 1.5}, {"tls": 2.0, "dns": 0.3}])
def test_os_check_split_sums_exactly(weights):
    """A moderate check over 3 layers doesn't divide evenly (20/3): the shares
    must still add up to the check's points exactly, not 20.01 or 16.66."""
    from changeling.detection.scoring import _tidy
    points = _tidy(20 * sum(weights.get(l, 1.0) for l in ("tcp", "tls", "http")) / 3)
    shares = split_points(points, ("tcp", "tls", "http"), weights)
    assert round(sum(shares.values()), 2) == points
    _assert_subscores_sum(_view(_demo_bundles(), ScoringConfig(layer_weights=weights)))


def test_live_equals_stored_without_now(tmp_path):
    """Real CLI/GUI runs don't pass `now`: the live view must still take the
    stored run's created_at, so seen-before works and both views agree."""
    bundles, scoring = _demo_bundles(), ScoringConfig()
    with ResultsDB(tmp_path / "r.db") as db:
        run_pipeline(bundles, scoring=scoring, results_db=db)
        out = run_pipeline(bundles, scoring=scoring, results_db=db)
        live = build_live_run_view(out, bundles, scoring, history_db=db)
        assert live.created_at == db.run(out.run_id)["created_at"]
        assert live.statistics["fingerprints"]["seen_before"] == live.statistics["fingerprints"]["distinct_ja4"] > 0
        assert live.to_dict() == build_stored_run_view(db, out.run_id).to_dict()
        assert "already seen in earlier runs" in out.report_text


def test_stored_view_of_v1_run_has_no_subscores(tmp_path):
    from tests.test_results_db import make_v1_db
    path = tmp_path / "v1.db"
    make_v1_db(path)
    with ResultsDB(path, read_only=True) as db:
        view = build_stored_run_view(db, "oldrun")
    assert [s.subscores for s in view.sessions] == [None]
    assert view.summary == "" and view.summary_source is None


def test_unknown_run_raises_unknown_run(tmp_path):
    from changeling.reporting.run_view import UnknownRun
    with ResultsDB(tmp_path / "r.db") as db:
        with pytest.raises(UnknownRun):
            build_stored_run_view(db, "0" * 32)


# ---- GUI M4: labels in the run view ------------------------------------------

def test_session_labels_scope():
    from changeling.reporting.run_view import session_labels

    assert session_labels({"label": "spoofed", "in_scope_sessions": ["a"]}, ["a", "b"]) == {"a": "spoofed"}
    assert session_labels({"label": "benign", "in_scope_sessions": None}, ["a", "b"]) == {"a": "benign", "b": "benign"}
    assert session_labels(None, ["a"]) == {}


def test_stored_view_carries_label(tmp_path):
    bundles, scoring = _demo_bundles(), ScoringConfig()
    with ResultsDB(tmp_path / "r.db") as db:
        out = run_pipeline(bundles, results_db=db, scoring=scoring, now=NOW)
        assert build_stored_run_view(db, out.run_id).label is None
        db.set_label(out.run_id, "spoofed", category="demo")
        label = build_stored_run_view(db, out.run_id).label
        assert label["label"] == "spoofed" and label["category"] == "demo" and label["origin"] == "gui"
