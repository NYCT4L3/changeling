"""Tests for changeling/config_manager/config_loader.py."""

import pytest

from changeling.config_manager.config_loader import (
    DEFAULT_CONFIG_PATH,
    ConfigError,
    load_configuration,
    load_detection_thresholds,
    load_parameter_weights,
    load_scoring_config,
    load_scoring_config_from_file,
    save_configuration,
    update_detection_threshold,
    update_parameter_weights,
)
from changeling.detection.consistency import CheckResult
from changeling.detection.scoring import DEFAULT_SCORING, FLAGGED_MIN_SCORE, SEVERITY_WEIGHTS, compute_score, determine_verdict


def test_load_configuration():
    config = load_configuration(DEFAULT_CONFIG_PATH)
    assert "path" not in config["reference_table"]      # nothing read it: paths.reference_table() decides
    assert "thresholds" in config and "weights" in config


def test_null_thresholds_and_weights_fall_back_to_the_scorer_defaults():
    config = load_configuration(DEFAULT_CONFIG_PATH)
    assert load_detection_thresholds(config)["flagged_min_score"] == FLAGGED_MIN_SCORE
    assert load_parameter_weights(config)["severity_critical"] == SEVERITY_WEIGHTS["critical"]
    assert load_parameter_weights(config)["tls_weight"] is None   # untuned per-layer weight passes through


def test_update_detection_threshold():
    config = {"thresholds": {"flagged_min_score": None}}
    updated = update_detection_threshold(config, {"flagged_min_score": 55})
    assert load_detection_thresholds(updated)["flagged_min_score"] == 55
    assert config["thresholds"]["flagged_min_score"] is None   # input not mutated
    with pytest.raises(ConfigError):
        update_detection_threshold(config, {"flagged_min_score": -1})


def test_update_weights_and_save_round_trip(tmp_path):
    updated = update_parameter_weights({}, {"tls_weight": 1.5})
    path = save_configuration(updated, tmp_path / "c.yaml")
    assert load_configuration(path)["weights"]["tls_weight"] == 1.5
    with pytest.raises(ConfigError):
        update_parameter_weights({}, {"tls_weight": "high"})


def test_invalid_config_files_raise(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_configuration(bad)
    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert load_configuration(empty) == {}


def test_untuned_config_file_scores_exactly_like_the_defaults():
    assert load_scoring_config_from_file() == DEFAULT_SCORING


def test_layer_weights_and_thresholds_change_the_score_and_verdict():
    scoring = load_scoring_config({"weights": {"http_weight": 0.5, "tls_weight": 0.5},
                                   "thresholds": {"flagged_min_score": 30}})
    failed = CheckResult("sni_matches_host_header", True, False, "critical", "x", layers=("tls", "http"))
    passing = CheckResult("tls13_offer_is_coherent", True, True, "moderate", "y", layers=("tls",))
    default_score = compute_score([failed, passing])
    tuned_score = compute_score([failed, passing], scoring)
    assert default_score.score == 40 and determine_verdict(default_score) == "FLAGGED"
    assert tuned_score.score == 20 and determine_verdict(tuned_score, scoring) == "SUSPICIOUS"
    assert tuned_score.contributions == {"sni_matches_host_header": 20}


def test_scoring_config_rejects_nonsense_thresholds():
    with pytest.raises(ConfigError):
        load_scoring_config({"thresholds": {"min_applicable_checks": 0}})


def test_behavior_weight_not_a_layer():
    import pytest

    from changeling.config_manager.config_loader import ConfigError, load_scoring_config

    scoring = load_scoring_config({"weights": {"behavior_weight": 2}})
    assert scoring.behavior_weight == 2.0
    assert "behavior" not in scoring.layer_weights
    assert load_scoring_config({}).behavior_weight == 1.0
    with pytest.raises(ConfigError):
        load_scoring_config({"weights": {"behavior_weight": -1}})


# ---- GUI M4: comment-preserving settings save ----------------------------------

REAL_CONFIG = __import__("pathlib").Path(__file__).resolve().parents[1] / "changeling" / "config" / "config.yaml"


def _config_copy(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(REAL_CONFIG.read_text(encoding="utf-8"), encoding="utf-8")
    return path


def test_update_keeps_comments(tmp_path):
    from changeling.config_manager.config_loader import load_scoring_config_from_file, update_configuration_file

    path = _config_copy(tmp_path)
    comments = [line.strip() for line in path.read_text().splitlines() if line.strip().startswith("#")]
    update_configuration_file(path, {"tcp_weight": 2, "flagged_min_score": 50})
    text = path.read_text()
    for comment in comments:
        assert comment in text
    tcp_line = next(line for line in text.splitlines() if line.strip().startswith("tcp_weight:"))
    assert tcp_line.split("#")[0].split(":")[1].strip() == "2"
    assert "# JA4T / IP TTL" in tcp_line
    scoring = load_scoring_config_from_file(path)
    assert scoring.layer_weights["tcp"] == 2.0
    assert scoring.flagged_min_score == 50


def test_update_adds_missing_section(tmp_path):
    from changeling.config_manager.config_loader import load_configuration, update_configuration_file

    path = tmp_path / "config.yaml"
    path.write_text("capture:\n  interface: null  # keep me\n")
    view = update_configuration_file(path, {"behavior_weight": 0.5, "min_applicable_checks": 3})
    data = load_configuration(path)
    assert data["weights"]["behavior_weight"] == 0.5
    assert data["thresholds"]["min_applicable_checks"] == 3
    assert "# keep me" in path.read_text()
    assert next(f for f in view["fields"] if f["name"] == "behavior_weight")["effective"] == 0.5


def test_update_null_restores_default(tmp_path):
    from changeling.config_manager.config_loader import load_configuration, settings_view, update_configuration_file

    path = _config_copy(tmp_path)
    update_configuration_file(path, {"tcp_weight": 3})
    update_configuration_file(path, {"tcp_weight": None})
    assert load_configuration(path)["weights"]["tcp_weight"] is None
    field = next(f for f in settings_view(load_configuration(path))["fields"] if f["name"] == "tcp_weight")
    assert field["value"] is None and field["default"] == 1.0 and field["effective"] == 1.0


@__import__("pytest").mark.parametrize("values, name", [
    ({"tcp_weight": -1}, "tcp_weight"), ({"tcp_weight": "abc"}, "tcp_weight"), ({"tcp_weight": True}, "tcp_weight"),
    ({"min_applicable_checks": 0}, "min_applicable_checks"), ({"nope": 1}, "nope"),
    ({"flagged_min_score": float("nan")}, "flagged_min_score")])
def test_invalid_settings_leave_file(tmp_path, values, name):
    import pytest

    from changeling.config_manager.config_loader import ConfigError, update_configuration_file

    path = _config_copy(tmp_path)
    before = path.read_bytes()
    with pytest.raises(ConfigError, match=name):
        update_configuration_file(path, values)
    assert path.read_bytes() == before


def test_settings_view_lists_all_fields():
    from changeling.config_manager.config_loader import SETTINGS_FIELDS, load_configuration, settings_view

    assert len(SETTINGS_FIELDS) == 13
    view = settings_view(load_configuration(REAL_CONFIG))
    assert [f["name"] for f in view["fields"]] == list(SETTINGS_FIELDS)
    by = {f["name"]: f for f in view["fields"]}
    assert by["severity_critical"]["default"] == 40 and by["flagged_min_score"]["section"] == "thresholds"


@__import__("pytest").mark.parametrize("text", [
    "weights: {severity_critical: 99}\n",
    '"weights":\n  severity_critical: 99\n',
])
def test_unusual_layout_never_loses_values(tmp_path, text):
    """Review finding: a flow-style / quoted section got a second `weights:`
    block appended and PyYAML kept only the last one, silently dropping 99."""
    import pytest

    from changeling.config_manager.config_loader import ConfigError, update_configuration_file

    path = tmp_path / "config.yaml"
    path.write_text(text)
    with pytest.raises(ConfigError, match="layout"):
        update_configuration_file(path, {"behavior_weight": 2})
    assert path.read_text() == text


# ---- Settings save: values, layouts and the file itself ----

@pytest.mark.parametrize("value", [1e-05, 1e+21, 0.1, 3, 2.5e-7])
def test_very_small_and_very_large_values_are_saved(tmp_path, value):
    """repr(1e-05) is '1e-05', which YAML reads back as a string: the save
    was refused with a vague "layout" error."""
    from changeling.config_manager.config_loader import update_configuration_file

    path = tmp_path / "config.yaml"
    path.write_text("weights:\n  tls_weight: 1.0\n")
    update_configuration_file(path, {"tls_weight": value})
    assert load_configuration(path)["weights"]["tls_weight"] == value


@pytest.mark.parametrize("value", [1.5, 2.000001])
def test_min_applicable_checks_must_be_a_whole_number(tmp_path, value):
    from changeling.config_manager.config_loader import update_configuration_file

    path = tmp_path / "config.yaml"
    path.write_text("thresholds:\n  min_applicable_checks: 2\n")
    with pytest.raises(ConfigError, match="min_applicable_checks must be a whole number"):
        update_configuration_file(path, {"min_applicable_checks": value})
    assert path.read_text() == "thresholds:\n  min_applicable_checks: 2\n"
    with pytest.raises(ConfigError, match="whole number"):       # a hand-edited file too
        load_scoring_config({"thresholds": {"min_applicable_checks": value}})
    update_configuration_file(path, {"min_applicable_checks": 3.0})
    assert load_scoring_config_from_file(path).min_applicable_checks == 3


def test_a_new_key_follows_the_sections_own_indentation(tmp_path):
    from changeling.config_manager.config_loader import update_configuration_file

    path = tmp_path / "config.yaml"
    path.write_text("weights:\n    tls_weight: 1.0\n    tcp_weight: 1.0\n")
    update_configuration_file(path, {"behavior_weight": 2})
    assert path.read_text() == "weights:\n    tls_weight: 1.0\n    tcp_weight: 1.0\n    behavior_weight: 2\n"


def test_a_new_key_lands_inside_its_section_not_under_the_next_sections_comment(tmp_path):
    from changeling.config_manager.config_loader import update_configuration_file

    path = tmp_path / "config.yaml"
    path.write_text("weights:\n  tls_weight: 1.0\n\n# Verdict thresholds\n# (two lines of heading)\nthresholds:\n  flagged_min_score: 40\n")
    update_configuration_file(path, {"behavior_weight": 2})
    assert path.read_text() == ("weights:\n  tls_weight: 1.0\n  behavior_weight: 2\n\n# Verdict thresholds\n"
                                "# (two lines of heading)\nthresholds:\n  flagged_min_score: 40\n")


@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX modes and symlinks")
def test_saving_keeps_the_files_mode_and_writes_through_a_symlink(tmp_path):
    import os

    from changeling.config_manager.config_loader import update_configuration_file

    real = tmp_path / "dotfiles" / "config.yaml"
    real.parent.mkdir()
    real.write_text("weights:\n  tls_weight: 1.0\n")
    real.chmod(0o644)
    folder = tmp_path / "home"
    folder.mkdir()
    link = folder / "config.yaml"
    link.symlink_to(real)
    update_configuration_file(link, {"tls_weight": 2})
    assert link.is_symlink() and "tls_weight: 2" in real.read_text()
    assert real.stat().st_mode & 0o777 == 0o644
    assert os.listdir(folder) == ["config.yaml"]      # no temp file left beside the link
    assert os.listdir(real.parent) == ["config.yaml"]
