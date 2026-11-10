"""
Section 24 — Configuration Management.
Lets thresholds, weights, and reference info change without touching the detection engine.

Reads/writes changeling/config/config.yaml. Every `null` threshold or weight means
"not tuned -- use the built-in default", and the defaults are exactly the
constants in changeling/detection/scoring.py, so an untuned config never changes
behavior.

load_scoring_config() turns the file into the ScoringConfig the pipeline
hands to the scorer. The scorer itself never reads files, so the decision
path has no hidden inputs.

Config is plain dicts in, plain dicts out. update_* functions return a new
config and never mutate their input.
"""

import copy
import os
import stat
import tempfile
import re
from decimal import Decimal
from pathlib import Path
from typing import Any, Union

import yaml

from changeling.detection.scoring import (
    BEHAVIOR_WEIGHT,
    DRIFT_EVENT_POINTS,
    FLAGGED_MIN_SCORE,
    MIN_APPLICABLE_CHECKS_FOR_CONFIDENCE,
    SEVERITY_WEIGHTS,
    ScoringConfig,
)

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "config.yaml"

DEFAULT_THRESHOLDS = {
    "min_applicable_checks": MIN_APPLICABLE_CHECKS_FOR_CONFIDENCE,
    "flagged_min_score": FLAGGED_MIN_SCORE,
}

DEFAULT_WEIGHTS = {
    "severity_critical": SEVERITY_WEIGHTS["critical"],
    "severity_moderate": SEVERITY_WEIGHTS["moderate"],
    "severity_minor": SEVERITY_WEIGHTS["minor"],
    "drift_event": DRIFT_EVENT_POINTS,
    "behavior_weight": BEHAVIOR_WEIGHT,
}

# Weights whose name ends in "_weight" but that are NOT per-layer multipliers.
NON_LAYER_WEIGHTS = {"behavior_weight"}

LAYER_WEIGHT_SUFFIX = "_weight"


class ConfigError(ValueError):
    """The configuration file or a requested update is invalid."""


def load_configuration(path: Union[str, Path] = DEFAULT_CONFIG_PATH) -> dict:
    """Load a YAML config file into a dict. An empty file is an empty config."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping, got {type(data).__name__}")
    return data


def save_configuration(config: dict, path: Union[str, Path]) -> Path:
    """Write `config` as YAML (key order preserved). Creates parent dirs.
    Note: comments in the original file are not preserved."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    return path


def _merge_defaults(section: Any, defaults: dict) -> dict:
    merged = dict(defaults)
    for key, value in (section or {}).items():
        if value is not None:
            merged[key] = value
        else:
            merged.setdefault(key, None)
    return merged


def load_detection_thresholds(config: dict) -> dict:
    """The `thresholds` section with every null replaced by its default."""
    return _merge_defaults(config.get("thresholds"), DEFAULT_THRESHOLDS)


def load_parameter_weights(config: dict) -> dict:
    """The `weights` section with defaults for the severity/drift points.
    Per-layer weights (tls_weight, ...) pass through as-is, None while untuned."""
    return _merge_defaults(config.get("weights"), DEFAULT_WEIGHTS)


def _check_number(name: str, value: Any) -> None:
    if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0):
        raise ConfigError(f"{name} must be a non-negative number or null, got {value!r}")


def load_scoring_config(config: dict) -> ScoringConfig:
    """Build the ScoringConfig the scorer runs on from a loaded config."""
    thresholds = load_detection_thresholds(config)
    weights = load_parameter_weights(config)
    for name, value in {**thresholds, **weights}.items():
        _check_number(name, value)
    if thresholds["min_applicable_checks"] != int(thresholds["min_applicable_checks"]):
        raise ConfigError("min_applicable_checks must be a whole number (it counts checks), "
                          f"got {thresholds['min_applicable_checks']!r}")
    if int(thresholds["min_applicable_checks"]) < 1:
        raise ConfigError("min_applicable_checks must be at least 1")
    if float(thresholds["flagged_min_score"]) <= 0:
        raise ConfigError("flagged_min_score must be greater than 0")
    layer_weights = {
        key[: -len(LAYER_WEIGHT_SUFFIX)]: float(value)
        for key, value in weights.items()
        if key.endswith(LAYER_WEIGHT_SUFFIX) and key not in NON_LAYER_WEIGHTS and value is not None
    }
    return ScoringConfig(
        severity_points={
            "critical": weights["severity_critical"],
            "moderate": weights["severity_moderate"],
            "minor": weights["severity_minor"],
        },
        layer_weights=layer_weights,
        min_applicable_checks=int(thresholds["min_applicable_checks"]),
        flagged_min_score=thresholds["flagged_min_score"],
        drift_event_points=weights["drift_event"],
        behavior_weight=float(weights["behavior_weight"]),
    )


def load_scoring_config_from_file(path: Union[str, Path] = DEFAULT_CONFIG_PATH) -> ScoringConfig:
    return load_scoring_config(load_configuration(path))


def update_parameter_weights(config: dict, new_weights: dict) -> dict:
    """Return a copy of `config` with `new_weights` merged into its weights."""
    for name, value in new_weights.items():
        _check_number(name, value)
    updated = copy.deepcopy(config)
    updated["weights"] = {**(updated.get("weights") or {}), **new_weights}
    return updated


def update_detection_threshold(config: dict, new_threshold: dict) -> dict:
    """Return a copy of `config` with `new_threshold` ({name: value, ...})
    merged into its thresholds."""
    for name, value in new_threshold.items():
        _check_number(name, value)
    updated = copy.deepcopy(config)
    updated["thresholds"] = {**(updated.get("thresholds") or {}), **new_threshold}
    return updated


# ---- Settings (GUI drawer): comment-preserving edits of config.yaml ---------
#
# The drawer edits only the scoring knobs below. Saving rewrites the VALUE of
# each `key:` line inside its section and leaves every other byte (comments,
# other sections) alone, so the documented config.yaml stays documented.
# save_configuration() above would drop the comments, so it is not used here.

SETTINGS_FIELDS: dict[str, tuple[str, str]] = {
    "min_applicable_checks": ("thresholds", "min_applicable_checks"),
    "flagged_min_score": ("thresholds", "flagged_min_score"),
    "severity_critical": ("weights", "severity_critical"),
    "severity_moderate": ("weights", "severity_moderate"),
    "severity_minor": ("weights", "severity_minor"),
    "drift_event": ("weights", "drift_event"),
    "behavior_weight": ("weights", "behavior_weight"),
    "tls_weight": ("weights", "tls_weight"),
    "server_tls_weight": ("weights", "server_tls_weight"),
    "tcp_weight": ("weights", "tcp_weight"),
    "http_weight": ("weights", "http_weight"),
    "certificate_weight": ("weights", "certificate_weight"),
    "dns_weight": ("weights", "dns_weight"),
}
_SETTING_DEFAULTS = {**DEFAULT_THRESHOLDS, **DEFAULT_WEIGHTS}


def settings_view(config: dict) -> dict:
    """Every editable knob: its raw value (None = not tuned), built-in default
    and the value the scorer will actually use."""
    fields = []
    for name, (section, key) in SETTINGS_FIELDS.items():
        raw = (config.get(section) or {}).get(key)
        default = _SETTING_DEFAULTS.get(name, 1.0)   # unlisted layer weights default to 1.0
        fields.append({"name": name, "section": section, "value": raw, "default": default,
                       "effective": raw if raw is not None else default})
    return {"fields": fields}


def _validate_setting(name: str, value: Any) -> None:
    if name not in SETTINGS_FIELDS:
        raise ConfigError(f"{name}: not an editable setting")
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value \
            or value in (float("inf"), float("-inf")) or value < 0:
        raise ConfigError(f"{name} must be a non-negative number or null, got {value!r}")
    if name == "min_applicable_checks" and value != int(value):
        raise ConfigError(f"min_applicable_checks must be a whole number (it counts checks), got {value!r}")


def _format_value(value: Any) -> str:
    """The YAML text of a setting. A float is written in plain positional
    notation: Python's repr gives `1e-05` for small values, and YAML 1.1
    (PyYAML) reads a float without a dot as a STRING."""
    if value is None:
        return "null"
    if isinstance(value, float):
        if value == int(value) and abs(value) < 1e15:
            return repr(value)                       # 3.0 stays "3.0"
        return format(Decimal(repr(value)), "f")     # exact digits of the shortest repr, no exponent
    return repr(value)


def _rewrite(text: str, section: str, key: str, value: Any) -> str:
    """Set `key: value` inside top-level `section:`, keeping the line's
    indentation and trailing comment; append the key (or the section) when
    missing."""
    lines = text.splitlines(keepends=True)
    start = next((i for i, line in enumerate(lines) if re.match(rf"^{re.escape(section)}:\s*(#.*)?$", line.rstrip("\n"))),
                 None)
    if start is None:
        if text and not text.endswith("\n"):
            text += "\n"
        return text + f"{section}:\n  {key}: {_format_value(value)}\n"
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^[^\s#]", lines[i])), len(lines))
    pattern = re.compile(rf"^(\s+){re.escape(key)}:[ \t]*([^#\n]*?)([ \t]*#.*)?$")
    for i in range(start + 1, end):
        match = pattern.match(lines[i].rstrip("\n"))
        if match:
            indent, _, comment = match.groups()
            newline = "\n" if lines[i].endswith("\n") else ""
            spacing = comment or ""
            lines[i] = f"{indent}{key}: {_format_value(value)}{spacing}{newline}"
            return "".join(lines)
    # Not present: insert after the section's last INDENTED line (its last
    # key or an indented comment). Blank lines and column-0 comments below
    # that belong to the next section's heading. The new key takes the
    # indentation the section's own keys use (2 spaces in an empty section).
    body = [i for i in range(start + 1, end) if lines[i].strip() and lines[i][0] in " \t"]
    insert_at = body[-1] + 1 if body else start + 1
    keys = [re.match(r"^([ \t]+)[^\s#]", lines[i]) for i in body]
    indent = next((m.group(1) for m in keys if m), "  ")
    if not lines[insert_at - 1].endswith("\n"):
        lines[insert_at - 1] += "\n"
    lines.insert(insert_at, f"{indent}{key}: {_format_value(value)}\n")
    return "".join(lines)


def update_configuration_file(path: Union[str, Path], values: dict) -> dict:
    """Validate `values` ({setting name: number | None}) against the whole
    resulting config, then write them into `path` in place (comments kept),
    atomically. Nothing is written on any error. Returns the new settings_view.
    A missing file is created."""
    path = Path(path)
    for name, value in values.items():
        _validate_setting(name, value)
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    try:
        original = yaml.safe_load(text) or {} if text else {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path} is not valid YAML: {exc}") from exc
    if not isinstance(original, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    for name, value in values.items():
        section, key = SETTINGS_FIELDS[name]
        text = _rewrite(text, section, key, value)
    try:
        config = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:   # pragma: no cover - our rewrite keeps YAML valid
        raise ConfigError(f"rewrite produced invalid YAML: {exc}") from exc
    # The rewrite must change exactly the requested keys and nothing else
    # (a flow-style or quoted section would otherwise get a second block
    # appended, and YAML keeps only the last one: silent value loss).
    expected = copy.deepcopy(original)
    for name, value in values.items():
        section, key = SETTINGS_FIELDS[name]
        if not isinstance(expected.get(section), dict):
            expected[section] = {} if expected.get(section) is None else expected[section]
        if isinstance(expected[section], dict):
            expected[section][key] = value
    if config != expected:
        names = ", ".join(values)
        raise ConfigError(f"{names}: could not be written into {path} without changing other settings "
                          "(unusual layout: flow style, quoted keys or duplicate sections?); edit the file by hand")
    load_scoring_config(config)   # whole-config validation (e.g. min_applicable_checks >= 1)
    _replace_text_atomically(path, text)
    return settings_view(config)


def _replace_text_atomically(path: Path, text: str) -> None:
    """Publish `text` as `path` in one step, so a reader never sees half a file.

    The temporary file has a unique name (two saves at once never share one)
    and sits in the same folder as the target, so `os.replace` is a rename on
    one filesystem: atomic on POSIX and on Windows. On Windows the rename
    fails with PermissionError while another program holds the file open;
    the temporary file is removed and the error is raised, leaving the old
    configuration in place.

    A symbolic link is written THROUGH (the file it names is replaced, the
    link stays), and an existing file keeps its permission bits: a rename
    would otherwise swap a dotfiles link for a plain file and turn a 644 file
    into the temporary file's 600."""
    path = Path(os.path.realpath(path))
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        mode = None
    handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="", dir=path.parent,
                                         prefix=path.name + ".", suffix=".tmp", delete=False)
    try:
        with handle:
            handle.write(text)
        if mode is not None:
            os.chmod(handle.name, mode)
        os.replace(handle.name, path)
    except BaseException:
        try:
            os.unlink(handle.name)
        except OSError:
            pass
        raise
