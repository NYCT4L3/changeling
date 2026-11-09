"""
Section 20 -- graphs for the report (PNG, matplotlib, headless).

Each chart answers one question:
  verdicts.png         How many sessions got each verdict?    (bar, verdicts are STATES -> status colors)
  failed_checks.png    Which consistency rules fail most?     (horizontal bar, one hue: magnitude)
  confusion.png        How do verdicts line up with labels?   (2x2 grid, sequential blue, numbers in cells)
  mismatch.png         Which layer pairs disagree most?       (graph 2; horizontal bar, magnitude blue)
  metrics.png          Accuracy / precision / recall / F1?    (graph 3; bars on a 0-1 axis, magnitude blue)
  timeline.png         When did alerting flows happen?        (graph 4; strip over capture time, status colors)
  session_scores.png   How far is each session from FLAGGED?  (graph 5; bars + dashed threshold, status colors)
Graphs 2, 4 and 5 read a RunView (run_view.py), so the report and the GUI
plot the same numbers.

Colors follow the project's chart palette: status colors are reserved for
verdicts and always sit next to the verdict's name (never color alone);
magnitude uses a single blue; text uses ink tokens, never series colors.
Static PNGs because the report is Markdown -- every value is printed on the
chart itself, so nothing depends on hover.
"""

from collections import Counter
from pathlib import Path
from typing import Iterable, Optional

import matplotlib

matplotlib.use("Agg")  # headless: never opens a window
import matplotlib.pyplot as plt  # noqa: E402

SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_SECONDARY = "#52514e"
MUTED = "#898781"
GRID = "#e1e0d9"
BLUE = "#2a78d6"
BLUE_RAMP = ["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf", "#184f95", "#0d366b"]

VERDICT_ORDER = ("CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED")
VERDICT_COLORS = {
    "CONSISTENT": "#0ca30c",   # status good
    "UNCERTAIN": MUTED,        # neutral: no judgement made
    "SUSPICIOUS": "#fab219",   # status warning
    "FLAGGED": "#d03b3b",      # status critical
}


def _style(ax, title: str) -> None:
    ax.set_facecolor(SURFACE)
    ax.figure.set_facecolor(SURFACE)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(colors=INK_SECONDARY, length=0, labelsize=10)
    # Title pinned to the FIGURE's left edge, so long tick labels can't push it out of frame.
    ax.figure.suptitle(title, x=0.02, ha="left", color=INK, fontsize=13, fontweight="bold")


def _save(fig, path: Path) -> Path:
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)
    return path


def render_verdict_chart(verdicts: Iterable[str], path: Path) -> Path:
    counts = Counter(verdicts)
    values = [counts.get(v, 0) for v in VERDICT_ORDER]
    fig, ax = plt.subplots(figsize=(7, 3.6), dpi=150)
    _style(ax, f"Session verdicts ({sum(values)} sessions)")
    ax.bar(range(len(VERDICT_ORDER)), values, width=0.56, color=[VERDICT_COLORS[v] for v in VERDICT_ORDER],
           linewidth=0)
    top = max(values + [1])
    for i, value in enumerate(values):
        ax.text(i, value + top * 0.03, str(value), ha="center", va="bottom", color=INK, fontsize=11)
    ax.set_xticks(range(len(VERDICT_ORDER)), VERDICT_ORDER)
    ax.set_xlim(-0.6, len(VERDICT_ORDER) - 0.4)
    ax.set_ylim(0, top * 1.18)
    ax.set_yticks([])
    return _save(fig, path)


def render_failed_checks_chart(failed_check_names: Iterable[str], path: Path) -> Optional[Path]:
    """One bar per check that failed at least once (drift events included)."""
    counts = Counter(failed_check_names).most_common()
    if not counts:
        return None
    names = [name for name, _ in counts][::-1]
    values = [n for _, n in counts][::-1]
    fig, ax = plt.subplots(figsize=(7.5, 0.5 * len(names) + 1.4), dpi=150)
    _style(ax, "Most frequently failed checks")
    ax.barh(range(len(names)), values, height=0.56, color=BLUE, linewidth=0)
    top = max(values)
    for i, value in enumerate(values):
        ax.text(value + top * 0.02, i, str(value), va="center", color=INK, fontsize=10)
    ax.set_yticks(range(len(names)), names)
    ax.set_ylim(-0.6, len(names) - 0.4)
    ax.set_xlim(0, top * 1.15)
    ax.set_xticks([])
    ax.spines["bottom"].set_visible(False)
    ax.set_xlabel("failing flows / drift events", color=MUTED, fontsize=9)
    return _save(fig, path)


def render_confusion_matrix(tp: int, fp: int, tn: int, fn: int, path: Path, title: str) -> Path:
    grid = [[tp, fn], [fp, tn]]
    peak = max(tp, fp, tn, fn, 1)
    fig, ax = plt.subplots(figsize=(4.8, 4.0), dpi=150)
    _style(ax, title)
    ax.spines["bottom"].set_visible(False)
    for r, row in enumerate(grid):
        for c, value in enumerate(row):
            shade = BLUE_RAMP[min(len(BLUE_RAMP) - 1, round(value / peak * (len(BLUE_RAMP) - 1)))]
            ax.add_patch(plt.Rectangle((c, 1 - r), 0.97, 0.97, facecolor=shade, edgecolor=SURFACE, linewidth=2))
            dark = BLUE_RAMP.index(shade) >= 3
            ax.text(c + 0.485, 1 - r + 0.485, str(value), ha="center", va="center", fontsize=18,
                    color="#ffffff" if dark else INK)
    ax.set_xlim(0, 2)
    ax.set_ylim(0, 2)
    ax.set_xticks([0.485, 1.485], ["Alert", "No alert"])
    ax.set_yticks([1.485, 0.485], ["Spoofed", "Benign"])
    ax.set_xlabel("Detector", color=MUTED)
    ax.set_ylabel("Ground truth", color=MUTED)
    ax.set_aspect("equal")
    return _save(fig, path)


def _hbar(names, values, path: Path, title: str, xlabel: str) -> Path:
    names, values = list(names)[::-1], list(values)[::-1]
    fig, ax = plt.subplots(figsize=(7.5, 0.5 * len(names) + 1.4), dpi=150)
    _style(ax, title)
    ax.barh(range(len(names)), values, height=0.56, color=BLUE, linewidth=0)
    top = max(values + [1])
    for i, value in enumerate(values):
        ax.text(value + top * 0.02, i, str(value), va="center", color=INK, fontsize=10)
    ax.set_yticks(range(len(names)), names)
    ax.set_ylim(-0.6, len(names) - 0.4)
    ax.set_xlim(0, top * 1.15)
    ax.set_xticks([])
    ax.spines["bottom"].set_visible(False)
    ax.set_xlabel(xlabel, color=MUTED, fontsize=9)
    return _save(fig, path)


def render_mismatch_chart(distribution, path: Path) -> Optional[Path]:
    """Graph 2: flows per layer-pair mismatch class ("TLS/HTTP", "TCP-only", ...)."""
    items = sorted(((k, v) for k, v in dict(distribution).items() if v), key=lambda kv: (-kv[1], kv[0]))
    if not items:
        return None
    return _hbar([k for k, _ in items], [v for _, v in items], path, "Layer-pair mismatches", "flows")


def render_metrics_chart(evaluation, path: Path) -> Path:
    """Graph 3: accuracy, precision, recall, F1 on a fixed 0-1 axis."""
    names = ("Accuracy", "Precision", "Recall", "F1")
    values = [evaluation.accuracy, evaluation.precision, evaluation.recall, evaluation.f1]
    fig, ax = plt.subplots(figsize=(7, 3.6), dpi=150)
    _style(ax, "Evaluation metrics")
    ax.bar(range(len(names)), values, width=0.56, color=BLUE, linewidth=0)
    for i, value in enumerate(values):
        ax.text(i, value + 0.03, f"{value:.2f}", ha="center", va="bottom", color=INK, fontsize=11)
    ax.set_xticks(range(len(names)), names)
    ax.set_ylim(0, 1.15)
    ax.set_yticks([])
    return _save(fig, path)


def render_flow_timeline(flows, path: Path) -> Optional[Path]:
    """Graph 4: each judged flow at its capture time, one row per verdict;
    SUSPICIOUS / FLAGGED points are larger and drawn on top."""
    from datetime import datetime

    judged = [f for f in flows if f.verdict in VERDICT_COLORS]
    if not judged:
        return None
    times = [datetime.fromisoformat(f.captured_at) for f in judged]
    start = min(times)
    fig, ax = plt.subplots(figsize=(7.5, 3.2), dpi=150)
    _style(ax, f"Flows over time ({len(judged)} judged flows)")
    for order, verdict in enumerate(VERDICT_ORDER):
        xs = [(t - start).total_seconds() for t, f in zip(times, judged) if f.verdict == verdict]
        if xs:
            alert = verdict in ("SUSPICIOUS", "FLAGGED")
            ax.scatter(xs, [order] * len(xs), s=46 if alert else 18, color=VERDICT_COLORS[verdict],
                       zorder=3 if alert else 2, linewidths=0)
    ax.set_yticks(range(len(VERDICT_ORDER)), VERDICT_ORDER)
    ax.set_ylim(-0.6, len(VERDICT_ORDER) - 0.4)
    ax.grid(axis="x", color=GRID, linewidth=0.6)
    ax.set_xlabel("seconds since the first flow", color=MUTED, fontsize=9)
    return _save(fig, path)


MAX_SESSION_BARS = 40


def render_session_scores(sessions, flagged_min_score: float, path: Path) -> Optional[Path]:
    """Graph 5: one bar per session, highest score first, with the FLAGGED threshold."""
    ordered = sorted(sessions, key=lambda s: (-s.score, s.session_id))
    if not ordered:
        return None
    shown, hidden = ordered[:MAX_SESSION_BARS], len(ordered) - MAX_SESSION_BARS
    values = [s.score for s in shown]
    fig, ax = plt.subplots(figsize=(max(5, 0.32 * len(shown) + 2.5), 3.8), dpi=150)
    _style(ax, "Score per session" + (f" (top {MAX_SESSION_BARS}; +{hidden} more)" if hidden > 0 else ""))
    ax.bar(range(len(shown)), values, width=0.62, color=[VERDICT_COLORS.get(s.verdict, MUTED) for s in shown],
           linewidth=0)
    ax.axhline(flagged_min_score, color=INK_SECONDARY, linestyle="--", linewidth=1)
    ax.text(len(shown) - 0.5, flagged_min_score, f"FLAGGED \u2265 {flagged_min_score:g}", ha="right",
            va="bottom", color=INK_SECONDARY, fontsize=9)
    top = max(values + [flagged_min_score, 1])
    ax.set_ylim(0, top * 1.18)
    ax.set_xticks(range(len(shown)), [s.session_id[:6] for s in shown], rotation=90, fontsize=7)
    ax.set_xlim(-0.6, len(shown) - 0.4)
    ax.set_ylabel("score", color=MUTED, fontsize=9)
    present = [v for v in VERDICT_ORDER if any(s.verdict == v for s in shown)]
    ax.legend(handles=[plt.Rectangle((0, 0), 1, 1, color=VERDICT_COLORS[v]) for v in present], labels=present,
              loc="upper right", frameon=False, fontsize=8, ncol=len(present), bbox_to_anchor=(1, 1.02))
    return _save(fig, path)


def generate_report_charts(results, out_dir: Path, evaluation=None, view=None) -> dict[str, Path]:
    """Render every applicable chart into `out_dir`; returns {name: path}."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    charts: dict[str, Path] = {}
    results = list(results)
    if results:
        charts["verdicts"] = render_verdict_chart((r.verdict for r in results), out_dir / "verdicts.png")
        failed = [name for r in results for j in r.flow_judgements for name in j.score.failed_checks]
        failed += [c.check_name for r in results for c in r.session_checks if c.applicable and not c.passed]
        failed += [f"drift:{d.field_name}" for r in results for d in r.drift_events]
        path = render_failed_checks_chart(failed, out_dir / "failed_checks.png")
        if path is not None:
            charts["failed_checks"] = path
    if view is not None:
        optional = {
            "mismatch": render_mismatch_chart(view.statistics.get("mismatch_distribution", {}),
                                              out_dir / "mismatch.png"),
            "timeline": render_flow_timeline(view.flows, out_dir / "timeline.png"),
            "session_scores": render_session_scores(view.sessions, view.scoring.get("flagged_min_score", 40),
                                                    out_dir / "session_scores.png"),
        }
        charts.update({k: v for k, v in optional.items() if v is not None})
    if evaluation is not None:
        charts["confusion"] = render_confusion_matrix(
            evaluation.tp, evaluation.fp, evaluation.tn, evaluation.fn, out_dir / "confusion.png",
            "Detector vs ground truth")
        charts["metrics"] = render_metrics_chart(evaluation, out_dir / "metrics.png")
    return charts
