"""
Week 10 -- report generation.

Builds one Markdown report from session results (plus optional evaluation
metrics). Markdown is plain text, opens anywhere, and pastes into slides.

Core path: never imports changeling.reference.
"""

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from changeling.detection.session_scoring import SessionResult
from changeling.evaluation.metrics import EvaluationReport
from changeling.paths import DISPLAY_NAME
from changeling.reporting.explanation import Explanation, explain_session

VERDICT_ORDER = ("FLAGGED", "SUSPICIOUS", "UNCERTAIN", "CONSISTENT")


def _coverage(bundles) -> list[str]:
    """What the capture let the detector see -- context for every verdict."""
    bundles = list(bundles)
    if not bundles:
        return []
    tls = sum(1 for b in bundles if b.ja4 or b.ja4q)
    decrypted = sum(1 for b in bundles if b.decrypted)
    # "http3" on an undecrypted QUIC flow is only a transport label, not a readable request.
    http_visible = sum(1 for b in bundles if b.http_version_family in ("http1", "http2")
                       or (b.http_version_family == "http3" and b.ja4h))
    times = sorted(b.captured_at for b in bundles if b.captured_at is not None)
    lines = [
        "", "## What the capture showed",
        f"- Flows: {len(bundles)} ({sum(1 for b in bundles if b.protocol == 'tcp')} TCP, "
        f"{sum(1 for b in bundles if b.protocol == 'udp')} UDP)",
        f"- TLS/QUIC handshakes fingerprinted: {tls}",
        f"- Flows decrypted with a TLS key log: {decrypted}",
        f"- Flows with a readable HTTP layer: {http_visible}",
    ]
    if times:
        # Each flow's first packet: the period the capture covers, give or
        # take the length of its last flow (a bundle records no end time).
        lines.insert(2, f"- Flows began between {times[0].isoformat()} and {times[-1].isoformat()}")
    if tls and not decrypted:
        lines.append("- Without a key log the HTTP layer of encrypted flows is not visible, so verdicts on those "
                     "flows rest on the TCP/TLS/DNS checks only.")
    return lines


def _fmt(value, suffix="") -> str:
    return "n/a" if value is None else f"{value:g}{suffix}"


def _unattributed(stats: dict) -> str:
    """The count of flows no session could take, with the reason(s) from
    statistics.unattributed_reasons -- the same wording as the dashboard."""
    n, reasons = stats["unattributed_flows"], stats.get("unattributed_reasons") or {}
    not_tls, midstream = reasons.get("not_tls"), reasons.get("midstream")
    if not n:
        return str(n)
    if not_tls and midstream:
        return f"{n} ({not_tls} no TLS or QUIC handshake, {midstream} began mid-connection)"
    if not_tls:
        return f"{n} (no TLS or QUIC handshake)"
    if midstream:
        return f"{n} (began mid-connection)"
    return str(n)


def _statistics(stats: dict) -> list[str]:
    """Spec 21/22 statistics, from reporting/statistics.compute_statistics."""
    if not stats:
        return []
    dec, score, fp = stats["decryption"], stats["score"], stats["fingerprints"]
    rate = stats["alert_rate"]
    lines = ["", "## Statistics",
             f"- Flows decrypted: {dec['decrypted']} of {dec['tls_flows']} TLS/QUIC flows ({_fmt(dec['percent'], '%')})",
             f"- Unattributed flows (not judged): {_unattributed(stats)}",
             f"- Session score: mean {_fmt(score['mean'])}, median {_fmt(score['median'])}, max {_fmt(score['max'])}",
             f"- Sessions alerted -- alert rate (no labels; not a detection rate): "
             f"{'n/a' if rate is None else f'{rate * 100:.1f}%'} of judged sessions"]
    if stats["mismatch_distribution"]:
        parts = sorted(stats["mismatch_distribution"].items(), key=lambda kv: (-kv[1], kv[0]))
        lines.append("- Layer-pair mismatches (flows): " + ", ".join(f"{k} {v}" for k, v in parts))
    lines.append(f"- Distinct fingerprints: JA4 {fp['distinct_ja4']}, JA4Q {fp['distinct_ja4q']}, "
                 f"JA4T {fp['distinct_ja4t']}, JA4H2 {fp['distinct_ja4h2']}")
    if fp["seen_before"] is not None:
        lines.append(f"- JA4 values already seen in earlier runs: {fp['seen_before']} of {fp['distinct_ja4']}")
    if fp["top_client_hellos"]:
        lines.append("- Most common client hellos:")
        lines += [f"  - `{value}` x{n}" for value, n in fp["top_client_hellos"]]
    return lines


def render_report(
    results: list[SessionResult],
    evaluation: Optional[EvaluationReport] = None,
    now: Optional[datetime] = None,
    *,
    explanations: Optional[list[Explanation]] = None,
    summary: str = "",
    bundles=(),
    charts: Optional[dict] = None,
    chart_base: Optional[Path] = None,
    notes=(),
    view=None,
) -> str:
    """Markdown report. `explanations` (rule-based or LLM, matched by
    session_id) default to the rule-based ones. `charts` maps chart name ->
    PNG path; paths are written relative to `chart_base` (the report's
    folder) so the report and its graphs folder can be moved together."""
    now = now or datetime.now(timezone.utc)
    counts = Counter(r.verdict for r in results)
    by_session = {e.session_id: e for e in (explanations or [])}
    used_llm = any(e.source == "llm" for e in by_session.values())
    lines = [
        f"# {DISPLAY_NAME} Cross-Layer Fingerprint Impersonation Report",
        f"_Generated {now.isoformat()}_",
        "",
        "## Summary",
    ]
    if summary:
        lines += [summary, ""]
    source = " ".join(str(getattr(view, "source", None) or "").split())    # one line, whatever the name holds
    if source:
        lines.append(f"- Source: {source}")
    # Which trusted root list the certificate chain check used. Two machines
    # with different lists can honestly disagree about the same capture.
    root_lists = sorted({str(b.root_store_version) for b in bundles if getattr(b, "root_store_version", None)})
    if root_lists:
        lines.append(f"- Root store: certifi {', '.join(root_lists)}")
    lines.append(f"- Sessions analysed: {len(results)}")
    lines += [f"- {v}: {counts.get(v, 0)}" for v in VERDICT_ORDER]
    lines += [
        "",
        "Method: each verdict comes from checking that the TLS, TCP, HTTP, QUIC, certificate and DNS "
        "facts of the same flow agree with each other. No reference database is used to decide.",
    ]
    if used_llm:
        lines.append("Explanations were written by a local LLM (Ollama) from the detector's recorded evidence; verdicts, "
                     "scores and the listed evidence come from the rule-based detector alone.")
    for note in notes:
        lines.append(f"> Note: {note}")
    lines += _coverage(bundles)
    if view is not None:
        lines += _statistics(view.statistics)

    def rel(path: Path) -> str:
        path = Path(path)
        try:
            return path.relative_to(chart_base).as_posix() if chart_base else path.as_posix()
        except ValueError:
            return path.as_posix()

    if charts:
        lines += ["", "## Charts"]
        for name, title in (("verdicts", "Session verdicts"), ("failed_checks", "Most frequently failed checks"),
                            ("mismatch", "Layer-pair mismatches"), ("session_scores", "Score per session"),
                            ("timeline", "Flows over time"), ("confusion", "Detector vs ground truth"),
                            ("metrics", "Evaluation metrics")):
            if name in charts:
                lines += ["", f"![{title}]({rel(charts[name])})"]

    lines += ["", "## Sessions"]
    ordered = sorted(results, key=lambda r: (VERDICT_ORDER.index(r.verdict), -r.score.score, r.session_id))
    for result in ordered:
        explanation = by_session.get(result.session_id) or explain_session(result)
        lines += ["", f"### {result.session_id} - {result.verdict} (score {result.score.score})", explanation.headline]
        if explanation.narrative:
            lines += ["", explanation.narrative]
        if explanation.recommended_action:
            lines += ["", f"**Next step:** {explanation.recommended_action}"]
        if explanation.reasons:
            lines.append("")
        for reason in explanation.reasons:
            lines.append(f"- **{reason.source}** (flow {reason.flow_id}): {reason.observed}")
            lines.append(f"  - Why it matters: {reason.why}")
    if evaluation is not None:
        lines += [
            "", "## Evaluation against labeled scenarios",
            f"- Confusion matrix: TP={evaluation.tp} FP={evaluation.fp} TN={evaluation.tn} FN={evaluation.fn}",
            f"- Precision {evaluation.precision:.2f}, recall {evaluation.recall:.2f}, "
            f"false-positive rate {evaluation.false_positive_rate:.2f}, F1 {evaluation.f1:.2f}",
            f"- Abstention rate {evaluation.abstention_rate:.2f}",
            "- Note: scenarios are synthetic; this measures rule logic, not real-world accuracy.",
        ]
    return "\n".join(lines) + "\n"


def write_report(path: Path, results, evaluation=None, now=None, **kwargs) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    kwargs.setdefault("chart_base", path.parent)
    path.write_text(render_report(results, evaluation, now, **kwargs), encoding="utf-8")
    return path
