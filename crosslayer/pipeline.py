"""
End-to-end pipeline.

One call that runs the whole core path:
  bundles -> sessions -> session verdicts -> audit log -> explanations
          -> results database -> charts + report

Two entry points:
  run_pipeline(bundles)       takes FlowFingerprints (what the dataset and tests use)
  run_pipeline_from_flows(f)  takes assembled Flow objects and bundles them first
                              (optionally decrypting with a TLS key log)

Stays thin: every decision is made by the modules it calls. The order
matters for the project's claims and is fixed here:
  1. verdicts are computed (rules only, from `scoring`);
  2. only then are they explained -- by the local LLM (Ollama) when an `explainer` is given,
     otherwise by the rule-based text -- and stored. Neither the explainer
     nor the results database can influence step 1.

`progress` (optional) is called with a stage name -- "decide", "audit",
"explain", "remember", "report" -- as each stage starts ("audit" only with an
audit_path, "remember" only with a results_db). It receives no results and its
return value is ignored, so it cannot change a verdict; but it runs in-line, so
an exception it raises aborts the run (the GUI's callback only records the
stage name). The GUI uses it to show which stage a running analysis is in.

Optional reference enrichment is NOT part of this function: it is an add-on a
caller can apply to the returned results, so the decision path here stays
database-free. Core path: never imports crosslayer.reference.
"""

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

from crosslayer.detection.audit_log import append_result
from crosslayer.detection.scoring import DEFAULT_SCORING, ScoringConfig
from crosslayer.detection.session_grouping import group_into_sessions
from crosslayer.detection.session_scoring import SessionResult, analyze_session
from crosslayer.evaluation.metrics import EvaluationReport
from crosslayer.fingerprinting.bundle import build_flow_fingerprints
from crosslayer.models.flow_fingerprint import FlowFingerprint
from crosslayer.reporting.explanation import Explanation, explain_session
from crosslayer.reporting.report import render_report, write_report


@dataclass
class PipelineOutput:
    results: list[SessionResult] = field(default_factory=list)
    explanations: list[Explanation] = field(default_factory=list)
    report_text: str = ""
    audit_path: Optional[Path] = None
    report_path: Optional[Path] = None
    summary: str = ""                       # LLM executive summary ("" without the LLM)
    explanation_source: str = "rules"       # "llm" | "rules"
    notes: list[str] = field(default_factory=list)
    run_id: Optional[str] = None            # results-database run id, when stored
    charts: dict[str, Path] = field(default_factory=dict)

    def verdict_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for r in self.results:
            counts[r.verdict] = counts.get(r.verdict, 0) + 1
        return counts


def run_pipeline(
    bundles: list[FlowFingerprint],
    audit_path: Optional[Path] = None,
    report_path: Optional[Path] = None,
    evaluation: Optional[EvaluationReport] = None,
    now: Optional[datetime] = None,
    *,
    scoring: ScoringConfig = DEFAULT_SCORING,
    explainer: Any = None,
    results_db: Any = None,
    source: Optional[str] = None,
    keylog_used: bool = False,
    progress: Optional[Callable[[str], None]] = None,
) -> PipelineOutput:
    """`explainer`: an object with .explain(results, bundles) -> LLMReport
    (crosslayer/explanation/llm_explainer.LLMExplainer). `results_db`: an open
    crosslayer/storage/results_db.ResultsDB. Both optional."""
    def stage(name: str) -> None:
        if progress is not None:
            progress(name)

    bundles = list(bundles)
    stage("decide")
    sessions = group_into_sessions(bundles)
    results = [analyze_session(s, scoring) for s in sessions]          # 1. decide
    if audit_path is not None:
        stage("audit")
        for result in results:
            append_result(audit_path, result, now=now)

    stage("explain")
    notes: list[str] = []                                                # 2. explain
    summary, source_kind = "", "rules"
    if explainer is not None:
        report = explainer.explain(results, bundles)
        explanations, summary, source_kind = report.explanations, report.summary, report.source
        if report.note:
            notes.append(report.note)
    else:
        explanations = [explain_session(r) for r in results]

    out = PipelineOutput(results=results, explanations=explanations, summary=summary,
                         explanation_source=source_kind, notes=notes,
                         audit_path=Path(audit_path) if audit_path else None)

    if results_db is not None:                                           # 3. remember
        stage("remember")
        out.run_id = results_db.record_run(bundles, results, source=source, keylog_used=keylog_used,
                                           scoring=scoring, explanations=explanations, now=now,
                                           summary=summary, summary_source=source_kind if summary else None)

    stage("report")
    from crosslayer.reporting.run_view import build_live_run_view  # display only; never feeds step 1

    view = build_live_run_view(out, bundles, scoring, source=source, keylog_used=keylog_used,
                               created_at=now, history_db=results_db)
    report_kwargs = dict(explanations=explanations, summary=summary, bundles=bundles, notes=notes, view=view)
    if report_path is not None:                                          # 4. report
        from crosslayer.reporting.graphs import generate_report_charts  # matplotlib only when writing a report

        report_path = Path(report_path)
        charts_dir = report_path.parent / f"{report_path.stem}_graphs"
        out.charts = generate_report_charts(results, charts_dir, evaluation, view=view)
        out.report_path = write_report(report_path, results, evaluation, now, charts=out.charts, **report_kwargs)
        out.report_text = out.report_path.read_text(encoding="utf-8")
    else:
        out.report_text = render_report(results, evaluation, now, **report_kwargs)
    return out


def run_pipeline_from_flows(flows, keylog=None, **kwargs) -> PipelineOutput:
    return run_pipeline(build_flow_fingerprints(flows, keylog), keylog_used=keylog is not None, **kwargs)
