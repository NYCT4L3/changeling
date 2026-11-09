"""
Section 15 -- optional reference enrichment (Week 7).

THE ONLY module in crosslayer/detection allowed to import crosslayer.reference.

Enrichment answers a different question from detection. Detection asks "does
this flow contradict itself?" and is finished before this file runs.
Enrichment asks "does any fingerprint here match something we've documented?"
and only ever ADDS labels for a human reading the report.

Why this can't change a verdict: EnrichedResult is a frozen dataclass whose
`verdict` is a read-only property that returns the base result's verdict.
There is no field to assign and nothing in this file computes a verdict.
A novel-but-coherent client with no matching labels is therefore treated
exactly like one with matches -- no database penalty, ever.
"""

from dataclasses import dataclass
from typing import Union

from crosslayer.detection.session_scoring import SessionResult
from crosslayer.detection.spoofing_detector import DetectionResult
from crosslayer.models.flow_fingerprint import FlowFingerprint
from crosslayer.reference.reference_db import ReferenceTable

_LAYER_FIELDS = ("ja4t", "ja4", "ja4s", "ja4h", "ja4h2", "ja4q", "ja4x")


@dataclass(frozen=True)
class EnrichedResult:
    base: Union[DetectionResult, SessionResult]
    labels: tuple[tuple[str, str, str], ...]  # (layer, fingerprint, label)

    @property
    def verdict(self) -> str:
        return self.base.verdict

    def label_summary(self) -> str:
        if not self.labels:
            return "no reference matches"
        return "; ".join(f"{layer}: {label}" for layer, _fp, label in self.labels)


def _labels_for(bundles: list[FlowFingerprint], table: ReferenceTable) -> tuple[tuple[str, str, str], ...]:
    found: dict[tuple[str, str], str] = {}
    for bundle in bundles:
        for layer in _LAYER_FIELDS:
            fingerprint = getattr(bundle, layer)
            entry = table.lookup(layer, fingerprint)
            if entry is not None:
                found[(layer, fingerprint)] = entry.label
    return tuple((layer, fp, label) for (layer, fp), label in sorted(found.items()))


def enrich_flow_result(result: DetectionResult, table: ReferenceTable) -> EnrichedResult:
    return EnrichedResult(base=result, labels=_labels_for([result.bundle], table))


def enrich_session_result(result: SessionResult, bundles: list[FlowFingerprint], table: ReferenceTable) -> EnrichedResult:
    return EnrichedResult(base=result, labels=_labels_for(bundles, table))