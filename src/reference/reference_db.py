"""
Section 14 -- the OPTIONAL reference table (Week 7).

This is the one place in the project that holds "known" fingerprints, and it
is walled off on purpose. Nothing in the core detection path (consistency.py,
scoring.py, spoofing_detector.py, session_grouping.py, session_scoring.py)
imports this package -- tests/test_reference_enrichment.py checks that
mechanically. Its only consumer is detection/reference_enrichment.py, which
uses it to attach human-readable LABELS ("looks like Windows 11's TCP stack")
to a verdict that was ALREADY decided without it.

File format (JSON):
  {"version": 1, "refreshed_at": "<ISO 8601 or null>",
   "entries": [{"layer": "ja4t", "fingerprint": "...", "label": "...", "source": "..."}]}
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

SUPPORTED_VERSION = 1
KNOWN_LAYERS = frozenset({"ja4t", "ja4", "ja4s", "ja4h", "ja4h2", "ja4q", "ja4x"})


class ReferenceFormatError(ValueError):
    """The reference file is malformed -- never silently accepted."""


@dataclass(frozen=True)
class ReferenceEntry:
    layer: str
    fingerprint: str
    label: str
    source: str


@dataclass
class ReferenceTable:
    entries: dict[tuple[str, str], ReferenceEntry] = field(default_factory=dict)
    refreshed_at: Optional[str] = None

    def lookup(self, layer: str, fingerprint: Optional[str]) -> Optional[ReferenceEntry]:
        if fingerprint is None:
            return None
        return self.entries.get((layer, fingerprint))

    def __len__(self) -> int:
        return len(self.entries)

    def to_json(self) -> str:
        return json.dumps(
            {
                "version": SUPPORTED_VERSION,
                "refreshed_at": self.refreshed_at,
                "entries": [
                    {"layer": e.layer, "fingerprint": e.fingerprint, "label": e.label, "source": e.source}
                    for e in self.entries.values()
                ],
            },
            indent=2,
        )

    @classmethod
    def from_json(cls, text: str) -> "ReferenceTable":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ReferenceFormatError(f"not valid JSON: {exc}") from exc

        if not isinstance(data, dict) or data.get("version") != SUPPORTED_VERSION:
            raise ReferenceFormatError(f"expected an object with version {SUPPORTED_VERSION}")
        raw_entries = data.get("entries")
        if not isinstance(raw_entries, list):
            raise ReferenceFormatError("'entries' must be a list")

        table = cls(refreshed_at=data.get("refreshed_at"))
        for i, raw in enumerate(raw_entries):
            if not isinstance(raw, dict):
                raise ReferenceFormatError(f"entry {i} is not an object")
            missing = {"layer", "fingerprint", "label", "source"} - raw.keys()
            if missing:
                raise ReferenceFormatError(f"entry {i} missing fields: {sorted(missing)}")
            if raw["layer"] not in KNOWN_LAYERS:
                raise ReferenceFormatError(f"entry {i} has unknown layer {raw['layer']!r}")
            if not all(isinstance(raw[k], str) and raw[k] for k in ("fingerprint", "label", "source")):
                raise ReferenceFormatError(f"entry {i} has an empty or non-string field")
            entry = ReferenceEntry(raw["layer"], raw["fingerprint"], raw["label"], raw["source"])
            table.entries[(entry.layer, entry.fingerprint)] = entry
        return table

    @classmethod
    def load(cls, path: Path) -> "ReferenceTable":
        return cls.from_json(Path(path).read_text(encoding="utf-8"))