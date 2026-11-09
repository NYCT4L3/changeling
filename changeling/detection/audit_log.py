"""
Section 16 -- audit log (Week 8).

Every verdict gets one line in an append-only JSONL file recording WHAT was
decided and WHY (score, failed checks, drift events). Each record carries the
SHA-256 of the previous record, so editing, deleting or reordering any line
breaks the chain and verify_log() reports the first bad line.

Honest scope: this is tamper-EVIDENT, not tamper-proof. Someone who can
rewrite the whole file can rebuild the chain. It proves the log wasn't
casually edited, nothing more.

Core path: never imports changeling.reference.
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Union

from changeling.detection.session_scoring import SessionResult
from changeling.detection.spoofing_detector import DetectionResult

GENESIS_HASH = "0" * 64


def _digest(prev_hash: str, body: dict) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


def _body_for(result: Union[DetectionResult, SessionResult], now: datetime) -> dict:
    body = {
        "logged_at": now.isoformat(),
        "kind": "session" if isinstance(result, SessionResult) else "flow",
        "id": result.session_id if isinstance(result, SessionResult) else result.flow_id,
        "verdict": result.verdict,
        "score": result.score.score,
        "applicable_checks": result.score.applicable_count,
        "failed_checks": list(result.score.failed_checks),
    }
    if isinstance(result, SessionResult):
        body["flow_count"] = len(result.flow_judgements)
        body["drift_events"] = [
            {"flow_id": d.flow_id, "field": d.field_name, "detail": d.detail}
            for d in result.drift_events
        ]
        body["session_checks"] = [
            {"check": c.check_name, "applicable": c.applicable, "passed": c.passed, "detail": c.detail}
            for c in result.session_checks
        ]
    return body


def _last_hash(path: Path) -> str:
    if not path.exists():
        return GENESIS_HASH
    last = GENESIS_HASH
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                last = json.loads(line)["hash"]
    return last


def append_result(
    path: Path, result: Union[DetectionResult, SessionResult], now: Optional[datetime] = None
) -> dict:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    prev = _last_hash(path)
    body = _body_for(result, now or datetime.now(timezone.utc))
    record = {**body, "prev_hash": prev, "hash": _digest(prev, body)}
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True, default=str) + "\n")
    return record


def verify_log(path: Path) -> tuple[bool, Optional[int]]:
    """(True, None) if the chain is intact, else (False, first_bad_line_number)."""
    path = Path(path)
    if not path.exists():
        return True, None
    prev = GENESIS_HASH
    with path.open("rb") as handle:
        for number, raw in enumerate(handle, start=1):
            try:   # any malformed line (bad UTF-8, not an object, missing fields) breaks the chain there
                line = raw.decode("utf-8")
                if not line.strip():
                    continue
                record = json.loads(line)
                claimed_hash = record.pop("hash")
                claimed_prev = record.pop("prev_hash")
            except (ValueError, KeyError, AttributeError, TypeError):
                return False, number
            if claimed_prev != prev or _digest(prev, record) != claimed_hash:
                return False, number
            prev = claimed_hash
    return True, None


def read_log(path: Path) -> list[dict]:
    path = Path(path)
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]