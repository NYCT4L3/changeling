"""
Run statistics (spec sections 21 and 22) -- DISPLAY ONLY, computed from a
RunView's rows (run_view.py), so the GUI and the Markdown report quote the
same numbers.

Definitions worth knowing:
  * "attributed" flows are the ones a session judged; flows the detector
    couldn't attribute to a client (mid-stream, no handshake) are counted
    separately in `unattributed_flows` and are never part of the flow verdict,
    applicable-check or mismatch counts.
  * `alert_rate` = (SUSPICIOUS + FLAGGED) / sessions that were judged (every
    verdict except UNCERTAIN). It is an ALERT rate, not a detection rate: with
    no ground-truth labels nothing says whether an alert was right. The real
    detection rate (recall) lives with the labeled evaluation.
  * `unattributed_reasons` = {"not_tls" | "midstream": n} for those flows, from
    session_grouping.unattributed_reason (only reasons with n > 0 appear).
  * `decryption.tls_flows` = flows with a TLS (JA4) or QUIC (JA4Q) ClientHello.
  * `fingerprints.seen_before` = how many of this run's distinct JA4 values
    appeared in an EARLIER run of the results database (None without one).
"""

import statistics as stats_lib
from collections import Counter
from typing import Optional

from crosslayer.detection.scoring import _tidy
from crosslayer.detection.session_grouping import unattributed_reason

VERDICTS = ("CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED")


def _round(value: Optional[float]) -> Optional[float]:
    return None if value is None else _tidy(value)


def compute_statistics(sessions, flows, *, seen_before: Optional[set] = None) -> dict:
    attributed = [f for f in flows if f.verdict is not None]
    session_counts = Counter(s.verdict for s in sessions)
    scores = [s.score for s in sessions]
    judged = sum(session_counts.get(v, 0) for v in VERDICTS if v != "UNCERTAIN")
    alerts = session_counts.get("SUSPICIOUS", 0) + session_counts.get("FLAGGED", 0)

    tls = [f for f in flows if f.ja4 or f.ja4q]
    decrypted = sum(1 for f in tls if f.decrypted)
    hellos = Counter(f.ja4 or f.ja4q for f in tls)
    top = sorted(hellos.items(), key=lambda kv: (-kv[1], kv[0]))[:5]

    def distinct(name: str) -> int:
        return len({getattr(f, name) for f in flows if getattr(f, name)})

    return {
        "flow_verdicts": dict(Counter(f.verdict for f in attributed)),
        "unattributed_flows": len(flows) - len(attributed),
        "unattributed_reasons": dict(Counter(r for r in (unattributed_reason(f) for f in flows
                                                          if f.verdict is None) if r)),
        "session_verdicts": {v: session_counts.get(v, 0) for v in VERDICTS},
        "decryption": {"decrypted": decrypted, "tls_flows": len(tls),
                       "percent": _round(decrypted / len(tls) * 100) if tls else None},
        "score": {"mean": _round(stats_lib.fmean(scores)) if scores else None,
                  "median": _round(stats_lib.median(scores)) if scores else None,
                  "max": max(scores) if scores else None},
        "applicable_checks": {str(n): c for n, c in sorted(Counter(f.applicable for f in attributed).items())},
        "mismatch_distribution": dict(Counter(f.mismatch_class for f in attributed if f.mismatch_class != "None")),
        "fingerprints": {
            "distinct_ja4": distinct("ja4"), "distinct_ja4q": distinct("ja4q"),
            "distinct_ja4t": distinct("ja4t"), "distinct_ja4h2": distinct("ja4h2"),
            "top_client_hellos": [[value, n] for value, n in top],
            "seen_before": None if seen_before is None else len(seen_before),
        },
        "alert_rate": alerts / judged if judged else None,
    }
