"""
Session -- a group of flows believed to belong to the same real client over
time, built up by session_grouping.py (Week 6).

A session is NOT "all flows from one IP." IP alone is never used as an
identity signal anywhere in this project (see Flow's own docstring in
flow.py) -- a session is flows that share an IP AND the same client-side
fingerprint (JA4T + JA4/JA4Q), which is what actually distinguishes one real
device from another device that merely happens to share a NAT'd address.
"""

from dataclasses import dataclass, field
from datetime import datetime

from crosslayer.models.flow_fingerprint import FlowFingerprint


@dataclass
class Session:
    session_id: str
    src_ip: str
    client_tcp_fingerprint: str   # JA4T, the TCP-layer half of the grouping key ("" for QUIC sessions)
    client_tls_fingerprint: str   # JA4 or JA4Q, the TLS-layer half of the grouping key

    flows: list[FlowFingerprint] = field(default_factory=list)

    @property
    def flow_count(self) -> int:
        return len(self.flows)

    @property
    def first_seen(self) -> datetime:
        return min(f.captured_at for f in self.flows)

    @property
    def last_seen(self) -> datetime:
        return max(f.captured_at for f in self.flows)

    def add_flow(self, bundle: FlowFingerprint) -> None:
        self.flows.append(bundle)