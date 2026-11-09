"""
DNS answers seen in the SAME capture, indexed by (client IP, queried name).

Used for one visible-layer check: a client that looks up example.com and gets
back addresses A and B, then opens a TLS connection with SNI=example.com to
address C, is claiming a destination its own DNS lookup didn't point it to --
the domain-fronting / SNI-spoofing pattern, visible without decrypting
anything.

Only plain DNS over UDP/TCP port 53 is read. DoH/DoT lookups are encrypted
and simply leave the check inapplicable. Every A/AAAA record in a response's
answer section (CNAME chain included) is attributed to the name that was
QUERIED, which is the name the client will later put in its SNI.

Cached answers (the old false-positive source). A client may connect using
an answer it got before the capture started, or one another app on the same
host fetched. Two rules keep that from looking like spoofing:
  - FRESHNESS: an answer only counts while its DNS TTL (shortest in the
    chain) is still running when the connection starts, plus
    DNS_FRESHNESS_GRACE_SECONDS. An expired answer says nothing about where
    the client should connect now, so it leaves the check inapplicable.
  - THE CLIENT'S OWN LOOKUPS CLEAR IT: if the destination appears in any
    answer THIS client received for that name anywhere in the capture (any
    time, expired or not), the address belongs to the name and the
    connection is fine (`addresses_for_name`). That covers its OS cache,
    another app on the same host and a re-lookup.
    Deliberately NOT other clients' answers: an attacker who can forge DNS
    replies on the network could hand some other host "allowed.com ->
    attacker IP" and so launder its own fronted connection. (An attacker who
    can forge replies to THIS client has already won against any passive
    DNS check; the forged reply is at least in the capture for an analyst.)
What's left to fail: a client holding a fresh answer, connecting to an
address no lookup in the capture ever tied to that name. Still possible
legitimately -- e.g. a browser using DoH while the OS did a plain lookup and
got a different CDN edge -- which is why the check stays moderate.

Capture-level, not a database: the answers come from this capture only and
are attached to each FlowFingerprint before any check runs.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from scapy.layers.dns import DNS

from crosslayer.capture.flow_manager import packet_timestamp
from crosslayer.fingerprinting.packet_utils import packet_src_ip
from crosslayer.models.flow import Flow

DNS_PORT = 53
# Slack on top of a record's TTL: resolvers and browser caches round TTLs
# and Chrome keeps host-cache entries about a minute.
DNS_FRESHNESS_GRACE_SECONDS = 60
_RR_A = 1
_RR_AAAA = 28


def _packet_dst_ip(packet: Any):
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6

    if IP in packet:
        return packet[IP].dst
    if IPv6 in packet:
        return packet[IPv6].dst
    return None


def _name(value: Any) -> str:
    if isinstance(value, bytes):
        value = value.decode("ascii", errors="replace")
    return str(value).rstrip(".").lower()


def collect_dns_answers(flows: Iterable[Flow]) -> dict[tuple[str, str], list[tuple[datetime, str, int]]]:
    """(client_ip, queried_name) -> [(response_time, address, ttl_seconds), ...]
    for every A/AAAA address returned to that client in `flows`. The TTL is
    the shortest in the response's answer chain (a CNAME expiring first
    expires the whole answer). Times + TTLs let the caller keep only answers
    that arrived before a connection and were still fresh at it."""
    answers: dict[tuple[str, str], list[tuple[datetime, str, int]]] = {}
    for flow in flows:
        if DNS_PORT not in (getattr(flow, "src_port", None), getattr(flow, "dst_port", None)):
            continue
        for packet in flow.packets:
            if DNS not in packet:
                continue
            dns = packet[DNS]
            if not dns.qr or not dns.qd:
                continue
            client_ip = _packet_dst_ip(packet)
            if client_ip is None or packet_src_ip(packet) is None:
                continue
            queried = _name(dns.qd[0].qname)
            when = packet_timestamp(packet)
            addresses = answers.setdefault((client_ip, queried), [])
            records = list(dns.an or [])
            chain_ttl = min((int(getattr(rr, "ttl", 0) or 0) for rr in records), default=0)
            for rr in records:
                if getattr(rr, "type", None) in (_RR_A, _RR_AAAA):
                    addresses.append((when, str(rr.rdata), chain_ttl))
    return {key: value for key, value in answers.items() if value}


def _utc(ts: datetime) -> datetime:
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)


def answers_before(entries: list[tuple], moment: datetime) -> list[str]:
    """Distinct addresses from `entries` received at or before `moment` and
    still fresh then (TTL + DNS_FRESHNESS_GRACE_SECONDS). Entries without a
    TTL (2-tuples) only need to precede `moment`. Naive datetimes are UTC."""
    cutoff = _utc(moment)
    fresh = set()
    for entry in entries:
        ts, ip = _utc(entry[0]), entry[1]
        if ts > cutoff:
            continue
        if len(entry) > 2 and cutoff > ts + timedelta(seconds=entry[2] + DNS_FRESHNESS_GRACE_SECONDS):
            continue
        fresh.add(ip)
    return sorted(fresh)


def addresses_for_name(answers: dict, client_ip: str, name: str) -> list[str]:
    """Every address `client_ip` received for `name` anywhere in the capture
    (before or after, fresh or expired). Other clients' answers are excluded
    on purpose -- see the module docstring."""
    return sorted({entry[1] for entry in answers.get((client_ip, name), [])})
