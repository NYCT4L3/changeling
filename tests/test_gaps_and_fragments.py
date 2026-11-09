"""
Robustness against imperfect captures: TCP sequence gaps (lost / uncaptured
segments) and IPv6 fragmentation.

Before: reassembly stopped at the first gap, so one lost segment hid the
rest of a connection from decryption, and IPv6 fragments were never
reassembled (only the first fragment's truncated payload was visible).
"""

import random
from datetime import datetime

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment, IPv6ExtHdrHopByHop, fragment6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from crosslayer.capture.flow_manager import create_flows
from crosslayer.capture.traffic_capture import defragment_ipv6
from crosslayer.fingerprinting.bundle import build_flow_fingerprint
from crosslayer.fingerprinting.tcp_stream import reassemble_stream
from crosslayer.fingerprinting.tls_decrypt import decrypt_flow, load_keylog
from crosslayer.fingerprinting.tls_records import find_record_boundary, iter_records, record_runs
from crosslayer.models.flow import Direction, Flow, Protocol
from tests.tls_sessions import CLIENT, make_tls_session


# ---------------------------------------------------------------------------
# TCP stream runs
# ---------------------------------------------------------------------------

def _flow_with_segments(segments):
    now = datetime.now()
    flow = Flow(flow_id="f", protocol=Protocol.TCP, src_ip="10.0.0.1", src_port=40000,
                dst_ip="10.0.0.2", dst_port=443, first_seen=now, last_seen=now)
    flow.packets.append(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=443, flags="S", seq=99))
    for seq, data in segments:
        flow.packets.append(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=443, flags="PA", seq=seq) / Raw(data))
    return flow


def test_stream_keeps_bytes_after_a_gap_as_separate_runs():
    # out of order, one retransmission, one hole (bytes 10..19 never captured)
    flow = _flow_with_segments([(120, b"CCCCC"), (100, b"AAAAAAAAAA"), (100, b"AAAAAAAAAA"), (125, b"DDDDD")])
    stream = reassemble_stream(flow, Direction.ORIGINATOR)
    assert stream.data == b"AAAAAAAAAA"          # unchanged meaning: contiguous from the start
    assert not stream.complete and stream.gap_count == 1
    assert stream.runs == ((0, b"AAAAAAAAAA"), (20, b"CCCCCDDDDD"))


def test_complete_stream_has_one_run():
    flow = _flow_with_segments([(100, b"abc"), (103, b"def")])
    stream = reassemble_stream(flow, Direction.ORIGINATOR)
    assert stream.complete and stream.runs == ((0, b"abcdef"),)


def test_record_boundary_found_after_mid_record_start():
    records = b"".join(bytes([0x17, 3, 3]) + len(p).to_bytes(2, "big") + p for p in (b"x" * 50, b"y" * 30, b"z" * 20))
    tail_of_lost_record = b"\x93\x17\x03\x03\xff\xff garbage"   # contains a fake header that doesn't chain
    data = tail_of_lost_record + records
    boundary = find_record_boundary(data)
    assert boundary == len(tail_of_lost_record)
    assert [len(r.payload) for r in iter_records(data[boundary:])] == [50, 30, 20]


def test_record_boundary_none_for_noise():
    assert find_record_boundary(bytes(random.Random(1).randrange(256) for _ in range(300))) is None


# ---------------------------------------------------------------------------
# decryption across a gap, on a real TLS session
# ---------------------------------------------------------------------------

MARKER = b"END-OF-REQUEST-MARKER"


def _drop_client_segment_at(packets, stream_offset):
    """Remove the client data segment covering `stream_offset` (relative to
    the client ISN + 1, which is what tls_sessions uses: seq 1000)."""
    for index, packet in enumerate(packets):
        if TCP in packet and packet[IP].src == CLIENT[0] and bytes(packet[TCP].payload):
            start = int(packet[TCP].seq) - 1000
            if start <= stream_offset < start + len(bytes(packet[TCP].payload)):
                return packets[:index] + packets[index + 1:]
    raise AssertionError("no segment at that offset")


def test_decryption_resumes_after_a_lost_segment(tmp_path):
    # ~40 KB request -> three TLS records of <=16 KB; drop a segment inside
    # the second one so it is lost and the third must be found by resync.
    body = b"a" * 40000 + MARKER
    request = b"POST / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test-agent/1.0\r\n\r\n" + body
    session = make_tls_session(tmp_path, version="1.3", request=request)
    flow = next(iter(create_flows(session.packets).values()))
    total = len(reassemble_stream(flow, Direction.ORIGINATOR).data)

    gapped_packets = _drop_client_segment_at(session.packets, total - 20000)
    gapped = next(iter(create_flows(gapped_packets).values()))
    stream = reassemble_stream(gapped, Direction.ORIGINATOR)
    assert stream.gap_count == 1
    assert len(record_runs(stream)) == 2

    decrypted = decrypt_flow(gapped, load_keylog(session.keylog_path))
    assert decrypted.client.gaps_resynced == 1
    assert decrypted.client.application_data.startswith(b"POST / HTTP/1.1")
    assert decrypted.client.application_data.endswith(MARKER)    # bytes after the gap were recovered

    bundle = build_flow_fingerprint(gapped, load_keylog(session.keylog_path))
    assert bundle.decrypted and bundle.http_host_header == "example.com"


# ---------------------------------------------------------------------------
# IPv6 fragments
# ---------------------------------------------------------------------------

def _big_ipv6_tcp(extra_header=None):
    payload = bytes(range(256)) * 12
    inner = TCP(sport=40000, dport=443, flags="PA", seq=1) / Raw(payload)
    base = IPv6(src="2001:db8::1", dst="2001:db8::2", hlim=57)
    if extra_header is not None:
        base = base / extra_header
    return base / IPv6ExtHdrFragment(id=0x1234) / inner, payload


def test_ipv6_fragments_reassemble_out_of_order():
    packet, payload = _big_ipv6_tcp()
    fragments = fragment6(packet, 1280)
    assert len(fragments) >= 3
    for i, f in enumerate(fragments):
        f.time = 1000.0 + i
    shuffled = [fragments[2], fragments[0]] + fragments[3:] + [fragments[1]]
    out = defragment_ipv6(shuffled)
    assert len(out) == 1
    rebuilt = out[0]
    assert IPv6ExtHdrFragment not in rebuilt
    assert rebuilt[TCP].dport == 443 and bytes(rebuilt[TCP].payload) == payload
    assert rebuilt[IPv6].hlim == 57
    assert rebuilt.time == max(f.time for f in fragments)


def test_ipv6_reassembly_keeps_link_layer_and_earlier_extension_headers():
    packet, payload = _big_ipv6_tcp(extra_header=IPv6ExtHdrHopByHop())
    fragments = [Ether(bytes(Ether() / f)) for f in fragment6(packet, 1280)]
    for f in fragments:
        f.time = 5.0
    out = defragment_ipv6(fragments)
    assert len(out) == 1 and Ether in out[0] and IPv6ExtHdrHopByHop in out[0]
    assert bytes(out[0][TCP].payload) == payload


def test_incomplete_or_overlapping_ipv6_fragments_are_left_alone():
    packet, _ = _big_ipv6_tcp()
    fragments = fragment6(packet, 1280)
    missing = [fragments[0], fragments[2]] if len(fragments) > 2 else fragments[:1]
    assert defragment_ipv6(missing) == missing

    overlap = fragments[1].copy()
    overlap[IPv6ExtHdrFragment].offset -= 1          # starts 8 bytes inside the previous fragment
    overlapping = [fragments[0], overlap] + fragments[2:]
    assert defragment_ipv6(overlapping) == overlapping


def test_ipv6_flow_sees_the_whole_payload_after_reassembly():
    packet, payload = _big_ipv6_tcp()
    out = defragment_ipv6(fragment6(packet, 1280))
    flows = create_flows(out)
    assert len(flows) == 1
    flow = next(iter(flows.values()))
    assert sum(len(bytes(p[TCP].payload)) for p in flow.packets if TCP in p) == len(payload)
