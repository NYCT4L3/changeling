"""The database-free checks that work on encrypted traffic without a key log."""

import datetime

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP

from crosslayer.capture.flow_manager import create_flows
from crosslayer.detection.consistency import (
    check_client_ttl_is_stable,
    check_grease_usage_is_consistent,
    check_server_choice_within_client_offer,
    check_sni_destination_matches_dns,
    check_tls13_offer_is_coherent,
)
from crosslayer.fingerprinting.bundle import build_flow_fingerprints
from crosslayer.models.flow_fingerprint import FlowFingerprint

GREASE = 0x0A0A
CHROME_LIKE = dict(
    client_cipher_suites=[GREASE, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F],
    client_extension_types=[GREASE, 0x0000, 0x0017, 0x000A, 0x000D, 0x0010, 0x002B, 0x0033, 0x002D, 0xFF01],
    client_supported_versions=[GREASE, 0x0304, 0x0303],
    client_supported_groups=[GREASE, 0x001D, 0x0017],
    alpn_offered=["h2", "http/1.1"],
)


def _bundle(**overrides) -> FlowFingerprint:
    base = dict(flow_id="f", protocol="tcp", captured_at=datetime.datetime(2026, 1, 1), src_ip="10.0.0.1",
                dst_ip="93.184.216.34", **CHROME_LIKE)
    base.update(overrides)
    return FlowFingerprint(**base)


# --- server choice -----------------------------------------------------------

def test_server_choice_passes_for_a_normal_tls13_handshake():
    r = check_server_choice_within_client_offer(_bundle(server_cipher_suite=0x1301, server_selected_version=0x0304,
                                                        server_extension_types=[0x002B, 0x0033]))
    assert r.applicable and r.passed and r.layers == ()  # layers are attached by run_all_checks


def test_server_choosing_an_unoffered_cipher_is_critical():
    r = check_server_choice_within_client_offer(_bundle(server_cipher_suite=0x009C, server_selected_version=0x0303,
                                                        server_extension_types=[]))
    assert r.applicable and not r.passed and r.severity == "critical"
    assert any("0x009c" in v for v in r.evidence["violations"])


def test_server_extension_or_alpn_outside_the_offer_fails():
    r = check_server_choice_within_client_offer(_bundle(server_cipher_suite=0x1301, server_selected_version=0x0304,
                                                        server_extension_types=[0x002B, 0x0015],
                                                        alpn_selected="spdy/3"))
    assert not r.passed and len(r.evidence["violations"]) == 2


def test_tls13_version_with_a_tls12_cipher_fails():
    r = check_server_choice_within_client_offer(_bundle(server_cipher_suite=0xC02F, server_selected_version=0x0304,
                                                        server_extension_types=[0x002B]))
    assert not r.passed


def test_renegotiation_info_is_allowed_when_the_client_sent_the_scsv():
    r = check_server_choice_within_client_offer(_bundle(
        client_cipher_suites=[0xC02F, 0x00FF], client_extension_types=[0x0000], client_supported_versions=None,
        server_cipher_suite=0xC02F, server_selected_version=0x0303, server_extension_types=[0xFF01]))
    assert r.passed


def test_server_choice_not_applicable_without_a_server_hello():
    assert not check_server_choice_within_client_offer(_bundle()).applicable


# --- TLS 1.3 coherence ----------------------------------------------------------

def test_complete_tls13_offer_is_coherent():
    r = check_tls13_offer_is_coherent(_bundle())
    assert r.applicable and r.passed


def test_tls13_offer_without_key_share_or_tls13_ciphers_is_incoherent():
    r = check_tls13_offer_is_coherent(_bundle(client_cipher_suites=[0xC02F],
                                              client_extension_types=[0x0000, 0x002B]))
    assert not r.passed and len(r.evidence["violations"]) >= 2


def test_only_tls13_ciphers_without_supported_versions_is_incoherent():
    r = check_tls13_offer_is_coherent(_bundle(client_cipher_suites=[0x1301], client_supported_versions=None))
    assert r.applicable and not r.passed


def test_tls12_only_client_is_not_applicable():
    r = check_tls13_offer_is_coherent(_bundle(client_cipher_suites=[0xC02F], client_supported_versions=None,
                                              client_extension_types=[0x0000]))
    assert not r.applicable


# --- GREASE ---------------------------------------------------------------------

def test_grease_in_both_ciphers_and_extensions_passes():
    assert check_grease_usage_is_consistent(_bundle()).passed


def test_grease_only_in_ciphers_fails_minor():
    r = check_grease_usage_is_consistent(_bundle(client_extension_types=[0x0000, 0x002B, 0x0033]))
    assert r.applicable and not r.passed and r.severity == "minor"


def test_no_grease_at_all_is_not_applicable():
    r = check_grease_usage_is_consistent(_bundle(client_cipher_suites=[0x1301], client_extension_types=[0x002B],
                                                 client_supported_versions=[0x0304], client_supported_groups=[0x001D]))
    assert not r.applicable


# --- TTL ------------------------------------------------------------------------

def test_stable_ttl_passes_and_jumping_ttl_fails():
    assert check_client_ttl_is_stable(_bundle(originator_ttls=[57, 56], originator_packet_count=8)).passed
    r = check_client_ttl_is_stable(_bundle(originator_ttls=[57, 121], originator_packet_count=8))
    assert r.applicable and not r.passed and r.evidence["spread"] == 64


def test_zero_hop_ttl_is_inapplicable():
    # Captured on the client (or its first-hop router): every packet still has
    # the OS's initial TTL, so stability is meaningless.
    for initial in (64, 128, 255):
        r = check_client_ttl_is_stable(_bundle(originator_ttls=[initial], originator_packet_count=8))
        assert not r.applicable
        assert r.evidence["zero_hop"] is True


def test_mixed_initial_ttls_are_still_judged():
    # Two different OS stacks speaking as one client, both zero hops away.
    r = check_client_ttl_is_stable(_bundle(originator_ttls=[64, 128], originator_packet_count=8))
    assert r.applicable and not r.passed


def test_ttl_check_needs_two_client_packets():
    assert not check_client_ttl_is_stable(_bundle(originator_ttls=[64], originator_packet_count=1)).applicable


# --- DNS ------------------------------------------------------------------------

def test_sni_destination_check():
    ok = check_sni_destination_matches_dns(_bundle(sni="example.com", dns_answers_for_sni=["93.184.216.34"]))
    bad = check_sni_destination_matches_dns(_bundle(sni="example.com", dns_answers_for_sni=["1.2.3.4"]))
    assert ok.applicable and ok.passed
    assert bad.applicable and not bad.passed
    assert not check_sni_destination_matches_dns(_bundle(sni="example.com")).applicable


def _dns_pair(t, answer_ip):
    q = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=40000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    r = IP(src="8.8.8.8", dst="10.0.0.1") / UDP(sport=53, dport=40000) / DNS(
        qr=1, qd=DNSQR(qname="example.com"),
        an=[DNSRR(rrname="example.com", type="CNAME", rdata="edge.cdn.net"),
            DNSRR(rrname="edge.cdn.net", type="A", rdata=answer_ip)])
    q, r = IP(bytes(q)), IP(bytes(r))
    q.time, r.time = t, t + 0.01
    return [q, r]


def _tls_flow_packets(t, sni_hello: bytes):
    syn = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=50000, dport=443, flags="S", seq=99)
    hello = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=50000, dport=443, flags="PA", seq=100) / sni_hello
    syn.time, hello.time = t, t + 0.01
    return [syn, hello]


def _client_hello(sni: str) -> bytes:
    import struct
    name = sni.encode()
    entry = bytes([0]) + struct.pack("!H", len(name)) + name
    sni_ext = struct.pack("!HH", 0, len(entry) + 2) + struct.pack("!H", len(entry)) + entry
    body = b"\x03\x03" + b"\x01" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + \
        struct.pack("!H", len(sni_ext)) + sni_ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def test_bundles_get_dns_answers_received_before_the_connection_only():
    before = _dns_pair(100.0, "93.184.216.34") + _tls_flow_packets(101.0, _client_hello("example.com"))
    bundles = build_flow_fingerprints(create_flows(before).values())
    tls = next(b for b in bundles if b.sni)
    assert tls.dns_answers_for_sni == ["93.184.216.34"]

    after = _tls_flow_packets(100.0, _client_hello("example.com")) + _dns_pair(105.0, "1.2.3.4")
    tls = next(b for b in build_flow_fingerprints(create_flows(after).values()) if b.sni)
    assert tls.dns_answers_for_sni is None   # a later lookup says nothing about this connection


def _dns_pair_ttl(t, answer_ip, ttl, client="10.0.0.1"):
    q = IP(src=client, dst="8.8.8.8") / UDP(sport=40000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    r = IP(src="8.8.8.8", dst=client) / UDP(sport=53, dport=40000) / DNS(
        qr=1, qd=DNSQR(qname="example.com"),
        an=[DNSRR(rrname="example.com", type="CNAME", rdata="edge.cdn.net", ttl=ttl + 100),
            DNSRR(rrname="edge.cdn.net", type="A", rdata=answer_ip, ttl=ttl)])
    q, r = IP(bytes(q)), IP(bytes(r))
    q.time, r.time = t, t + 0.01
    return [q, r]


def _sni_bundle(packets):
    return next(b for b in build_flow_fingerprints(create_flows(packets).values()) if b.sni)


def test_expired_dns_answer_is_not_used_against_the_connection():
    """Cached-DNS regression: a lookup whose TTL ran out long before the
    connection says nothing about where the client should connect now."""
    stale = _dns_pair_ttl(100.0, "1.2.3.4", ttl=30) + _tls_flow_packets(100.0 + 30 + 61 + 5, _client_hello("example.com"))
    tls = _sni_bundle(stale)
    assert tls.dns_answers_for_sni is None
    assert not check_sni_destination_matches_dns(tls).applicable

    fresh = _dns_pair_ttl(100.0, "1.2.3.4", ttl=300) + _tls_flow_packets(200.0, _client_hello("example.com"))
    result = check_sni_destination_matches_dns(_sni_bundle(fresh))
    assert result.applicable and not result.passed          # fresh answer, other address: still caught


def test_chain_ttl_is_the_shortest_record():
    from crosslayer.fingerprinting.dns_correlation import collect_dns_answers
    flows = create_flows(_dns_pair_ttl(100.0, "1.2.3.4", ttl=40)).values()
    ((_when, ip, ttl),) = collect_dns_answers(flows)[("10.0.0.1", "example.com")]
    assert (ip, ttl) == ("1.2.3.4", 40)


def test_destination_from_the_clients_own_earlier_lookup_passes():
    """Cached-DNS regression: the client's latest fresh answer differs, but
    its own earlier (now expired) lookup returned the destination -- the
    address belongs to the name, the client just used a cached answer."""
    packets = (_dns_pair_ttl(10.0, "93.184.216.34", ttl=30)
               + _dns_pair_ttl(150.0, "1.2.3.4", ttl=300)
               + _tls_flow_packets(160.0, _client_hello("example.com")))
    result = check_sni_destination_matches_dns(_sni_bundle(packets))
    assert result.applicable and result.passed and "cached answer" in result.detail
    assert result.evidence["client_addresses_for_name"] == ["1.2.3.4", "93.184.216.34"]


def test_another_hosts_answer_cannot_launder_a_mismatch():
    """Attack model: someone who can forge DNS replies hands ANOTHER host
    'example.com -> fronting IP'. That must not clear this client's
    connection to the same IP."""
    packets = (_dns_pair_ttl(100.0, "93.184.216.34", ttl=300, client="10.0.0.9")   # forged, other host
               + _dns_pair_ttl(150.0, "1.2.3.4", ttl=300)                           # this client's real answer
               + _tls_flow_packets(160.0, _client_hello("example.com")))
    result = check_sni_destination_matches_dns(_sni_bundle(packets))
    assert result.applicable and not result.passed
    assert result.evidence["client_addresses_for_name"] == ["1.2.3.4"]


def test_dns_answers_of_the_other_address_family_say_nothing():
    # Regression (real Chromium capture, 2026-11-04): only the AAAA lookup went on the wire (the A answer
    # came from the local resolver's cache), the host had no global IPv6 and connected over IPv4. An
    # IPv6 answer can't say which IPv4 address the name has, so this is "no evidence", not a mismatch.
    aaaa = ["2001:4860:4826:7700::", "2001:4860:4827:7700::"]
    v4_dst = _bundle(sni="www.google.com", dst_ip="142.251.155.119", dns_answers_for_sni=aaaa,
                     dns_addresses_for_name=aaaa)
    result = check_sni_destination_matches_dns(v4_dst)
    assert not result.applicable and "IPv4" in result.detail
    # ...and the same family is still judged, in both directions
    assert not check_sni_destination_matches_dns(
        _bundle(sni="x.example", dst_ip="2001:db8::9", dns_answers_for_sni=aaaa + ["192.0.2.1"])).passed
    assert not check_sni_destination_matches_dns(
        _bundle(sni="x.example", dst_ip="198.51.100.9", dns_answers_for_sni=aaaa + ["192.0.2.1"])).passed
    mixed = check_sni_destination_matches_dns(
        _bundle(sni="x.example", dst_ip="192.0.2.1", dns_answers_for_sni=aaaa + ["192.0.2.1"]))
    assert mixed.applicable and mixed.passed and mixed.evidence["dns_answers"] == ["192.0.2.1"]
