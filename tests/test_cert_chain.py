"""The path builder: real signature verification from the leaf up to an
injected root store. One test per status, plus the shapes real servers and
real attackers produce."""

import datetime

import pytest
from cryptography.hazmat.primitives import hashes

from changeling.fingerprinting import cert_chain
from changeling.fingerprinting.cert_chain import MAX_CHAIN_DEPTH, ChainResult, RootStore, build_chain
from tests import import_scan
from tests.chain_fixtures import NOW, YEAR, forged_ca_named_like, issue, make_hierarchy


@pytest.fixture(scope="module")
def h():
    return make_hierarchy()


@pytest.fixture(scope="module")
def roots(h):
    return RootStore.from_certificates([h.root], version="2026.07.22", date=datetime.date(2026, 7, 22))


def test_trusted(h, roots):
    assert build_chain(h.leaf, [h.intermediate], roots, NOW) == ChainResult("trusted", None, 2)


def test_out_of_order_and_root_included(h, roots):
    result = build_chain(h.leaf, [h.root, h.intermediate], roots, NOW)
    assert result.status == "trusted" and result.sent_count == 3


def test_leaf_issued_directly_by_a_root(h, roots):
    leaf, _ = issue("direct.example", (h.root, h.root_key), ca=False)
    assert build_chain(leaf, [], roots, NOW).status == "trusted"


def test_incomplete(h, roots):
    """What mitmproxy does: only the leaf is sent, its issuer is nobody we know."""
    result = build_chain(h.leaf, [], roots, NOW)
    assert result == ChainResult("incomplete", h.leaf.issuer.rfc4514_string(), 1)


def test_unknown_root(roots):
    other = make_hierarchy("Private")
    result = build_chain(other.leaf, [other.intermediate, other.root], roots, NOW)
    assert result.status == "unknown_root" and result.end == other.root.subject.rfc4514_string()


def test_forged_ca_with_a_trusted_roots_name(h, roots):
    """Review focus 1. The attacker's CA copies a trusted root's NAME; only
    the signature tells them apart. Never "trusted"."""
    forged, forged_key = forged_ca_named_like(h.root)
    assert forged.subject == h.root.subject
    leaf, _ = issue("bank.example", (forged, forged_key), ca=False)
    not_sent = build_chain(leaf, [], roots, NOW)
    assert not_sent.status == "bad_signature" and not_sent.end == h.root.subject.rfc4514_string()
    sent = build_chain(leaf, [forged], roots, NOW)
    assert sent.status == "unknown_root"                # more specific than bad_signature

    forged_mid, forged_mid_key = issue("Test Intermediate", (forged, forged_key))
    leaf2, _ = issue("bank.example", (forged_mid, forged_mid_key), ca=False)
    assert build_chain(leaf2, [forged_mid], roots, NOW).status == "bad_signature"
    assert build_chain(leaf2, [h.intermediate], roots, NOW).status == "bad_signature"   # the real one did not sign it


def test_cross_signed_intermediate(h, roots):
    """Two certificates with the intermediate's name and key: one issued by
    an unknown root, one by the trusted root. Every candidate is tried."""
    untrusted_root, untrusted_key = issue("Old Unknown Root")
    cross, _ = issue("Test Intermediate", (untrusted_root, untrusted_key), key=h.intermediate_key)
    assert build_chain(h.leaf, [cross, untrusted_root, h.intermediate], roots, NOW).status == "trusted"
    assert build_chain(h.leaf, [h.intermediate, cross, untrusted_root], roots, NOW).status == "trusted"
    assert build_chain(h.leaf, [cross, untrusted_root], roots, NOW).status == "unknown_root"
    assert build_chain(h.leaf, [cross], roots, NOW).status == "incomplete"


def test_expired_intermediate():
    old = make_hierarchy("Old", intermediate_not_after=NOW - datetime.timedelta(days=30))
    roots = RootStore.from_certificates([old.root])
    result = build_chain(old.leaf, [old.intermediate], roots, NOW)
    assert result.status == "expired_chain" and result.end == old.intermediate.subject.rfc4514_string()
    assert build_chain(old.leaf, [old.intermediate], roots, NOW - datetime.timedelta(days=60)).status == "trusted"


def test_unverifiable_signature(h, roots, monkeypatch):
    """A signature the library cannot check (SHA-1 in the 2013-2014 samples,
    explicit-parameter EC keys) is its own status -- never bad_signature,
    which would accuse the server of forgery."""
    from cryptography.exceptions import UnsupportedAlgorithm

    real = cert_chain._issued_by

    def cannot(cert, issuer):
        raise UnsupportedAlgorithm("sha1")

    monkeypatch.setattr(cert_chain, "_verify", cannot)
    assert real(h.leaf, h.intermediate) == "unverifiable"
    assert build_chain(h.leaf, [h.intermediate], roots, NOW).status == "unverifiable"
    for error in (ValueError("explicit parameters"), TypeError("key type")):
        monkeypatch.setattr(cert_chain, "_verify", lambda cert, issuer, error=error: (_ for _ in ()).throw(error))
        assert build_chain(h.leaf, [h.intermediate], roots, NOW).status == "unverifiable"


def test_depth_limit():
    root, root_key = issue("Deep Root")
    issuer, sent = (root, root_key), []
    for index in range(MAX_CHAIN_DEPTH + 2):
        issuer = issue(f"Deep Intermediate {index}", issuer)
        sent.append(issuer[0])
    leaf, _ = issue("deep.example", issuer, ca=False)
    roots = RootStore.from_certificates([root])
    assert build_chain(leaf, sent, roots, NOW).status == "incomplete"
    assert build_chain(leaf, sent[-3:], RootStore.from_certificates([sent[-4]]), NOW).status == "trusted"


def test_self_signed_leaf_has_no_result(roots):
    leaf, _ = issue("selfsigned.example", ca=False)
    assert build_chain(leaf, [], roots, NOW) is None


def test_priority_unknown_root_over_incomplete(h, roots):
    """Two candidate paths: one dead-ends (incomplete), one reaches an
    unknown root. The report names the more specific finding."""
    private = make_hierarchy("Private")
    orphan, _ = issue("Private Intermediate", (issue("Nobody")), key=private.intermediate_key)
    result = build_chain(private.leaf, [orphan, private.intermediate, private.root], roots, NOW)
    assert result.status == "unknown_root"


def test_looping_certificates_terminate(roots):
    a_key = issue("A")[1]
    b, b_key = issue("B", (issue("A", key=a_key)[0], a_key))
    a, _ = issue("A", (b, b_key), key=a_key)
    leaf, _ = issue("loop.example", (a, a_key), ca=False)
    assert build_chain(leaf, [a, b], roots, NOW).status in {"incomplete", "unknown_root"}


def test_naive_capture_time_is_utc(h, roots):
    assert build_chain(h.leaf, [h.intermediate], roots, NOW.replace(tzinfo=None)).status == "trusted"


def test_empty_root_store(h):
    assert build_chain(h.leaf, [h.intermediate, h.root], RootStore.from_certificates([]), NOW).status == "unknown_root"


def test_path_builder_is_pure():
    """Only `cryptography` and the standard library: no storage, reference,
    explanation, and no certifi (the root list is passed in)."""
    imported = import_scan.imported_modules(cert_chain.__file__)
    assert not [m for m in imported if m.startswith("changeling") or m.startswith("certifi")]


# ---------------------------------------------------------------------------
# Final-review findings
# ---------------------------------------------------------------------------

def test_a_non_ca_certificate_cannot_issue(h, roots):
    """Anyone can get a genuine leaf for their own domain. Its key must not
    be able to vouch for other names: only a certificate marked as a CA
    (BasicConstraints ca=True) is followed as an issuer."""
    forged, _ = issue("bank.example", (h.leaf, h.leaf_key), ca=False)
    result = build_chain(forged, [h.leaf, h.intermediate], roots, NOW)
    assert result.status == "incomplete" and result.end == h.leaf.subject.rfc4514_string()

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from tests.chain_fixtures import name

    bare = (x509.CertificateBuilder().subject_name(name("No Constraints")).issuer_name(h.root.subject)
            .public_key(h.leaf_key.public_key()).serial_number(7)
            .not_valid_before(NOW - YEAR).not_valid_after(NOW + YEAR).sign(h.root_key, hashes.SHA256()))
    leaf, _ = issue("bank.example", (bare, h.leaf_key), ca=False)
    assert build_chain(leaf, [bare], roots, NOW).status == "incomplete"      # no BasicConstraints at all


def test_a_decoy_certificate_cannot_turn_incomplete_into_unverifiable(h, roots):
    """The interceptor omits its CA (incomplete = alert) and adds a decoy
    carrying the CA's name with a key of another type, which the library
    cannot use to check the leaf. A candidate that cannot be verified counts
    only when it is itself anchored to a trusted root."""
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

    assert build_chain(h.leaf, [], roots, NOW).status == "incomplete"
    for key in (rsa.generate_private_key(65537, 2048), ed25519.Ed25519PrivateKey.generate()):
        algorithm = None if isinstance(key, rsa.RSAPrivateKey) else False
        decoy = _self_signed("Test Intermediate", key)
        assert build_chain(h.leaf, [decoy], roots, NOW).status == "incomplete"


def _self_signed(common_name, key):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from tests.chain_fixtures import name

    return (x509.CertificateBuilder().subject_name(name(common_name)).issuer_name(name(common_name))
            .public_key(key.public_key()).serial_number(9)
            .not_valid_before(NOW - YEAR).not_valid_after(NOW + YEAR)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256() if isinstance(key, rsa.RSAPrivateKey) else None))


def test_an_unverifiable_link_below_a_trusted_root_is_still_unverifiable(h, roots, monkeypatch):
    """The honest old-capture case must survive the decoy fix: leaf ->
    intermediate cannot be verified, but the intermediate IS anchored."""
    from cryptography.exceptions import UnsupportedAlgorithm

    real = cert_chain._verify

    def sha1_leaf(cert, issuer):
        if cert == h.leaf:
            raise UnsupportedAlgorithm("sha1")
        return real(cert, issuer)

    monkeypatch.setattr(cert_chain, "_verify", sha1_leaf)
    assert build_chain(h.leaf, [h.intermediate], roots, NOW).status == "unverifiable"


def test_a_hostile_certificate_list_cannot_stall_the_analysis(roots):
    """Two names, several certificates each, every A issued by B and every B
    by A: without a memo the search grows about 12x per added certificate
    (10 certificates took 2.6 s; 20 would run for days)."""
    import time

    a_key, b_key = issue("A")[1], issue("B")[1]
    fake_b = issue("B", key=b_key)
    fake_a = issue("A", key=a_key)
    sent = []
    for _ in range(12):
        sent.append(issue("A", (fake_b[0], b_key), key=a_key)[0])
        sent.append(issue("B", (fake_a[0], a_key), key=b_key)[0])
    leaf, _ = issue("stall.example", (fake_a[0], a_key), ca=False)
    started = time.monotonic()
    result = build_chain(leaf, sent, roots, NOW)
    assert time.monotonic() - started < 2.0
    assert result.status == "incomplete"


def test_only_the_first_certificates_of_an_absurd_list_are_considered(h, roots):
    junk = [issue(f"Junk {index}")[0] for index in range(cert_chain.MAX_SENT_CONSIDERED)]
    assert build_chain(h.leaf, [h.intermediate] + junk, roots, NOW).status == "trusted"
    late = build_chain(h.leaf, junk + [h.intermediate], roots, NOW)
    assert late.status == "incomplete" and late.sent_count == len(junk) + 2
