"""A generated certificate hierarchy for the chain-validation tests.

Everything is made in memory with `cryptography` (EC P-256, so it is fast);
no test depends on what the real root list (certifi) contains. `NOW` is the
fixed "capture time" the tests use: every certificate is valid around it
unless a test asks otherwise.
"""

import datetime
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

NOW = datetime.datetime(2026, 11, 1, 12, 0, tzinfo=datetime.timezone.utc)
YEAR = datetime.timedelta(days=365)


def name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def issue(common_name, issuer=None, *, key=None, ca=True, not_before=None, not_after=None,
          algorithm=None, san=None):
    """One certificate. `issuer` is a (certificate, key) pair; None = self-signed.
    Returns (certificate, private key)."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    issuer_name = issuer[0].subject if issuer else name(common_name)
    signing_key = issuer[1] if issuer else key
    builder = (
        x509.CertificateBuilder().subject_name(name(common_name)).issuer_name(issuer_name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(not_before or NOW - YEAR).not_valid_after(not_after or NOW + YEAR)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    return builder.sign(signing_key, algorithm or hashes.SHA256()), key


@dataclass
class Hierarchy:
    root: x509.Certificate
    root_key: object
    intermediate: x509.Certificate
    intermediate_key: object
    leaf: x509.Certificate
    leaf_key: object


def make_hierarchy(prefix: str = "Test", *, intermediate_not_after=None, host: str = "site.example") -> Hierarchy:
    """root -> intermediate -> leaf, all valid at NOW unless
    `intermediate_not_after` says the intermediate ended earlier."""
    root, root_key = issue(f"{prefix} Root")
    intermediate, intermediate_key = issue(f"{prefix} Intermediate", (root, root_key),
                                           not_after=intermediate_not_after)
    leaf, leaf_key = issue(host, (intermediate, intermediate_key), ca=False, san=host)
    return Hierarchy(root, root_key, intermediate, intermediate_key, leaf, leaf_key)


def forged_ca_named_like(real: x509.Certificate):
    """An attacker's self-signed CA carrying `real`'s exact subject name but
    its own key."""
    return issue(real.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value)


def der(certificate: x509.Certificate) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding
    return certificate.public_bytes(Encoding.DER)


def tls12_certificate_record(ders: list) -> bytes:
    """A TLS 1.2 Certificate handshake message in one record."""
    entries = b"".join(len(d).to_bytes(3, "big") + d for d in ders)
    body = len(entries).to_bytes(3, "big") + entries
    handshake = b"\x0b" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake


def tls13_certificate_body(ders: list, extensions: bytes = b"") -> bytes:
    """A TLS 1.3 Certificate message BODY; every entry carries `extensions`."""
    entries = b"".join(len(d).to_bytes(3, "big") + d + len(extensions).to_bytes(2, "big") + extensions for d in ders)
    return b"\x00" + len(entries).to_bytes(3, "big") + entries
