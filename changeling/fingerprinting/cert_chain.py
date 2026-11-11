"""
Certificate path builder: does the server's certificate chain reach a
trusted root?

WHY: a TLS-intercepting proxy (mitmproxy, corporate inspection) or a forger
can mint a leaf certificate with the right name and valid dates; every
leaf-only check passes it. What it cannot do is get that leaf signed by a
certificate authority the public trusts. So we follow the signatures from
the leaf upward and report where the path ends.

HOW: `build_chain(leaf, sent, roots, at)` searches upward from the leaf.
At each certificate it looks for its issuer BY NAME first (the trusted roots,
then the other certificates the server sent) and then VERIFIES THE SIGNATURE
with the candidate's public key (`verify_directly_issued_by`). A name match
alone never counts: an attacker can copy a trusted root's name onto their
own CA for free, and only the signature tells the two apart. Every candidate
is tried, because real chains carry cross-signed intermediates (two
certificates with one name and key, issued by different roots).

    trusted        a verified path reaches a trusted root
    unknown_root   the best path ends at a self-signed CA that is not trusted
    expired_chain  the only verified path to a trusted root uses an
                   intermediate that was not valid at capture time
    bad_signature  a certificate with the issuer's name exists, this kind of
                   signature can be verified, and it does not verify
    unverifiable   the library cannot verify the signature at all
    incomplete     nobody named as the issuer was sent, and it is no root

When several failures apply (different candidate paths end differently) the
most specific one is reported, in the order above.

This module is PURE: no I/O, no globals, only `cryptography` and the
standard library. The root list is passed in as a `RootStore`
(root_store.py builds the real one from certifi; the tests build their own),
so this file holds no outside knowledge itself.

LIMITS -- what a result does and does not mean:
  - The root list is today's, not the capture day's. consistency.py therefore
    judges a FAILURE only when the capture is within a year of the list's
    date; `trusted` holds at any age.
  - Within that window, a root removed from the list since the capture, or
    an honest but misconfigured server that omits its intermediate, reads as
    a failure. (A browser often hides the second case by fetching or caching
    the intermediate; a passive tool cannot fetch anything.)
  - An interceptor whose CA IS in the public list, or who holds a mis-issued
    certificate from one, is `trusted`. So is anyone the public CAs would
    issue to: this proves a public CA vouched for the leaf, nothing more.
  - No revocation, no name constraints, no path-length or key-usage policy,
    no certificate transparency. This is a signature path, not a browser's
    full policy verifier (deliberately: see docs/architecture.md).
  - SHA-1 signatures and explicit-parameter EC keys cannot be verified by
    the library: `unverifiable`, which is not judged -- never
    `bad_signature`, which would accuse the server of forgery.
  - The leaf's own dates are not judged here (certificate_is_trustworthy
    does that); only the intermediates a path relies on are.
  - A self-signed leaf gets no result (None): certificate_is_trustworthy
    already fails it, and "its chain is itself" says nothing more.
"""

import datetime
from dataclasses import dataclass, field
from typing import Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes

# Longest path followed above the leaf. Real chains have 1-3 intermediates;
# the limit only stops a hostile server making us verify signatures forever.
MAX_CHAIN_DEPTH = 8

STATUS_TRUSTED = "trusted"
STATUS_UNKNOWN_ROOT = "unknown_root"
STATUS_EXPIRED_CHAIN = "expired_chain"
STATUS_BAD_SIGNATURE = "bad_signature"
STATUS_UNVERIFIABLE = "unverifiable"
STATUS_INCOMPLETE = "incomplete"

# Most specific first: the one reported when candidate paths end differently.
FAILURE_PRIORITY = (STATUS_UNKNOWN_ROOT, STATUS_EXPIRED_CHAIN, STATUS_BAD_SIGNATURE,
                    STATUS_UNVERIFIABLE, STATUS_INCOMPLETE)
ALL_STATUSES = (STATUS_TRUSTED,) + FAILURE_PRIORITY


def _sha256(cert: x509.Certificate) -> bytes:
    return cert.fingerprint(hashes.SHA256())


@dataclass(frozen=True)
class RootStore:
    """The trusted roots, indexed for the search: by subject name (DER
    bytes, so the comparison is exact) and by SHA-256. `version` and `date`
    describe where the list came from (certifi's version IS its date) and
    are recorded with every run, because two machines with different lists
    can honestly disagree about one capture."""
    by_subject: dict = field(default_factory=dict)        # subject DER -> [x509.Certificate]
    fingerprints: frozenset = frozenset()                 # SHA-256 of every root
    version: Optional[str] = None
    date: Optional[datetime.date] = None

    @classmethod
    def from_certificates(cls, certs, version: Optional[str] = None,
                          date: Optional[datetime.date] = None) -> "RootStore":
        by_subject: dict = {}
        for cert in certs:
            by_subject.setdefault(cert.subject.public_bytes(), []).append(cert)
        return cls(by_subject, frozenset(_sha256(cert) for cert in certs), version, date)

    def __len__(self) -> int:
        return len(self.fingerprints)


@dataclass(frozen=True)
class ChainResult:
    status: str                 # one of ALL_STATUSES
    end: Optional[str]          # RFC 4514 name where the path stopped (failures only)
    sent_count: int             # certificates the server sent, leaf included


def _verify(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    cert.verify_directly_issued_by(issuer)


def _issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> str:
    """"yes" / "no" / "unverifiable": did `issuer`'s key sign `cert`?
    The caller has already matched the names, so a ValueError or TypeError
    here is about the key or algorithm (explicit-parameter EC, an unsupported
    key type), not about a name mismatch."""
    try:
        _verify(cert, issuer)
    except InvalidSignature:
        return "no"
    except (UnsupportedAlgorithm, ValueError, TypeError):
        return "unverifiable"
    return "yes"


def _valid_at(cert: x509.Certificate, at: datetime.datetime) -> bool:
    return cert.not_valid_before_utc <= at <= cert.not_valid_after_utc


def build_chain(leaf: x509.Certificate, sent: list, roots: RootStore,
                at: datetime.datetime) -> Optional[ChainResult]:
    """Search for a verified path from `leaf` to a root in `roots`.

    `sent` is every OTHER certificate the server sent, in any order (servers
    do send them out of order, and some include the root itself). `at` is
    the capture time; a naive value is UTC. Returns None for a self-signed
    leaf (issuer name == subject name), which is not this check's subject.
    """
    if leaf.issuer == leaf.subject:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=datetime.timezone.utc)

    sent_by_subject: dict = {}
    for cert in sent:
        sent_by_subject.setdefault(cert.subject.public_bytes(), []).append(cert)

    failures: dict = {}          # status -> end name (first seen)

    def fail(status: str, end: str) -> None:
        failures.setdefault(status, end)

    def walk(cert: x509.Certificate, depth: int, visited: frozenset, expired: Optional[str]) -> bool:
        """True as soon as a fully valid trusted path exists. `expired` is
        the name of an out-of-date intermediate this path already used."""
        def reached_root() -> bool:
            if expired is None:
                return True
            fail(STATUS_EXPIRED_CHAIN, expired)
            return False

        if _sha256(cert) in roots.fingerprints:
            return reached_root()
        issuer_text = cert.issuer.rfc4514_string()
        if depth > MAX_CHAIN_DEPTH:
            fail(STATUS_INCOMPLETE, issuer_text)
            return False
        issuer_name = cert.issuer.public_bytes()
        candidates = 0

        for root in roots.by_subject.get(issuer_name, ()):
            candidates += 1
            verdict = _issued_by(cert, root)
            if verdict == "yes":
                if reached_root():
                    return True
            else:
                fail(STATUS_BAD_SIGNATURE if verdict == "no" else STATUS_UNVERIFIABLE, issuer_text)

        for candidate in sent_by_subject.get(issuer_name, ()):
            digest = _sha256(candidate)
            if digest in visited:
                continue
            candidates += 1
            verdict = _issued_by(cert, candidate)
            if verdict != "yes":
                fail(STATUS_BAD_SIGNATURE if verdict == "no" else STATUS_UNVERIFIABLE, issuer_text)
                continue
            if digest in roots.fingerprints:
                if reached_root():
                    return True
                continue
            if candidate.issuer == candidate.subject:
                fail(STATUS_UNKNOWN_ROOT, candidate.subject.rfc4514_string())
                continue
            used_expired = expired
            if used_expired is None and not _valid_at(candidate, at):
                used_expired = candidate.subject.rfc4514_string()
            if walk(candidate, depth + 1, visited | {digest}, used_expired):
                return True

        if candidates == 0:
            fail(STATUS_INCOMPLETE, issuer_text)
        return False

    sent_count = len(sent) + 1
    if walk(leaf, 1, frozenset({_sha256(leaf)}), None):
        return ChainResult(STATUS_TRUSTED, None, sent_count)
    for status in FAILURE_PRIORITY:
        if status in failures:
            return ChainResult(status, failures[status], sent_count)
    return ChainResult(STATUS_INCOMPLETE, leaf.issuer.rfc4514_string(), sent_count)
