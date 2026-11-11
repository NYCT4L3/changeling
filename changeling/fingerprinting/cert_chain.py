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
  - Of a CA's properties only the CA flag (BasicConstraints) is enforced.
    No revocation, no name constraints, no path-length or key-usage policy,
    no certificate transparency.
  - "unverifiable" is not judged, and an attacker can aim for it: a leaf or
    a CA certificate deliberately signed with SHA-1 and naming a real root
    as its issuer cannot be told from an old honest chain. Modern clients
    refuse such certificates, so the victim's own browser objects first. This is a signature path, not a browser's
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

# Longest path followed above the leaf. Real chains have 1-3 intermediates.
MAX_CHAIN_DEPTH = 8
# How many of the certificates the server sent (beyond the leaf) are looked
# at. Real servers send 1-4. Together with the per-search memo in
# build_chain this bounds the work a hostile list can cause; certificates
# past the limit are ignored, which can only make that server's own chain
# look incomplete.
MAX_SENT_CONSIDERED = 32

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


def _is_ca(cert: x509.Certificate) -> bool:
    """Whether `cert` may issue certificates: BasicConstraints with ca=True.
    Without this test anyone holding a genuine leaf for their own domain
    (free, minutes to get) could sign a leaf for any other name with its key
    and be reported as trusted -- the signature would verify and the path
    would reach a real root. A certificate with no BasicConstraints at all
    (X.509 v1 style) is not a CA either, as in every modern client."""
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except Exception:           # no such extension, or extensions that do not parse
        return False


def build_chain(leaf: x509.Certificate, sent: list, roots: RootStore,
                at: datetime.datetime) -> Optional[ChainResult]:
    """Search for a verified path from `leaf` to a root in `roots`.

    `sent` is every OTHER certificate the server sent, in any order (servers
    do send them out of order, and some include the root itself). `at` is
    the capture time; a naive value is UTC. Returns None for a self-signed
    leaf (issuer name == subject name; the names alone decide, as in
    certificate_is_trustworthy), which is not this check's subject.

    Three rules keep a hostile certificate list from fooling or stalling
    the search (each has a test built from the attack):
      - Only a sent certificate marked as a CA is followed as an issuer
        (see _is_ca). Roots from the store are trusted as they are.
      - A sent candidate whose signature over the certificate below it
        CANNOT BE CHECKED counts as "unverifiable" only when that candidate
        is itself anchored to a trusted root. Otherwise it is ignored, as if
        it had not been sent: an interceptor who leaves out its CA
        ("incomplete", an alert) must not be able to turn that into the
        not-judged "unverifiable" by adding one decoy certificate that
        carries the CA's name and a key of another type.
      - Every signature is verified at most once and every certificate is
        expanded at most once per depth, and only the first
        MAX_SENT_CONSIDERED sent certificates are looked at. Without that,
        a few dozen same-named, mutually issued certificates make the
        search exponential.
    """
    if leaf.issuer == leaf.subject:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=datetime.timezone.utc)

    sent_count = len(sent) + 1
    sent_by_subject: dict = {}
    for cert in sent[:MAX_SENT_CONSIDERED]:
        if _is_ca(cert):
            sent_by_subject.setdefault(cert.subject.public_bytes(), []).append(cert)

    digests: dict = {}           # id(cert) -> SHA-256 (computed once)
    verdicts: dict = {}          # (cert digest, issuer digest) -> "yes" / "no" / "unverifiable"
    failures: dict = {}          # status -> end name (first seen)
    expanded: dict = {}          # (digest, used an expired intermediate) -> smallest depth expanded at
    anchored_memo: dict = {}

    def digest_of(cert: x509.Certificate) -> bytes:
        key = id(cert)
        if key not in digests:
            digests[key] = _sha256(cert)
        return digests[key]

    def issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> str:
        key = (digest_of(cert), digest_of(issuer))
        if key not in verdicts:
            verdicts[key] = _issued_by(cert, issuer)
        return verdicts[key]

    def fail(status: str, end: str) -> None:
        failures.setdefault(status, end)

    def anchored(cert: x509.Certificate, depth: int, path: frozenset) -> bool:
        """Is `cert` tied to a trusted root by links none of which is a
        signature that FAILED? (Links that cannot be checked are allowed:
        this only decides whether an unverifiable candidate is a real part
        of a public chain or a decoy.)"""
        digest = digest_of(cert)
        if digest in roots.fingerprints:
            return True
        if depth > MAX_CHAIN_DEPTH:
            return False
        if digest in anchored_memo:
            return anchored_memo[digest]
        issuer_name = cert.issuer.public_bytes()
        result = any(issued_by(cert, root) != "no" for root in roots.by_subject.get(issuer_name, ()))
        if not result:
            for candidate in sent_by_subject.get(issuer_name, ()):
                candidate_digest = digest_of(candidate)
                if candidate_digest in path or issued_by(cert, candidate) == "no":
                    continue
                if anchored(candidate, depth + 1, path | {candidate_digest}):
                    result = True
                    break
        anchored_memo[digest] = result
        return result

    def walk(cert: x509.Certificate, depth: int, visited: frozenset, expired: Optional[str]) -> bool:
        """True as soon as a fully valid trusted path exists. `expired` is
        the name of an out-of-date intermediate this path already used."""
        def reached_root() -> bool:
            if expired is None:
                return True
            fail(STATUS_EXPIRED_CHAIN, expired)
            return False

        digest = digest_of(cert)
        if digest in roots.fingerprints:
            return reached_root()
        issuer_text = cert.issuer.rfc4514_string()
        if depth > MAX_CHAIN_DEPTH:
            fail(STATUS_INCOMPLETE, issuer_text)
            return False
        # Expanding the same certificate again at the same or a greater depth
        # cannot find anything new (its failures are already recorded).
        state = (digest, expired is not None)
        if expanded.get(state, MAX_CHAIN_DEPTH + 2) <= depth:
            return False
        expanded[state] = depth
        issuer_name = cert.issuer.public_bytes()
        candidates = 0

        for root in roots.by_subject.get(issuer_name, ()):
            candidates += 1
            verdict = issued_by(cert, root)
            if verdict == "yes":
                if reached_root():
                    return True
            else:
                fail(STATUS_BAD_SIGNATURE if verdict == "no" else STATUS_UNVERIFIABLE, issuer_text)

        for candidate in sent_by_subject.get(issuer_name, ()):
            candidate_digest = digest_of(candidate)
            if candidate_digest in visited:
                continue
            verdict = issued_by(cert, candidate)
            if verdict == "unverifiable":
                if anchored(candidate, depth + 1, visited | {candidate_digest}):
                    candidates += 1
                    fail(STATUS_UNVERIFIABLE, issuer_text)
                continue                    # a decoy: as if it had not been sent
            candidates += 1
            if verdict == "no":
                fail(STATUS_BAD_SIGNATURE, issuer_text)
                continue
            if candidate_digest in roots.fingerprints:
                if reached_root():
                    return True
                continue
            if candidate.issuer == candidate.subject:
                fail(STATUS_UNKNOWN_ROOT, candidate.subject.rfc4514_string())
                continue
            used_expired = expired
            if used_expired is None and not _valid_at(candidate, at):
                used_expired = candidate.subject.rfc4514_string()
            if walk(candidate, depth + 1, visited | {candidate_digest}, used_expired):
                return True

        if candidates == 0:
            fail(STATUS_INCOMPLETE, issuer_text)
        return False

    if walk(leaf, 1, frozenset({digest_of(leaf)}), None):
        return ChainResult(STATUS_TRUSTED, None, sent_count)
    for status in FAILURE_PRIORITY:
        if status in failures:
            return ChainResult(status, failures[status], sent_count)
    return ChainResult(STATUS_INCOMPLETE, leaf.issuer.rfc4514_string(), sent_count)
