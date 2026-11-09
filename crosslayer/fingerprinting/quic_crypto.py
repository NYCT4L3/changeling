"""
QUIC Initial-packet cryptography (RFC 9001 Sections 5.1-5.4).

QUIC Initial packets ARE encrypted, but with a key derived PUBLICLY from the
packet's own Destination Connection ID (DCID) and a fixed, published salt --
not a secret negotiated between client and server. This is intentional (RFC
9001 Section 5.2): Initial packets need to stay inspectable by network
observers before any real secret exists yet. That public derivability is
exactly what makes JA4Q possible without "breaking into" anything -- anyone
with the DCID (visible in plaintext in every Initial packet's header) can
derive the same keys we do here.

This module implements the three steps needed to go from "raw Initial packet
bytes" to "decrypted TLS ClientHello bytes":
  1. Derive the client's Initial secret, then its packet-protection key/iv
     and header-protection key, from the DCID alone (HKDF: RFC 5869 Extract,
     plus TLS 1.3's HKDF-Expand-Label framing reused by QUIC -- RFC 8446
     Section 7.1, RFC 9001 Section 5.1).
  2. Remove header protection to recover the real first byte and packet
     number (RFC 9001 Section 5.4).
  3. AEAD-decrypt (AES-128-GCM) the payload using the recovered packet
     number (RFC 9001 Section 5.3).

Scope: QUIC version 1 only -- the salt, label strings, and AEAD algorithm
below are all version-1-specific (see quic_parser.py's scope note on v2).
"""

import hashlib
import hmac
from typing import Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# RFC 9001 Section 5.2 -- fixed, public salt for QUIC v1 Initial packets.
# This is not a secret; it's published in the RFC itself.
INITIAL_SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

_HASH_LEN = hashlib.sha256().digest_size  # 32 bytes


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract using SHA-256: HMAC-Hash(salt, IKM)."""
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(secret: bytes, label: str, length: int) -> bytes:
    """TLS 1.3's HKDF-Expand-Label (RFC 8446 Section 7.1), as reused by QUIC
    (RFC 9001 Section 5.1) with an empty Context. Builds the HkdfLabel
    structure, then runs RFC 5869 HKDF-Expand against it. Every length this
    module needs (16, 12, or 32 bytes) fits in a single HMAC block, so only
    T(1) is computed -- the general multi-block HKDF-Expand loop isn't needed
    here."""
    full_label = b"tls13 " + label.encode("ascii")
    hkdf_label = (
        length.to_bytes(2, "big")
        + len(full_label).to_bytes(1, "big")
        + full_label
        + (0).to_bytes(1, "big")  # empty Context
    )
    t = hmac.new(secret, hkdf_label + b"\x01", hashlib.sha256).digest()
    return t[:length]


def derive_initial_secrets(dcid: bytes) -> tuple[bytes, bytes]:
    """Derive (client_initial_secret, server_initial_secret) from a packet's
    Destination Connection ID alone -- no prior knowledge of the connection
    is needed, which is the entire point (RFC 9001 Section 5.2). JA4Q only
    needs the client side, but both are derived here since they come from
    one shared HKDF-Extract step."""
    initial_secret = hkdf_extract(INITIAL_SALT_V1, dcid)
    client_initial_secret = hkdf_expand_label(initial_secret, "client in", _HASH_LEN)
    server_initial_secret = hkdf_expand_label(initial_secret, "server in", _HASH_LEN)
    return client_initial_secret, server_initial_secret


def derive_packet_protection_keys(secret: bytes) -> tuple[bytes, bytes, bytes]:
    """From a client/server initial secret, derive (key, iv, hp):
    key = AEAD key (16 bytes, AES-128), iv = AEAD nonce base (12 bytes),
    hp = header-protection key (16 bytes, AES-128). RFC 9001 Section 5.1."""
    key = hkdf_expand_label(secret, "quic key", 16)
    iv = hkdf_expand_label(secret, "quic iv", 12)
    hp = hkdf_expand_label(secret, "quic hp", 16)
    return key, iv, hp


def _header_protection_mask(hp_key: bytes, sample: bytes) -> bytes:
    """RFC 9001 Section 5.4.3: for AES-based ciphers, the mask is the first 5
    bytes of AES-ECB-Encrypt(hp_key, sample). This is a single AES block
    encryption used purely as a keystream generator (the "sample" acts like a
    nonce) -- not real ECB-mode bulk encryption, so there's no block-reuse
    weakness here despite the mode name."""
    encryptor = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()
    return encryptor.update(sample) + encryptor.finalize()


def remove_header_protection(
    raw: bytes, header_end: int, hp_key: bytes
) -> Optional[tuple[int, int, int]]:
    """Unmask the protected low 4 bits of the first byte and the
    variable-length packet number, per RFC 9001 Section 5.4.

    `header_end` is the offset (from quic_parser.parse_quic_initial_header)
    where the still-protected packet number field begins.

    Returns (unprotected_first_byte, packet_number, pn_length), or None if
    there isn't enough data left in the packet to take a sample.
    """
    # RFC 9001 Section 5.4.2: the sample starts 4 bytes into the packet
    # number field -- enough to skip past the longest possible packet number
    # (4 bytes), since the real length isn't known until AFTER unmasking.
    sample_offset = header_end + 4
    sample = raw[sample_offset:sample_offset + 16]
    if len(sample) < 16:
        return None

    mask = _header_protection_mask(hp_key, sample)

    protected_first_byte = raw[0]
    # Long-header packets (Initial always is one) only protect the low 4
    # bits -- reserved bits + packet-number-length. Short-header packets
    # protect 5 bits instead, but this module only ever handles Initial
    # packets, so the 4-bit case is the only one implemented.
    first_byte = protected_first_byte ^ (mask[0] & 0x0F)
    pn_length = (first_byte & 0x03) + 1

    protected_pn_bytes = raw[header_end:header_end + pn_length]
    if len(protected_pn_bytes) < pn_length:
        return None
    unmasked = bytes(b ^ m for b, m in zip(protected_pn_bytes, mask[1:1 + pn_length]))
    packet_number = int.from_bytes(unmasked, "big")

    return first_byte, packet_number, pn_length


def _nonce(iv: bytes, packet_number: int) -> bytes:
    """RFC 9001 Section 5.3: left-pad the packet number with zeros to the
    IV's length, then XOR with the IV, to get the per-packet AEAD nonce."""
    pn_bytes = packet_number.to_bytes(len(iv), "big")
    return bytes(a ^ b for a, b in zip(iv, pn_bytes))


def decrypt_initial_payload(
    raw: bytes,
    header_end: int,
    pn_length: int,
    packet_number: int,
    unprotected_first_byte: int,
    total_length: int,
    key: bytes,
    iv: bytes,
) -> Optional[bytes]:
    """AES-128-GCM-decrypt the Initial packet's payload (RFC 9001 Section
    5.3). Returns the decrypted frame bytes (PADDING/CRYPTO/etc. frames --
    quic_fingerprint.py walks these looking for the ClientHello), or None on
    any decryption/authentication failure.

    The associated data (AAD) authenticated alongside the ciphertext is the
    full header with its REAL (unprotected) first byte and REAL packet
    number substituted back in -- a receiver authenticates the header as the
    sender meant it, not as it looked on the wire while still protected.
    `total_length` is the Length field from the long header: it covers the
    packet number PLUS the payload, so the ciphertext length is
    total_length - pn_length.
    """
    header_with_real_bytes = (
        bytes([unprotected_first_byte]) + raw[1:header_end] + packet_number.to_bytes(pn_length, "big")
    )

    ciphertext_start = header_end + pn_length
    ciphertext_len = total_length - pn_length
    if ciphertext_len < 0:
        return None
    ciphertext = raw[ciphertext_start:ciphertext_start + ciphertext_len]
    if len(ciphertext) < ciphertext_len:
        return None

    nonce = _nonce(iv, packet_number)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, header_with_real_bytes)
    except Exception:
        return None
    