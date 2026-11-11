"""
TLS decryption from an SSLKEYLOGFILE -- makes the encrypted layers of YOUR OWN
captures visible: the server's real ALPN choice (TLS 1.3 EncryptedExtensions),
the TLS 1.3 certificate, and the HTTP request riding inside the tunnel.

Why this exists: a passive observer of HTTPS sees TCP and the TLS handshake
but not HTTP, so the SNI<->Host, ALPN<->HTTP-version and User-Agent<->TLS
checks can never run on real traffic. Browsers (Chrome/Firefox with the
SSLKEYLOGFILE environment variable), curl, and Python's ssl module write a
key log of per-connection secrets; with it, those layers become comparable.

Key log format (NSS): one "<LABEL> <client_random_hex> <secret_hex>" per line.
  TLS 1.3: CLIENT_/SERVER_HANDSHAKE_TRAFFIC_SECRET, CLIENT_/SERVER_TRAFFIC_SECRET_0
  TLS 1.2: CLIENT_RANDOM (the master secret)
Entries are matched to a flow by the ClientHello's 32-byte random.

Supported cipher suites:
  TLS 1.3: all five -- AES-128/256-GCM, ChaCha20-Poly1305, AES-128-CCM, AES-128-CCM-8
  TLS 1.2: ECDHE/DHE/RSA with AES-GCM, AES-CCM / CCM-8, ChaCha20-Poly1305, and
           AES-CBC with HMAC-SHA1/SHA256/SHA384 -- both MAC-then-encrypt and
           encrypt-then-MAC (RFC 7366, used when the ServerHello echoes ext 0x0016)
Also handled:
  TLS 1.3 HelloRetryRequest -- the real ServerHello after the HRR picks the
    suite (the client random, and so the key-log entry, is unchanged).
  TLS 1.3 CompressedCertificate (RFC 8879) -- zlib and zstd built in, brotli
    when the optional `brotli` package is installed.
  TLS 1.3 KeyUpdate -- after a KeyUpdate message the sender's next records use
    application_traffic_secret_N+1 = HKDF-Expand-Label(secret_N, "traffic upd").
Not supported (documented gaps; decryption returns None/partial, never guesses):
  TLS 1.0/1.1 (different PRF; CBC with implicit IVs), TLS 1.2 renegotiation,
  QUIC packet protection (see quic_decrypt.py for that path).

References: RFC 8446 sections 4.6.3, 5.2-5.3 and 7.1-7.3 (TLS 1.3 KeyUpdate,
record protection and key schedule), RFC 5246 sections 5 and 6.2.3 / RFC 5288
/ RFC 6655 / RFC 7905 / RFC 7366 (TLS 1.2 PRF, CBC/GCM/CCM/ChaCha records,
encrypt-then-MAC).

This module only RECOVERS data; it makes no judgement. Its output feeds the
same FlowFingerprint fields the plaintext path fills, so the consistency
checks don't know or care whether a field came from plaintext or decryption.
"""

import hashlib
import hmac
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Union

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305

from changeling.fingerprinting.tls_parser import ClientHello, ServerHello, _parse_alpn_extension, parse_client_hello, parse_server_hello
from changeling.fingerprinting.tls_records import (
    CONTENT_APPLICATION_DATA,
    CONTENT_CHANGE_CIPHER_SPEC,
    CONTENT_HANDSHAKE,
    HS_CERTIFICATE,
    HS_CLIENT_HELLO,
    HS_ENCRYPTED_EXTENSIONS,
    HS_FINISHED,
    HS_KEY_UPDATE,
    HandshakeMessage,
    TLSRecord,
    find_handshake_message,
    find_server_hello_message,
    frame_handshake_messages,
    iter_records,
    record_runs,
)
from changeling.fingerprinting.tcp_stream import reassemble_stream
from changeling.fingerprinting.x509_fingerprint import read_certificate_entries
from changeling.models.flow import Direction, Flow

EXT_ALPN = 0x0010
EXT_ENCRYPT_THEN_MAC = 0x0016

# ---------------------------------------------------------------------------
# key log
# ---------------------------------------------------------------------------


@dataclass
class KeyLog:
    # label -> client_random -> secret
    entries: dict[str, dict[bytes, bytes]] = field(default_factory=dict)

    def get(self, label: str, client_random: bytes) -> Optional[bytes]:
        return self.entries.get(label, {}).get(client_random)

    def __len__(self) -> int:
        return sum(len(v) for v in self.entries.values())

    def merge(self, other: Optional["KeyLog"]) -> "KeyLog":
        """A new KeyLog with both sets of entries; `self` wins on conflicts."""
        merged = KeyLog({label: dict(by_random) for label, by_random in (other.entries if other else {}).items()})
        for label, by_random in self.entries.items():
            merged.entries.setdefault(label, {}).update(by_random)
        return merged


def parse_keylog(text: str) -> KeyLog:
    """Parse NSS key log text. Malformed lines are skipped (key logs are
    appended to by several processes and often contain partial lines)."""
    keylog = KeyLog()
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) != 3 or parts[0].startswith("#"):
            continue
        label, random_hex, secret_hex = parts
        try:
            client_random = bytes.fromhex(random_hex)
            secret = bytes.fromhex(secret_hex)
        except ValueError:
            continue
        if len(client_random) != 32:
            continue
        keylog.entries.setdefault(label, {})[client_random] = secret
    return keylog


PCAPNG_SHB = 0x0A0D0D0A
PCAPNG_DSB = 0x0000000A
DSB_TLS_KEY_LOG = 0x544C534B   # "TLSK": NSS key log text


def read_pcapng_secrets(file_path: Union[str, Path]) -> Optional[str]:
    """TLS key-log text embedded in a pcapng file, or None.

    pcapng can carry the secrets for its own traffic in Decryption Secrets
    Blocks (block type 0x0A; secrets type "TLSK" = NSS key-log text) -- what
    `editcap --inject-secrets tls,keys.log` writes, and how Wireshark and
    FoxIO's sample captures ship decryptable traffic. Several blocks are
    concatenated. Plain pcap files, and pcapng files without such blocks,
    give None. Reading stops quietly at a malformed block.

    Block layout (pcapng spec, Section 4.7): type(4) total_length(4) body
    total_length(4); DSB body = secrets_type(4) secrets_length(4) data,
    padded to 4 bytes. The byte order comes from each Section Header
    Block's byte-order magic 0x1A2B3C4D."""
    try:
        data = Path(file_path).read_bytes()
    except OSError:
        return None
    if len(data) < 12 or struct.unpack("<I", data[:4])[0] != PCAPNG_SHB:
        return None

    secrets: list[str] = []
    pos, endian = 0, "<"
    while pos + 12 <= len(data):
        block_type = struct.unpack(endian + "I", data[pos:pos + 4])[0]
        if block_type == PCAPNG_SHB:
            magic = data[pos + 8:pos + 12]
            endian = "<" if magic == b"\x4d\x3c\x2b\x1a" else ">"
        total = struct.unpack(endian + "I", data[pos + 4:pos + 8])[0]
        if total < 12 or pos + total > len(data):
            break
        if block_type == PCAPNG_DSB and total >= 20:
            secrets_type, length = struct.unpack(endian + "II", data[pos + 8:pos + 16])
            if secrets_type == DSB_TLS_KEY_LOG and 16 + length <= total:
                secrets.append(data[pos + 16:pos + 16 + length].decode("utf-8", errors="replace"))
        pos += total
    return "\n".join(secrets) if secrets else None


def embedded_keylog(pcap_path: Union[str, Path]) -> Optional[KeyLog]:
    """Key log embedded in a pcapng file's Decryption Secrets Blocks, or
    None (see read_pcapng_secrets)."""
    text = read_pcapng_secrets(pcap_path)
    keylog = parse_keylog(text) if text else None
    return keylog if keylog is not None and len(keylog) else None


def resolve_keylog(pcap_path: Union[str, Path], keylog_path: Optional[Union[str, Path]] = None,
                   use_embedded: bool = True) -> tuple[Optional[KeyLog], int]:
    """The key log to decrypt `pcap_path` with: the --keylog file (if any)
    merged with secrets embedded in the capture itself (if any, and
    `use_embedded`). Returns (keylog or None, number of embedded entries)."""
    explicit = load_keylog(keylog_path) if keylog_path else None
    embedded = embedded_keylog(pcap_path) if use_embedded else None
    embedded_count = len(embedded) if embedded is not None else 0
    if explicit is None:
        return embedded, embedded_count
    return explicit.merge(embedded), embedded_count


def load_keylog(path: Union[str, Path]) -> KeyLog:
    return parse_keylog(Path(path).read_text(encoding="utf-8", errors="replace"))


# ---------------------------------------------------------------------------
# primitives
# ---------------------------------------------------------------------------

def _hkdf_expand(secret: bytes, info: bytes, length: int, hash_fn: Callable) -> bytes:
    """RFC 5869 HKDF-Expand (multi-block)."""
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hash_fn).digest()
        out += block
        counter += 1
    return out[:length]


def hkdf_expand_label(secret: bytes, label: str, length: int, hash_fn: Callable, context: bytes = b"") -> bytes:
    """TLS 1.3 HKDF-Expand-Label (RFC 8446 section 7.1)."""
    full_label = b"tls13 " + label.encode("ascii")
    info = length.to_bytes(2, "big") + bytes([len(full_label)]) + full_label + bytes([len(context)]) + context
    return _hkdf_expand(secret, info, length, hash_fn)


def tls12_prf(secret: bytes, label: bytes, seed: bytes, length: int, hash_fn: Callable) -> bytes:
    """TLS 1.2 PRF = P_hash(secret, label + seed) (RFC 5246 section 5)."""
    seed = label + seed
    out, a = b"", seed
    while len(out) < length:
        a = hmac.new(secret, a, hash_fn).digest()
        out += hmac.new(secret, a + seed, hash_fn).digest()
    return out[:length]


def _xor_nonce(iv: bytes, seq: int) -> bytes:
    seq_bytes = seq.to_bytes(len(iv), "big")
    return bytes(a ^ b for a, b in zip(iv, seq_bytes))


def _aead(kind: str, key: bytes, tag_len: int = 16):
    if kind == "gcm":
        return AESGCM(key)
    if kind == "ccm":
        return AESCCM(key, tag_length=tag_len)
    return ChaCha20Poly1305(key)


@dataclass(frozen=True)
class Suite:
    """What decryption needs to know about a cipher suite.
    kind: "gcm" | "ccm" | "chacha" (AEAD) or "cbc" (TLS 1.2 only).
    prf_hash: TLS 1.3 HKDF hash / TLS 1.2 PRF hash.
    mac_hash/mac_len: the CBC record MAC (None/0 for AEAD)."""
    prf_hash: Callable
    key_len: int
    kind: str
    tag_len: int = 16
    mac_hash: Optional[Callable] = None
    mac_len: int = 0


_SHA256, _SHA384, _SHA1 = hashlib.sha256, hashlib.sha384, hashlib.sha1

TLS13_SUITES = {
    0x1301: Suite(_SHA256, 16, "gcm"),
    0x1302: Suite(_SHA384, 32, "gcm"),
    0x1303: Suite(_SHA256, 32, "chacha"),
    0x1304: Suite(_SHA256, 16, "ccm"),             # TLS_AES_128_CCM_SHA256
    0x1305: Suite(_SHA256, 16, "ccm", tag_len=8),  # TLS_AES_128_CCM_8_SHA256
}


def _cbc(key_len: int, mac_hash: Callable, prf_hash: Callable = _SHA256) -> Suite:
    return Suite(prf_hash, key_len, "cbc", mac_hash=mac_hash, mac_len=mac_hash().digest_size)


TLS12_SUITES = {
    # AES-GCM (RFC 5288 / 5289)
    0x009C: Suite(_SHA256, 16, "gcm"),  # RSA_WITH_AES_128_GCM_SHA256
    0x009D: Suite(_SHA384, 32, "gcm"),  # RSA_WITH_AES_256_GCM_SHA384
    0x009E: Suite(_SHA256, 16, "gcm"),  # DHE_RSA_WITH_AES_128_GCM_SHA256
    0x009F: Suite(_SHA384, 32, "gcm"),  # DHE_RSA_WITH_AES_256_GCM_SHA384
    0xC02B: Suite(_SHA256, 16, "gcm"),  # ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xC02C: Suite(_SHA384, 32, "gcm"),  # ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xC02F: Suite(_SHA256, 16, "gcm"),  # ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xC030: Suite(_SHA384, 32, "gcm"),  # ECDHE_RSA_WITH_AES_256_GCM_SHA384
    # ChaCha20-Poly1305 (RFC 7905)
    0xCCA8: Suite(_SHA256, 32, "chacha"),  # ECDHE_RSA_WITH_CHACHA20_POLY1305
    0xCCA9: Suite(_SHA256, 32, "chacha"),  # ECDHE_ECDSA_WITH_CHACHA20_POLY1305
    0xCCAA: Suite(_SHA256, 32, "chacha"),  # DHE_RSA_WITH_CHACHA20_POLY1305
    # AES-CCM / CCM-8 (RFC 6655 / 7251), PRF SHA-256
    0xC09C: Suite(_SHA256, 16, "ccm"),             # RSA_WITH_AES_128_CCM
    0xC09D: Suite(_SHA256, 32, "ccm"),             # RSA_WITH_AES_256_CCM
    0xC09E: Suite(_SHA256, 16, "ccm"),             # DHE_RSA_WITH_AES_128_CCM
    0xC09F: Suite(_SHA256, 32, "ccm"),             # DHE_RSA_WITH_AES_256_CCM
    0xC0A0: Suite(_SHA256, 16, "ccm", tag_len=8),  # RSA_WITH_AES_128_CCM_8
    0xC0A1: Suite(_SHA256, 32, "ccm", tag_len=8),  # RSA_WITH_AES_256_CCM_8
    0xC0A2: Suite(_SHA256, 16, "ccm", tag_len=8),  # DHE_RSA_WITH_AES_128_CCM_8
    0xC0A3: Suite(_SHA256, 32, "ccm", tag_len=8),  # DHE_RSA_WITH_AES_256_CCM_8
    0xC0AC: Suite(_SHA256, 16, "ccm"),             # ECDHE_ECDSA_WITH_AES_128_CCM
    0xC0AD: Suite(_SHA256, 32, "ccm"),             # ECDHE_ECDSA_WITH_AES_256_CCM
    0xC0AE: Suite(_SHA256, 16, "ccm", tag_len=8),  # ECDHE_ECDSA_WITH_AES_128_CCM_8
    0xC0AF: Suite(_SHA256, 32, "ccm", tag_len=8),  # ECDHE_ECDSA_WITH_AES_256_CCM_8
    # AES-CBC + HMAC (RFC 5246 / 4492 / 5289); TLS 1.2 PRF is SHA-256 unless the suite says SHA-384
    0x002F: _cbc(16, _SHA1),             # RSA_WITH_AES_128_CBC_SHA
    0x0035: _cbc(32, _SHA1),             # RSA_WITH_AES_256_CBC_SHA
    0x003C: _cbc(16, _SHA256),           # RSA_WITH_AES_128_CBC_SHA256
    0x003D: _cbc(32, _SHA256),           # RSA_WITH_AES_256_CBC_SHA256
    0x0033: _cbc(16, _SHA1),             # DHE_RSA_WITH_AES_128_CBC_SHA
    0x0039: _cbc(32, _SHA1),             # DHE_RSA_WITH_AES_256_CBC_SHA
    0x0067: _cbc(16, _SHA256),           # DHE_RSA_WITH_AES_128_CBC_SHA256
    0x006B: _cbc(32, _SHA256),           # DHE_RSA_WITH_AES_256_CBC_SHA256
    0xC009: _cbc(16, _SHA1),             # ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    0xC00A: _cbc(32, _SHA1),             # ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    0xC013: _cbc(16, _SHA1),             # ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xC014: _cbc(32, _SHA1),             # ECDHE_RSA_WITH_AES_256_CBC_SHA
    0xC023: _cbc(16, _SHA256),           # ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
    0xC024: _cbc(32, _SHA384, _SHA384),  # ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
    0xC027: _cbc(16, _SHA256),           # ECDHE_RSA_WITH_AES_128_CBC_SHA256
    0xC028: _cbc(32, _SHA384, _SHA384),  # ECDHE_RSA_WITH_AES_256_CBC_SHA384
}


# How many lost records to allow for after a TCP gap. Each try is one AEAD
# (or HMAC) verification of one record, so a wide window is cheap; a gap
# hiding more records than this leaves the rest of that direction encrypted.
GAP_SEQUENCE_SEARCH = 512

# ---------------------------------------------------------------------------
# per-direction decryption
# ---------------------------------------------------------------------------

@dataclass
class DirectionPlaintext:
    handshake: list[HandshakeMessage] = field(default_factory=list)   # encrypted-phase handshake messages
    application_data: bytes = b""
    records_decrypted: int = 0
    records_failed: int = 0
    key_updates: int = 0
    gaps_resynced: int = 0   # TCP gaps after which decryption picked up again


def _flatten(runs: list[list[TLSRecord]]):
    """(record, is_first_record_after_a_gap) over all runs."""
    for index, records in enumerate(runs):
        for position, record in enumerate(records):
            yield record, index > 0 and position == 0


class _Tls13Keys:
    def __init__(self, secret: bytes, suite: Suite):
        self.secret = secret
        self.suite = suite
        self.key = hkdf_expand_label(secret, "key", suite.key_len, suite.prf_hash)
        self.iv = hkdf_expand_label(secret, "iv", 12, suite.prf_hash)
        self.aead = _aead(suite.kind, self.key, suite.tag_len)
        self.seq = 0

    def open(self, record: TLSRecord, search: int = 0) -> Optional[bytes]:
        """Decrypt `record` under the next sequence number. With `search`
        > 0 (the first record after a TCP gap, when an unknown number of
        records were lost) sequence numbers up to `search` ahead are tried;
        the AEAD tag only verifies under the right one."""
        for seq in range(self.seq, self.seq + search + 1):
            try:
                plaintext = self.aead.decrypt(_xor_nonce(self.iv, seq), record.payload, record.header)
            except Exception:
                continue
            self.seq = seq + 1
            return plaintext
        return None

    def updated(self) -> "_Tls13Keys":
        """Keys after a KeyUpdate (RFC 8446 Section 7.2): the next
        application traffic secret, with the record sequence reset to 0."""
        hash_len = self.suite.prf_hash().digest_size
        return _Tls13Keys(hkdf_expand_label(self.secret, "traffic upd", hash_len, self.suite.prf_hash), self.suite)


def _decrypt_tls13_direction(runs: list[list[TLSRecord]], hs_secret: Optional[bytes], app_secret: Optional[bytes],
                             suite: Suite) -> DirectionPlaintext:
    """`runs` are the record lists of each contiguous piece of the TCP
    stream (tls_records.record_runs). The first record after a gap is
    opened with a sequence-number search, since lost records still used up
    sequence numbers."""
    out = DirectionPlaintext()
    keys = [_Tls13Keys(s, suite) for s in (hs_secret, app_secret) if s is not None]
    if not keys:
        return out
    in_handshake_phase = hs_secret is not None
    current = 0
    hs_buffer = bytearray()
    app = bytearray()

    for record, after_gap in _flatten(runs):
        if record.content_type != CONTENT_APPLICATION_DATA:
            continue  # plaintext ClientHello/ServerHello, compatibility CCS
        search = GAP_SEQUENCE_SEARCH if after_gap else 0
        plaintext = keys[current].open(record, search)
        if plaintext is None and current + 1 < len(keys):
            # Didn't open under the handshake key: assume the phase switched
            # (e.g. the Finished record was lost) and try the traffic key.
            current += 1
            in_handshake_phase = False
            plaintext = keys[current].open(record, search)
        if plaintext is None:
            out.records_failed += 1
            continue
        out.records_decrypted += 1
        if after_gap:
            out.gaps_resynced += 1
        inner = plaintext.rstrip(b"\x00")          # strip TLSInnerPlaintext padding
        if not inner:
            continue
        inner_type, content = inner[-1], inner[:-1]
        if inner_type == CONTENT_HANDSHAKE:
            if in_handshake_phase:
                hs_buffer += content
                if any(m.msg_type == HS_FINISHED for m in frame_handshake_messages(bytes(hs_buffer), (3, 3))):
                    in_handshake_phase = False
                    if current + 1 < len(keys):
                        current += 1
            elif any(m.msg_type == HS_KEY_UPDATE for m in frame_handshake_messages(content, (3, 3))):
                # Everything this side sends after its KeyUpdate uses the
                # next traffic secret. (NewSessionTicket and other
                # post-handshake messages are ignored.)
                keys[current] = keys[current].updated()
                out.key_updates += 1
        elif inner_type == CONTENT_APPLICATION_DATA:
            app += content

    out.handshake = frame_handshake_messages(bytes(hs_buffer), (3, 3))
    out.application_data = bytes(app)
    return out


def _open_tls12_cbc(payload: bytes, seq_bytes: bytes, header_prefix: bytes, key: bytes, mac_key: bytes,
                    suite: Suite, encrypt_then_mac: bool) -> Optional[bytes]:
    """One TLS 1.2 CBC record: explicit IV(16) || AES-CBC(content || MAC ||
    padding) with MAC = HMAC(seq || type || version || length || content)
    (RFC 5246 6.2.3.2). With encrypt-then-MAC (RFC 7366) the MAC instead
    covers IV || ciphertext and sits outside the encryption. The MAC is
    always verified -- a wrong key or a corrupt record is rejected rather
    than returning garbage plaintext."""
    mac_len = suite.mac_len

    def mac(data: bytes) -> bytes:
        return hmac.new(mac_key, seq_bytes + header_prefix + len(data).to_bytes(2, "big") + data,
                        suite.mac_hash).digest()

    def cbc_decrypt(body: bytes) -> Optional[bytes]:
        if len(body) < 32 or len(body) % 16:
            return None
        decryptor = Cipher(algorithms.AES(key), modes.CBC(body[:16])).decryptor()
        padded = decryptor.update(body[16:]) + decryptor.finalize()
        pad = padded[-1]
        if pad + 1 > len(padded) or padded[-(pad + 1):] != bytes([pad]) * (pad + 1):
            return None
        return padded[:-(pad + 1)]

    if encrypt_then_mac:
        if len(payload) < mac_len:
            return None
        body, tag = payload[:-mac_len], payload[-mac_len:]
        if not hmac.compare_digest(mac(body), tag):
            return None
        return cbc_decrypt(body)

    content_and_mac = cbc_decrypt(payload)
    if content_and_mac is None or len(content_and_mac) < mac_len:
        return None
    content, tag = content_and_mac[:-mac_len], content_and_mac[-mac_len:]
    return content if hmac.compare_digest(mac(content), tag) else None


def _open_tls12_record(record: TLSRecord, seq: int, key: bytes, iv: bytes, suite: Suite, aead,
                       mac_key: bytes, encrypt_then_mac: bool) -> Optional[bytes]:
    payload = record.payload
    seq_bytes = seq.to_bytes(8, "big")
    header_prefix = bytes([record.content_type]) + bytes(record.version)
    try:
        if suite.kind == "cbc":
            return _open_tls12_cbc(payload, seq_bytes, header_prefix, key, mac_key, suite, encrypt_then_mac)
        if suite.kind in ("gcm", "ccm"):
            # RFC 5288 / 6655: nonce = 4-byte implicit salt || 8-byte explicit part on the wire
            explicit, ciphertext = payload[:8], payload[8:]
            aad = seq_bytes + header_prefix + (len(ciphertext) - suite.tag_len).to_bytes(2, "big")
            return aead.decrypt(iv + explicit, ciphertext, aad)
        aad = seq_bytes + header_prefix + (len(payload) - suite.tag_len).to_bytes(2, "big")
        return aead.decrypt(_xor_nonce(iv, seq), payload, aad)
    except Exception:
        return None


def _decrypt_tls12_direction(runs: list[list[TLSRecord]], key: bytes, iv: bytes, suite: Suite,
                             mac_key: bytes = b"", encrypt_then_mac: bool = False) -> DirectionPlaintext:
    """Same run/gap handling as _decrypt_tls13_direction. TLS 1.2 puts the
    sequence number in the AEAD additional data / the MAC, so it is searched
    the same way after a gap."""
    out = DirectionPlaintext()
    aead = None if suite.kind == "cbc" else _aead(suite.kind, key, suite.tag_len)
    seq = 0
    encrypted = False
    hs_buffer = bytearray()
    app = bytearray()

    for record, after_gap in _flatten(runs):
        if record.content_type == CONTENT_CHANGE_CIPHER_SPEC:
            encrypted = True
            seq = 0
            continue
        if after_gap and record.content_type == CONTENT_APPLICATION_DATA:
            encrypted = True  # the CCS was lost in the gap; application data is always encrypted
        if not encrypted:
            continue
        plaintext = None
        for candidate in range(seq, seq + (GAP_SEQUENCE_SEARCH if after_gap else 0) + 1):
            plaintext = _open_tls12_record(record, candidate, key, iv, suite, aead, mac_key, encrypt_then_mac)
            if plaintext is not None:
                seq = candidate
                break
        seq += 1
        if plaintext is None:
            out.records_failed += 1
            continue
        if after_gap:
            out.gaps_resynced += 1
        out.records_decrypted += 1
        if record.content_type == CONTENT_HANDSHAKE:
            hs_buffer += plaintext
        elif record.content_type == CONTENT_APPLICATION_DATA:
            app += plaintext

    out.handshake = frame_handshake_messages(bytes(hs_buffer), (3, 3))
    out.application_data = bytes(app)
    return out


# ---------------------------------------------------------------------------
# flow-level entry point
# ---------------------------------------------------------------------------

@dataclass
class DecryptedTLS:
    version: str                       # "1.3" | "1.2"
    cipher_suite: int
    client: DirectionPlaintext
    server: DirectionPlaintext
    alpn_selected: Optional[str] = None
    leaf_certificate_der: Optional[bytes] = None
    certificate_chain_der: Optional[list[bytes]] = None   # whole list, leaf first; None if not complete

    @property
    def ok(self) -> bool:
        return (self.client.records_decrypted + self.server.records_decrypted) > 0


def _parse_encrypted_extensions_alpn(body: bytes) -> Optional[str]:
    if len(body) < 2:
        return None
    total = int.from_bytes(body[0:2], "big")
    pos, end = 2, min(2 + total, len(body))
    while pos + 4 <= end:
        ext_type = int.from_bytes(body[pos:pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2:pos + 4], "big")
        data = body[pos + 4:pos + 4 + ext_len]
        pos += 4 + ext_len
        if ext_type == EXT_ALPN:
            protocols = _parse_alpn_extension(data)
            return protocols[0] if protocols else None
    return None


def _tls13_leaf_certificate(body: bytes) -> Optional[bytes]:
    """TLS 1.3 Certificate: context<0..255>, then a 3-byte-length list of
    {cert_data<3-byte len>, extensions<2-byte len>} entries (RFC 8446 4.4.2)."""
    if not body:
        return None
    pos = 1 + body[0]
    if pos + 3 > len(body):
        return None
    pos += 3
    if pos + 3 > len(body):
        return None
    cert_len = int.from_bytes(body[pos:pos + 3], "big")
    der = body[pos + 3:pos + 3 + cert_len]
    return der if len(der) == cert_len and der else None


HS_COMPRESSED_CERTIFICATE = 0x19   # RFC 8879
CERT_COMPRESSION_ZLIB, CERT_COMPRESSION_BROTLI, CERT_COMPRESSION_ZSTD = 1, 2, 3
MAX_UNCOMPRESSED_CERTIFICATE = 1 << 24   # RFC 8879: uncompressed_length is a uint24


def _decompress_certificate(body: bytes) -> Optional[bytes]:
    """CompressedCertificate (RFC 8879 Section 4): algorithm(2)
    uncompressed_length(3) compressed<1..2^24-1>(3-byte length). Returns the
    plain Certificate message body, or None when the algorithm isn't
    available or the result doesn't have the announced length (no guessing).

    zlib is always available. zstd comes from the standard library only on
    Python 3.14+ (`compression.zstd`); on 3.10-3.13 a zstd-compressed
    certificate is left unread (None), which makes the certificate checks
    inapplicable rather than wrong. brotli -- the algorithm Chrome offers, so
    the one Cloudflare and Google use -- comes from the `brotli` package."""
    if len(body) < 8:
        return None
    algorithm = int.from_bytes(body[0:2], "big")
    expected = int.from_bytes(body[2:5], "big")
    length = int.from_bytes(body[5:8], "big")
    data = body[8:8 + length]
    if len(data) != length or expected > MAX_UNCOMPRESSED_CERTIFICATE:
        return None
    try:
        if algorithm == CERT_COMPRESSION_ZLIB:
            import zlib
            plain = zlib.decompressobj().decompress(data, expected + 1)
        elif algorithm == CERT_COMPRESSION_ZSTD:
            from compression import zstd
            plain = zstd.decompress(data)
        elif algorithm == CERT_COMPRESSION_BROTLI:
            import brotli  # optional dependency
            plain = brotli.decompress(data)
        else:
            return None
    except Exception:
        return None
    return plain if len(plain) == expected else None


def tls13_leaf_certificate_from_messages(messages: list[HandshakeMessage]) -> Optional[bytes]:
    """Leaf certificate DER from a TLS 1.3 server's encrypted handshake
    messages: a plain Certificate (11) or a CompressedCertificate (25)."""
    for message in messages:
        if message.msg_type == HS_CERTIFICATE:
            return _tls13_leaf_certificate(message.body)
        if message.msg_type == HS_COMPRESSED_CERTIFICATE:
            plain = _decompress_certificate(message.body)
            return _tls13_leaf_certificate(plain) if plain is not None else None
    return None


def _tls13_certificate_list(body: bytes) -> Optional[list[bytes]]:
    """Every certificate of a TLS 1.3 Certificate message body (context,
    then the 3-byte-length list; each entry's extensions are skipped). All
    or nothing, like x509_fingerprint.read_certificate_entries."""
    if not body:
        return None
    pos = 1 + body[0]
    if pos + 3 > len(body):
        return None
    list_len = int.from_bytes(body[pos:pos + 3], "big")
    if list_len != len(body) - pos - 3:
        return None
    return read_certificate_entries(body[pos + 3:], entry_extensions=True)


def tls13_certificate_list_from_messages(messages: list[HandshakeMessage]) -> Optional[list[bytes]]:
    """The server's whole certificate list (leaf first, wire order) from its
    encrypted TLS 1.3 handshake messages: a plain Certificate (11) or a
    CompressedCertificate (25). None when there is none, or when the message
    is malformed or cut off anywhere -- never a partial list (a partial list
    would read as an incomplete chain and alert on a capture defect)."""
    for message in messages:
        if message.msg_type == HS_CERTIFICATE:
            return _tls13_certificate_list(message.body)
        if message.msg_type == HS_COMPRESSED_CERTIFICATE:
            plain = _decompress_certificate(message.body)
            return _tls13_certificate_list(plain) if plain is not None else None
    return None


def _hello_pair(flow: Flow) -> tuple[Optional[ClientHello], Optional[ServerHello]]:
    ch_msg = find_handshake_message(flow, Direction.ORIGINATOR, HS_CLIENT_HELLO)
    sh_msg = find_server_hello_message(flow)  # the real one, after any HelloRetryRequest
    client_hello = parse_client_hello(ch_msg.as_record()) if ch_msg else None
    server_hello = parse_server_hello(sh_msg.as_record()) if sh_msg else None
    return client_hello, server_hello


def decrypt_flow(flow: Flow, keylog: Optional[KeyLog]) -> Optional[DecryptedTLS]:
    """Decrypt one TCP+TLS flow with `keylog`. Returns None when the flow has
    no ClientHello/ServerHello, the key log has no entry for it, or the
    cipher suite is unsupported. A returned object with `ok == False` means
    keys were found but no record authenticated (wrong keys or a broken
    capture)."""
    if keylog is None or not len(keylog):
        return None
    client_hello, server_hello = _hello_pair(flow)
    if client_hello is None or server_hello is None or len(client_hello.random) != 32:
        return None
    client_random = client_hello.random
    client_records = record_runs(reassemble_stream(flow, Direction.ORIGINATOR))
    server_records = record_runs(reassemble_stream(flow, Direction.RESPONDER))
    suite_id = server_hello.cipher_suite

    if server_hello.supported_version == 0x0304:
        suite = TLS13_SUITES.get(suite_id)
        if suite is None:
            return None
        secrets = {label: keylog.get(label, client_random) for label in (
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")}
        if not any(secrets.values()):
            return None
        server = _decrypt_tls13_direction(server_records, secrets["SERVER_HANDSHAKE_TRAFFIC_SECRET"],
                                          secrets["SERVER_TRAFFIC_SECRET_0"], suite)
        client = _decrypt_tls13_direction(client_records, secrets["CLIENT_HANDSHAKE_TRAFFIC_SECRET"],
                                          secrets["CLIENT_TRAFFIC_SECRET_0"], suite)
        result = DecryptedTLS("1.3", suite_id, client, server)
        for message in server.handshake:
            if message.msg_type == HS_ENCRYPTED_EXTENSIONS and result.alpn_selected is None:
                result.alpn_selected = _parse_encrypted_extensions_alpn(message.body)
        result.leaf_certificate_der = tls13_leaf_certificate_from_messages(server.handshake)
        result.certificate_chain_der = tls13_certificate_list_from_messages(server.handshake)
        return result

    suite = TLS12_SUITES.get(suite_id)
    master = keylog.get("CLIENT_RANDOM", client_random)
    if suite is None or master is None or len(server_hello.random) != 32:
        return None
    # RFC 5246 6.3 key block: client MAC, server MAC, client key, server key,
    # client IV, server IV. AEAD suites have no MAC keys; their "IV" is the
    # 4-byte implicit nonce salt (GCM/CCM) or the full 12-byte nonce base
    # (ChaCha20). CBC IVs are explicit per record in TLS 1.2, so the derived
    # ones are unused.
    mac_len = suite.mac_len
    iv_len = {"gcm": 4, "ccm": 4, "chacha": 12, "cbc": 16}[suite.kind]
    block = tls12_prf(master, b"key expansion", server_hello.random + client_random,
                      2 * mac_len + 2 * suite.key_len + 2 * iv_len, suite.prf_hash)
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        pos += n
        return block[pos - n:pos]

    client_mac, server_mac = take(mac_len), take(mac_len)
    client_key, server_key = take(suite.key_len), take(suite.key_len)
    client_iv, server_iv = take(iv_len), take(iv_len)
    etm = suite.kind == "cbc" and any(ext == EXT_ENCRYPT_THEN_MAC for ext, _ in server_hello.extensions)
    client = _decrypt_tls12_direction(client_records, client_key, client_iv, suite, client_mac, etm)
    server = _decrypt_tls12_direction(server_records, server_key, server_iv, suite, server_mac, etm)
    # TLS 1.2 ALPN travels in the plaintext ServerHello; the certificate is plaintext too.
    return DecryptedTLS("1.2", suite_id, client, server, alpn_selected=server_hello.alpn_protocol)
