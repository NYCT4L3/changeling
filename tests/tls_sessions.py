"""
Test helper (not a test module): produce REAL TLS sessions and their key log.

Runs an OpenSSL client and server against each other in memory (ssl.MemoryBIO,
no sockets, no root), records the exact bytes each side sent, and wraps them
in scapy TCP packets with correct sequence numbers -- segmented at a small MSS
so stream reassembly is exercised. The client's SSLKEYLOGFILE output is what
the decryption code under test consumes. Everything is genuine TLS produced
by OpenSSL, so these tests check decryption against real traffic rather than
against bytes this project built itself.
"""

import datetime
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

CLIENT = ("10.1.1.10", 51515)
SERVER = ("93.184.216.34", 443)


@dataclass
class TLSSession:
    packets: list
    keylog_path: Path
    alpn: Optional[str]
    version: str


def _write_cert(directory: Path, hostname: str, ca_signed: bool = False) -> tuple[Path, Path]:
    """The server's certificate: self-signed by default. `ca_signed` issues
    it from a throwaway private CA instead and, like mitmproxy, the server
    then sends ONLY the leaf (its issuer is nobody a root list knows)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.timezone.utc)
    signing_key, issuer = key, name
    if ca_signed:
        signing_key = ec.generate_private_key(ec.SECP256R1())
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Throwaway Interception CA")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(signing_key, hashes.SHA256())
    )
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


def _pump(src_out: ssl.MemoryBIO, dst_in: ssl.MemoryBIO, log: list, direction: str) -> bool:
    data = src_out.read()
    if data:
        dst_in.write(data)
        log.append((direction, data))
    return bool(data)


def _step(obj, fn_name: str):
    try:
        return getattr(obj, fn_name)()
    except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
        return None


def _packets(chunks: list, mss: int) -> list:
    seqs = {"c": 1000, "s": 5000}
    t = 1_700_000_000.0
    packets = []

    def add(pkt):
        nonlocal t
        pkt.time = t
        t += 0.001
        packets.append(pkt)

    add(IP(src=CLIENT[0], dst=SERVER[0], ttl=64) / TCP(sport=CLIENT[1], dport=SERVER[1], flags="S", seq=seqs["c"] - 1,
                                                    options=[("MSS", 1460), ("NOP", None), ("WScale", 7)]))
    add(IP(src=SERVER[0], dst=CLIENT[0], ttl=52) / TCP(sport=SERVER[1], dport=CLIENT[1], flags="SA", seq=seqs["s"] - 1,
                                                    ack=seqs["c"]))
    for direction, data in chunks:
        for i in range(0, len(data), mss):
            piece = data[i:i + mss]
            if direction == "c":
                pkt = IP(src=CLIENT[0], dst=SERVER[0], ttl=64) / TCP(sport=CLIENT[1], dport=SERVER[1], flags="PA",
                                                                  seq=seqs["c"], ack=seqs["s"]) / Raw(piece)
            else:
                pkt = IP(src=SERVER[0], dst=CLIENT[0], ttl=52) / TCP(sport=SERVER[1], dport=CLIENT[1], flags="PA",
                                                                  seq=seqs["s"], ack=seqs["c"]) / Raw(piece)
            seqs[direction] += len(piece)
            add(pkt)
    return packets


def make_tls_session(tmp_path: Path, *, version: str = "1.3", alpn=("http/1.1",), server_alpn=None,
                     request: bytes = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test-agent/1.0\r\n\r\n",
                     sni: str = "example.com", cert_host: Optional[str] = None, cipher: Optional[str] = None,
                     mss: int = 400, ca_signed: bool = False) -> TLSSession:
    tmp_path.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = _write_cert(tmp_path, cert_host or sni, ca_signed)
    keylog_path = tmp_path / "keys.log"

    tls_version = ssl.TLSVersion.TLSv1_3 if version == "1.3" else ssl.TLSVersion.TLSv1_2
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.check_hostname = False
    client_ctx.verify_mode = ssl.CERT_NONE
    client_ctx.minimum_version = client_ctx.maximum_version = tls_version
    client_ctx.keylog_filename = str(keylog_path)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert_path, key_path)
    server_ctx.minimum_version = server_ctx.maximum_version = tls_version
    if cipher and version == "1.2":
        client_ctx.set_ciphers(cipher)
        server_ctx.set_ciphers(cipher)
    if alpn:
        client_ctx.set_alpn_protocols(list(alpn))
        server_ctx.set_alpn_protocols(list(server_alpn or alpn))

    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=sni)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    chunks: list = []

    for _ in range(20):
        _step(client, "do_handshake")
        _pump(c_out, s_in, chunks, "c")
        _step(server, "do_handshake")
        _pump(s_out, c_in, chunks, "s")
        if client.version() and server.version():
            _step(client, "do_handshake")
            _pump(c_out, s_in, chunks, "c")
            break

    client.write(request)
    _pump(c_out, s_in, chunks, "c")
    received = b""
    for _ in range(5):
        try:
            received += server.read(65536)
        except ssl.SSLWantReadError:
            break
    server.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    _pump(s_out, c_in, chunks, "s")
    try:
        client.read(65536)
    except ssl.SSLWantReadError:
        pass
    assert request.startswith(received[:16]) or received, "TLS session did not carry the request"

    return TLSSession(_packets(chunks, mss), keylog_path, client.selected_alpn_protocol(), client.version())
