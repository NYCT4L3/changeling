# FoxIO JA4+ reference vectors

Sample captures and expected fingerprints from FoxIO's own JA4+ repository,
https://github.com/FoxIO-LLC/ja4 at commit `c6469a7b0dbf8fe963810162429fbfd9d1acc4d5`:

- `pcap/`: a subset of FoxIO's `pcap/` directory, copied unmodified.
- `pcap/http2-with-cookies-stream0.pcap` (+ `.keys.log`): the first 30 packets of FoxIO's
  2 MB `http2-with-cookies.pcapng` stream 0, with that connection's embedded TLS secrets
  saved alongside. This is the HTTP/2 JA4H (with cookies) and TLS 1.3 JA4X vector.
- `expected.json`: values extracted from FoxIO's reference-implementation snapshot
  tests (`rust/ja4/src/snapshots/ja4__insta@<pcap>.snap`), one case per
  (stream, fingerprint).

Used by `tests/test_foxio_vectors.py`. Licences: JA4 is BSD 3-clause (`LICENSE-JA4`);
JA4S/JA4H/JA4X/JA4T are under the FoxIO License 1.1 (`LICENSE-JA4PLUS`), which permits
research and academic use. Commercial use needs a FoxIO licence.
