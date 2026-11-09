# Known limitations

What this detector does not do, and where its results should not be over-read.

- **What the checks can and can't catch.** The visible-layer checks catch broken or relayed
  handshakes, assembled ClientHellos, injected packets and SNI/DNS mismatches. The OS check
  catches a coherent impersonator (e.g. curl-impersonate) when its kernel's OS differs from
  the one it claims. That works without decryption only for a Safari hello, because
  Chrome/Firefox hellos run on every OS; otherwise it needs the User-Agent (plain HTTP or a key
  log). It does not catch an impersonator running on the same OS it claims, or one that tunes
  its TTL and TCP options. Known legitimate mismatches: Tor Browser / Firefox
  resistFingerprinting (they report "Windows" everywhere) and TCP-terminating proxies.
  Conflicting TTL band vs option layout gives "unknown", which is not judged.
- The TTL check is only meaningful when capturing on a gateway or another host. Zero-hop
  captures (all TTLs = one initial value) are marked inapplicable automatically; on the
  client machine that is always the case.
- Decryption gaps: TLS 1.0/1.1, TLS 1.2 renegotiation, QUIC v2, and QUIC connection-ID
  length changes mid-connection. Compressed certificates: zlib, zstd and brotli all work. Brotli
  is in requirements and is skipped via importorskip if missing.
- Reassembly: bytes after a TCP gap are kept and TLS decryption resyncs (up to 512 lost
  records). Plaintext handshake parsing still uses only the run from the stream start.
  IPv6 fragments with overlaps are deliberately left unassembled (RFC 5722).
- DNS correlation only sees plain DNS (not DoH/DoT). The cached-answer false positive is fixed
  structurally: expired answers (TTL + 60 s grace) don't count, and a destination any lookup in
  the capture tied to the name passes. What's left: a DoH browser getting a different CDN edge
  than the OS's plain lookup (that's why it stays moderate).
  - Evasion: a client that does no plain lookup (DoH, hard-coded IP) is never judged.
  - Only the client's OWN lookups clear a mismatch. An attacker who forges replies to the
    client itself defeats any passive DNS check, though the forged reply stays in the capture.
- **No certificate chain validation.** We don't verify the chain up to a trusted root (we're
  passive, with no trust store), so a well-formed attacker certificate with valid dates and a
  matching SAN passes the certificate checks. Validity dates prove nothing, since anyone can mint
  any window. `certificate_was_not_freshly_issued` is the weak substitute signal. A TLS-intercepting
  proxy (mitmproxy) passes every per-flow check; only the session check `certificates_not_minted_on_the_fly`
  catches it, and only once 3+ new hosts are seen more than 1.5 s apart. Possible
  future work: validate the chain against a bundled root store, which would add
  outside knowledge to a detector that otherwise only compares a flow with itself.
- Fingerprint validation (FoxIO reference outputs, `tests/test_foxio_vectors.py`):
  JA4/JA4Q, JA4S (TCP+QUIC), JA4T, JA4X and JA4H (HTTP/1.1 and HTTP/2) are confirmed. Not
  covered by any official vector: JA4H for HTTP/3 (FoxIO publishes none; we use version
  "30"), JA4H2 (project-specific), SSLv3 version code. There is one deliberate spec-vs-impl
  difference (non-alphanumeric ALPN; we follow the written spec).
- The synthetic scenarios measure rule logic, not real-world accuracy. Real accuracy
  needs labeled captures, which the results database is meant to accumulate.
  On the author's labeled real captures (not shipped: they are private traffic) the result is TP 4 / FP 0 / TN 4 / FN 0,
  and both TLS-interception captures are alerted.
  They all come from one Linux machine, and the four attacks were built to hit existing checks, so this
  shows the checks work on real traffic. It is not a real-world detection rate. Still needed: other
  operating systems, a phone, and an attack that was not designed around these checks.
- **LLM text quality.** `qwen2.5:14b` (the default) made no factual error in
  the side-by-side. The notes below are about the 7B model (`--llm-model`). It's usually right about failed
  checks and values. It still sometimes says "HTTP not decrypted, so X couldn't be verified" when
  HTTP was visible, invents scores like "40 out of 60", counts sessions despite being told not to,
  and runs past 2-5 sentences. That's harmless to verdicts (the rule reasons are printed next to it),
  but it's prose, not evidence. A bigger local model (`--llm-model`) would help if the hardware allows.


- **Windows is untested.** The code avoids Unix-only constructs and uses per-user Windows folders, but it has not
  yet been run on a real Windows machine.
