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
  length changes mid-connection. Compressed certificates: zlib and brotli are read on every
  supported Python; zstd-compressed ones need Python 3.14 or newer and are skipped below that.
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
- **Certificate chain validation and its limits.** `certificate_chains_to_trusted_root` follows the
  server's chain, signature by signature, to the public root list (the `certifi` package). A
  TLS-intercepting proxy (mitmproxy, corporate inspection) or a forged certificate fails it on a
  single flow. What it does not prove, and where it is wrong:
  - **What "trusted" means.** A public certificate authority signed the chain, nothing more. An
    interceptor whose authority is in the public list, or who holds a mis-issued certificate from
    one, is not caught. There is no revocation checking, no name constraints, no path-length or
    key-usage policy and no certificate transparency. Of an authority's properties only the CA flag
    is enforced (an ordinary site certificate cannot issue others).
  - **The root list is today's, not the capture day's.** A failure is judged only when the capture
    is within one year of the list's date, before or after it. Outside that window, or when the
    list's date cannot be read, a failing chain gets no verdict at all. A chain that does reach a
    trusted root passes at any age.
  - **False alarms inside the window.** A root removed from the list after the capture was taken.
    An honest but misconfigured site that leaves out its intermediate certificate (browsers often
    hide that by fetching or caching it; a passive tool fetches nothing). An intermediate that was
    out of date at capture time. A sent certificate the library cannot parse is ignored, which can
    make an honest chain look incomplete. None of these occurred in the labeled captures.
  - **Corporate TLS inspection and antivirus HTTPS scanning alert.** That is interception, and it is
    reported as such.
  - **Not visible, so not judged.** TLS 1.3 and QUIC chains without a key log. A self-signed leaf
    (decided by the names alone: issuer equals subject) gets no chain verdict, only the minor
    `certificate_is_trustworthy` finding.
  - **Cannot be verified, so not judged.** SHA-1 signatures and explicit-parameter EC keys (so the
    "curveball" sample is not flagged by this check). An attacker can aim for this by signing with
    SHA-1 and naming a real root as issuer; modern clients refuse such certificates themselves.
  - **Search limits.** Paths longer than 8 certificates and anything beyond the first 32
    certificates a server sends are not followed. Real servers send 1 to 4.
  - **Different machines can disagree.** The answer depends on the `certifi` version, which is
    recorded on every judged flow and printed in the report; `changeling setup` warns when the
    list is over a year old. A distribution-patched `certifi` (Debian/Ubuntu's system package)
    reads the system certificate store instead: locally added authorities then count as trusted,
    and the version is no longer the list's date. A pipx or virtual-environment install uses the
    real `certifi` list.
- Fingerprint validation (FoxIO reference outputs, `tests/test_foxio_vectors.py`):
  JA4/JA4Q, JA4S (TCP+QUIC), JA4T, JA4X and JA4H (HTTP/1.1 and HTTP/2) are confirmed. Not
  covered by any official vector: JA4H for HTTP/3 (FoxIO publishes none; we use version
  "30"), JA4H2 (project-specific), SSLv3 version code. There is one deliberate spec-vs-impl
  difference (non-alphanumeric ALPN; we follow the written spec).
- The 21 synthetic scenarios measure rule logic, not real-world accuracy. Real accuracy
  needs labeled captures, which the results database is meant to accumulate.
  On the author's labeled real captures (not shipped: they are private traffic) the result is TP 4 / FP 0 / TN 4 / FN 0,
  and both TLS-interception captures are FLAGGED (untrusted chain plus certificates minted on the fly;
  3 of their 4 sessions alert, the fourth is a resumed session that shows no certificate).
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
