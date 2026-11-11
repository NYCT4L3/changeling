# Architecture

## Data flow

```
Network Traffic
      |
Capture / PCAP  (changeling/capture/traffic_capture.py)
      |
Flow Generation (changeling/capture/flow_manager.py)
      |
TCP reassembly + TLS records (+ optional key-log decryption,
changeling/fingerprinting/tcp_stream.py, tls_records.py, tls_decrypt.py)
      |
      |-------+-------+-------+-------+
      v       v       v       v       v
    TLS      TCP     HTTP    QUIC   Certificate
   (JA4)    (JA4T)  (JA4H/   (JA4Q)    (+JA4X)
             (skip   JA4H2)  (skip
            if QUIC)         if TCP)
      |       |       |       |       |
      +-------+-------+-------+-------+
                    |
      ============================================
      |   CORE PATH — database-free, always runs  |
      |   changeling/detection/consistency.py             |
      |   changeling/detection/scoring.py                  |
      |   changeling/detection/spoofing_detector.py        |
      |   -> per-flow Verdict:                      |
      |      CONSISTENT / UNCERTAIN /                |
      |      SUSPICIOUS / FLAGGED                    |
      ============================================
                    |
      - - - - - - - - - - - - - - - - - - - - - -
      | OPTIONAL — enrichment only, never changes |
      | the verdict above.                         |
      | changeling/detection/reference_enrichment.py      |
      | (reads changeling/reference/, toggle in config)   |
      - - - - - - - - - - - - - - - - - - - - - -
                    |
      Session Correlation (changeling/session/)
      groups related flows, may upgrade/downgrade
      an individual flow's verdict on session drift
                    |
              Session Verdict
                    |
      Audit log, hash-chained JSONL (changeling/detection/audit_log.py)
                    |
      LLM Explanation (changeling/explanation/) -- explains, never decides
                    |
      Results database (changeling/storage/) -- remembers, never decides
                    |
      Dataset (changeling/dataset/) --- used ONLY for
                    |            offline evaluation,
      Ground-Truth Comparison    never fed back into
                    |            live scoring
      Accuracy / Precision / Recall / F1 (changeling/evaluation/)
                    |
      Graphical Report (changeling/reporting/)
                    |
              Final Results
```

**Live capture (M5, `changeling/capture/live.py`).** Live mode only changes *which packets* reach the unchanged
pipeline. Wireshark's `dumpcap` writes a ring buffer (one file per window); each closed file triggers a
preview pass over the files of the last N minutes through `run_pipeline` with no database, audit log or
report. At Stop the ring files are merged into one `capture.pcap` and that file goes through the ordinary
`analyze` path, so a live run is stored, audited and judged exactly as `analyze` would judge the same file.
Capture permission is the operating system's one-time Wireshark step; the software only checks it
(`check-capture`) and never changes the system. `detection/*` never imports this module.

## Design rules (non-negotiable)

1. **Flow identity, not IP identity.** A flow is the 5-tuple + timestamp. `changeling/shared_ip/`
   stops any code path from collapsing multiple flows into one "trusted" identity because
   they share a source IP — this applies to session correlation too (see
   `link_by_time_window`, which is explicitly a weak secondary signal, never used alone).

2. **Same-flow fingerprints only.** `changeling/fingerprinting/cross_layer.py` bundles JA4
   family fingerprints per-flow only. Detection never compares fingerprints from
   different flows except deliberately, at the session layer. There are two such
   session-level comparisons, both limited to the same capture and the same session (IP +
   client stack fingerprint), never stored traffic:
   - **Drift** (`session_grouping.detect_session_drift`): the User-Agent or the HTTP/2 fingerprint (JA4H2; per-request JA4H varies legitimately)
     changes mid-session.
   - **Session checks** (`changeling/detection/session_checks.py`), currently one:
     `certificates_not_minted_on_the_fly` (moderate). A TLS-intercepting proxy mints a leaf per
     host at connect time with a fixed backdate, so 3+ different leaves from one issuer share
     an age (within 1 s) while their notBefores move with the connection times (1.5 s or more
     apart). Each flow on its own looks clean, and only the comparison shows it. A CA's batch
     issuance (seen on real Chrome traffic with Google's certificates) matches ages only when the
     connections are simultaneous, and the notBefore condition rules that out.

3. **Core detection is database-free — enforced by import boundary, not convention.**
   `changeling/detection/consistency.py`, `scoring.py`, and `spoofing_detector.py` must never
   import from `changeling/reference/`. Only `changeling/detection/reference_enrichment.py` may do
   so, and it can only add explanatory detail to an already-final verdict — never
   change CONSISTENT/UNCERTAIN/SUSPICIOUS/FLAGGED. This is what makes "we don't use
   a database to detect impersonation" a checkable fact, not just a claim.
   `reference_table.enrichment_enabled: false` in config must not change any verdict,
   by design — this is a testable invariant (see `tests/test_reference_enrichment.py`).

3a. **The first piece of outside knowledge: the OS-vs-stack table** (`changeling/detection/os_stack_table.py`,
   used only by the `client_os_consistent_across_layers` check). *Draft reasoning, to be refined.*
   - **Why it's needed.** Comparing a flow's layers with each other can't catch a well-made
     impersonator such as curl-impersonate: it sends a fully coherent browser handshake, so
     every TLS-internal check passes. It can't copy its own kernel, though, which still writes
     the TCP SYN options and the IP TTL. Telling "Linux TCP" apart from "a Windows
     User-Agent" or "Safari's Apple-only TLS stack" needs one fact from outside the flow: which
     OS produces which trait.
   - **Why it isn't a fingerprint database.**
     - It's a dozen hand-written, sourced entries (FoxIO's published JA4T and JA4 values), reviewed as code.
     - It's never learned or updated from traffic. The results database never feeds it.
     - It describes operating systems, not clients. A flow is never judged by how closely it
       resembles stored traffic; each layer is translated into an OS family, then the flow's own
       layers are compared.
   - **Why it can't cause false alarms by itself.**
     - A trait that isn't in the table makes the check inapplicable, never failed. A missing or
       outdated entry costs detection, not accuracy.
     - Entries are listed only when one OS owns the trait. For example, Windows SChannel's JA4 is
       excluded because FoxIO shows Go producing the identical value.
   - **Known legitimate mismatches.** Tor Browser and Firefox's resistFingerprinting report
     "Windows" on every OS, and a TCP-terminating proxy replaces the client's TCP. That's why the
     check is moderate (20 points: SUSPICIOUS alone, FLAGGED only alongside other evidence),
     never critical.
   - The same table backs `tcp_options_match_ttl` (minor). One kernel writes both the TCP options
     and the starting TTL, so if they name different OSes, one was changed. Routers that rewrite
     TTL to hide tethering are the known legitimate cause.

3b. **The second piece of outside knowledge: the public root list** (`changeling/fingerprinting/root_store.py`,
   used only for the `certificate_chains_to_trusted_root` check).
   - **Why it's needed.** A TLS-intercepting proxy or a forger can mint a certificate with the right
     name and valid dates; every check that compares the flow with itself passes it. The one thing
     it cannot produce is a signature from a certificate authority the public trusts, and "which
     authorities the public trusts" is a fact from outside the flow.
   - **Where it enters.** The list is the `certifi` package (Mozilla's roots), a dependency rather
     than a bundled file, so it stays current through ordinary upgrades. `certifi` is imported in
     `root_store.py` and nowhere else (a test scans for that). The path builder
     (`fingerprinting/cert_chain.py`) is pure: it receives the roots as an argument and verifies real
     signatures, never names alone. The check in `detection/consistency.py` reads only the result
     stored on the flow record, so a verdict can be reproduced from the database.
   - **Why it isn't a fingerprint database.** It holds certificate authorities, not clients or
     traffic. It is never learned from captures, and the results database never feeds it.
   - **How it can be wrong, and what limits the damage.** The list is today's, so a failure is judged
     only when the capture is within one year of the list's date; a chain that reaches a trusted root
     passes at any age. The version used is recorded with every judged flow. A signature the library
     cannot verify (SHA-1) is "not judged", never "bad". Severity is moderate: alone SUSPICIOUS,
     FLAGGED only with other evidence (for mitmproxy, the cross-flow mint check).
   - The full list of limits is in [`limitations.md`](limitations.md).

4. **Four verdict states, not two.** UNCERTAIN is distinct from FLAGGED. A novel but
   internally-coherent client (new browser version, uncommon-but-legitimate stack)
   should never be penalized the same as a genuinely self-contradictory one.

5. **No single-parameter verdicts.** `changeling/detection/scoring.py` combines TLS, TCP,
   HTTP, certificate, certificate-structure, server-TLS, QUIC, and behavior scores
   with configurable static weights (`changeling/config/config.yaml`).

6. **Static, rule-based scoring is a deliberate choice, not a placeholder.** The
   labeled dataset (`changeling/dataset/`) exists for offline evaluation (Phase 7 metrics)
   only. It is never fed back into live scoring — doing so would reintroduce a
   database dependency into the core decision path.

7. **pipeline.py stays thin.** It orchestrates calls into section modules; no
   detection/scoring/session logic lives there.

## Module dependency direction

`models` <- everything (shared types, no dependencies of its own)
`capture`, `packet_analysis` -> produce `Flow` objects
`fingerprinting`, `certificate` -> consume `Flow`, produce fingerprint/cert models
`detection/{consistency,scoring,spoofing_detector}` -> consume fingerprints + certs,
  produce per-flow `Verdict`. **No dependency on `reference/`.**
`detection/reference_enrichment` -> consumes an already-final `Verdict` + `reference/`,
  produces enriched explanation only
`session/` -> consumes multiple flows + verdicts, produces session-level `Verdict`
`reference/` -> independent; `refresh.py` keeps the optional table current
`shared_ip` -> guard rail used by `capture` and `session`, not a pipeline stage
`explanation` (local Ollama LLM, opt-in) -> consumes final (session) verdicts + evidence, writes prose only
`storage` (SQLite results database) -> records bundles, checks, verdicts; never read by detection
`dataset`, `evaluation`, `reporting` -> consume audit logs, operate offline
`config_manager` -> read by everything; nothing writes back except explicit save calls
