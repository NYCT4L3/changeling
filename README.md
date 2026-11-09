# Cross-Layer Fingerprint Impersonation Detector

Detects clients that spoof/impersonate a browser or OS identity by checking whether
TLS (JA4), TCP (JA4T), HTTP (JA4H), and certificate characteristics of a single flow
are mutually consistent.

## Core principle
> "Do the characteristics of this connection agree with each other?"

- IP address is **never** treated as device/user identity (NAT, VPNs, proxies share IPs).
- No single parameter decides a verdict — TLS, TCP, HTTP, certificate, and packet-behavior
  scores are combined with experimentally-tuned weights.
- A single mismatch != automatically malicious. Verdicts are `CONSISTENT`, `SUSPICIOUS`,
  or `FLAGGED`.

## Fingerprint coverage

Beyond the original JA4 (TLS) / JA4T (TCP) / JA4H (HTTP) trio:

| Fingerprint | Layer | Why it's here |
|---|---|---|
| JA4  | TLS ClientHello | client identity |
| JA4S | TLS ServerHello | MITM / relay detection, not client spoofing |
| JA4T | TCP handshake | OS/network-stack identity (skipped on QUIC flows — no TCP handshake) |
| JA4H | HTTP/1.1 headers | client behavior |
| JA4H2 | HTTP/2 frames | HTTP/2 clients don't expose header-order the way HTTP/1.1 does |
| JA4X | Certificate structure | catches well-crafted fake certs that pass field-level checks |
| JA4Q | QUIC/HTTP-3 Initial packet | covers browser traffic that bypasses TCP+TLS entirely |

Legacy SSL/TLS versions (SSLv2, SSLv3, TLS 1.0/1.1) are flagged immediately as
high-risk — no modern client negotiates them, so this doesn't need cross-layer
comparison to be meaningful.

## Project layout

```
config/             Runtime config: scoring thresholds and weights
crosslayer/
  models/           Flow, FlowFingerprint, Session, packet models (shared types)
  capture/          Traffic capture + flow construction
  packet_analysis/  Per-packet feature extraction
  fingerprinting/   TCP reassembly, TLS records + key-log decryption, JA4T / JA4 / JA4S /
                    JA4H / JA4H2 / JA4Q / JA4X, DNS correlation, cross-layer bundling
  detection/        CORE, database-free: consistency.py, scoring.py, spoofing_detector.py,
                    session_grouping.py, session_scoring.py, audit_log.py
                    + reference_enrichment.py (the ONLY module here allowed to read reference/)
  reference/        OPTIONAL reference identity table + auto-refresh
  explanation/      LLM explanation layer (local Ollama model; explains, never decides)
  storage/          SQLite results database (our own corpus; never read by detection)
  dataset/          Labeled synthetic scenarios (offline evaluation only)
  evaluation/       Accuracy/precision/recall/F1/confusion matrix
  reporting/        Rule-based explanations, charts, Markdown report
  config_manager/   Load/save config; builds the ScoringConfig
  gui/              Local web dashboard
  pipeline.py       Orchestrates the full end-to-end pipeline (thin — no logic here)
tests/              One test module per package module, scenarios from Section 23
data/               pcaps, audit_logs, datasets, reference_tables (gitignored contents)
reports/            Generated graphs + final reports (gitignored contents)
scripts/            CLI entry points (run_capture, run_detection, generate_report)
docs/               architecture.md (design rules + import boundaries), timeline.md
                    (11-week schedule), function_list.md
```

**Core claim, enforced structurally:** `detection/consistency.py`, `scoring.py`, and
`spoofing_detector.py` never import from `reference/` — verdicts come from whether
a flow's own layers agree with each other, not from a lookup table. The reference
table is optional enrichment only (`detection/reference_enrichment.py`), toggleable
in config, and proven not to alter verdicts (`tests/test_reference_enrichment.py`).
See `docs/architecture.md` for the full diagram and rules.

## Build order (matches docs/architecture.md)

1. Capture -> Flow generation -> Packet parsing
2. TLS/JA4, TCP/JA4T, HTTP/JA4H extraction
3. Certificate analysis -> Reference table -> Cross-layer comparison
4. Packet/behavior parameters -> Consistency/risk scoring
5. Spoofing detection -> Shared-IP handling -> Thresholds
6. Audit log -> Results database -> Labeled scenarios
7. Accuracy / Precision / Recall / F1 / Confusion matrix
8. Graphs -> Statistics -> Final report
9. LLM explanation -> Testing -> Optimization

## Setup

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python -m crosslayer.cli demo [--report R.md] [--llm]                     # 19 synthetic labeled scenarios + metrics
python -m crosslayer.cli analyze capture.pcap [--keylog keys.log] [--report R.md] [--llm] [--no-db]
python -m crosslayer.cli verify-log A.jsonl                               # exit 1 = chain broken, 2 = file missing
python -m crosslayer.cli db-summary                                       # what data/results.db holds
python -m crosslayer.gui.server                                           # local dashboard on http://localhost:8765
python -m crosslayer.cli export-csv flows [--run latest] [-o flows.csv]     # spec-15 CSV of a stored run
python -m crosslayer.cli check-capture [--iface wlo1]                     # can dumpcap capture here? prints the fix
python -m crosslayer.cli live-capture --iface wlo1 [--window 30] [--horizon 10] [--max-minutes 60] [--keylog keys.log] [--no-db]
```

The dashboard (`crosslayer/gui/`) is a local-only web app: a sidebar with Run, Overview, Sessions, Flows, History,
Evaluation and Audit, four themes (Light, Dark, Cyberpunk, Matrix), and analyses that run in the background
with their real pipeline stages shown. Sessions/Flows/History/Evaluation/Audit are still being built; until
then they link to the classic one-page dashboard (`/static/classic.html`).

```bash
python -m pytest -q                                                # test suite (no network or root needed)
```

`scripts/run_detection.py`, `scripts/generate_report.py` and `scripts/run_capture.py`
are thin wrappers over the same code.

### Real (encrypted) traffic

Without decryption, these checks still apply to every TLS connection:
- the server's choice must come from the client's offer
- the TLS 1.3 offer must be internally coherent
- GREASE usage must be consistent
- the client's TTL must stay stable within the flow
- the SNI must match the client's own DNS lookup in the same capture

To also check the encrypted HTTP layer of **your own** traffic (SNI vs Host, ALPN vs HTTP
version, User-Agent vs TLS version, TLS 1.3 certificate), capture with a key log:

```bash
SSLKEYLOGFILE=~/sslkeys.log google-chrome     # or firefox / curl; then browse
sudo python scripts/run_capture.py --interface eth0 --seconds 30 --out data/pcaps/mine.pcap
python -m crosslayer.cli analyze data/pcaps/mine.pcap --keylog ~/sslkeys.log --report reports/generated_reports/mine.md
```

The key log contains session secrets. Keep it private. The GUI deletes an uploaded key log
right after using it.

### Live capture

`live-capture` (and the GUI's Run → Live capture panel) records with Wireshark's `dumpcap` in rolling
windows: every window (30 s by default) the last 10 minutes are re-analyzed as a preview, and Stop (Ctrl-C)
analyzes the whole capture once and stores it as one ordinary run. Previews are never stored or audited.
The capture folder (`data/live/<UTC stamp>/` from the CLI, `<workdir>/live/<stamp>/` from the GUI) is kept,
since it holds your traffic. A connection that crosses a window boundary is still whole in the final run;
in a preview its later half can look like it began mid-connection.

Capture permission is granted **once**, with your system's usual Wireshark step; this program never runs
sudo or changes your system. `check-capture` tells you what's missing:

| System | One-time step |
|---|---|
| Debian / Ubuntu | `sudo apt install tshark` (answer Yes to non-superuser capture, or `sudo dpkg-reconfigure wireshark-common`), then `sudo usermod -aG wireshark $USER` and log out/in |
| Fedora / RHEL | `sudo dnf install wireshark-cli`, then `sudo usermod -aG wireshark $USER` and log out/in |
| Arch | `sudo pacman -S wireshark-cli`, then `sudo usermod -aG wireshark $USER` and log out/in |
| Windows | install Wireshark (it includes Npcap) and untick "Restrict Npcap driver's access to Administrators only" |

### LLM explanations

`--llm` (or the GUI checkbox) makes a local model served by [Ollama](https://ollama.com)
write the summary and per-session explanations from the detector's recorded evidence.
Verdicts never depend on it. Default model: `qwen2.5:14b`
(`ollama pull qwen2.5:14b`), ~40 s per session on a 6 GB GPU. For quick runs use
`--llm-model qwen2.5:7b-instruct-q4_K_M` (~3x faster, but it sometimes invents numbers). No API key
and no Python package are needed; the server is `OLLAMA_HOST` or `http://127.0.0.1:11434`.
With the default host nothing leaves the machine; `--llm-redact` replaces IP addresses
anyway. If Ollama isn't running or the model is missing, the rule-based explanations are
used and the report says why.

### Results database

Every `analyze` run is stored in `data/results.db` (SQLite): fingerprints, check
results with evidence, verdicts and explanations. It's our own corpus for later
evaluation and possible future comparison. Detection never reads it.

### Scoring

Weights and thresholds live in `crosslayer/config/config.yaml`. `null` means the built-in default.
Per-layer weights scale the points of the checks that compare that layer.

## Status

Working end to end:
- capture and pcap loading (with IPv4 defragmentation) and flow construction
- TCP stream reassembly
- JA4/JA4T/JA4S/JA4H/JA4H2/JA4Q/JA4X extraction
- TLS key-log decryption (TLS 1.2 and 1.3 AEAD suites, HTTP/1.1 and HTTP/2)
- 10 consistency checks, configurable scoring, session grouping and drift
- hash-chained audit log, SQLite results database
- evaluation metrics, a Markdown report with charts, LLM-written explanations (local Ollama model)
- optional reference enrichment, CLI and GUI

See CLAUDE.md for the module map, invariants and known limitations.
