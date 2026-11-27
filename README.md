# CH4NG3L1NG

**Changeling: a cross-layer fingerprint impersonation detector.** A changeling is an impostor left in
someone else's place; this tool looks for clients wearing a browser or operating system identity that is not theirs.

Detects clients that spoof/impersonate a browser or OS identity by checking whether
TLS (JA4), TCP (JA4T), HTTP (JA4H), and certificate characteristics of a single flow
are mutually consistent.

## Core principle
> "Do the characteristics of this connection agree with each other?"

- IP address is **never** treated as device/user identity (NAT, VPNs, proxies share IPs).
- No single parameter decides a verdict — TLS, TCP, HTTP, certificate, DNS and behaviour
  checks are combined with static, configurable weights (no trained model).
- A single mismatch != automatically malicious. Verdicts are `CONSISTENT`, `UNCERTAIN`
  (too little evidence to judge), `SUSPICIOUS`, or `FLAGGED`.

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
changeling/
  config/           Default config.yaml: scoring thresholds and weights
  paths.py          The one place that decides where data and config live
  setup_check.py    `changeling setup`: read-only readiness report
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
data/               In a checkout: results.db, live captures, datasets (private contents are gitignored)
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

## Install

Requires Python 3.10 or newer.

```bash
pipx install git+https://github.com/NYCT4L3/cross-layer-fingerprint-impersonation-detector.git    # or, from a clone:  pipx install .
changeling setup                                                        # shows what works here and how to fix the rest
```

`changeling setup` only checks and reports; it changes nothing on your system and creates no files. Analysing capture files needs
nothing else. Two extras are optional:

- **Live capture** needs Wireshark's `dumpcap` and the one-time capture permission of your system
  (see [Live capture](#live-capture)).
- **LLM-written explanations** need a local [Ollama](https://ollama.com) server
  (see [LLM explanations](#llm-explanations)).

| System | Status |
|---|---|
| Arch Linux | developed and tested here (Python 3.14; test suite also run on Python 3.10) |
| Debian / Ubuntu / Kali, Fedora | written for; install check in a Kali VM pending |
| Windows 10/11 | written for (per-user folders, Npcap via Wireshark), **not yet tested on a real Windows machine** |
| macOS | not yet |

### Where your data lives

| | Results database, live captures | Configuration |
|---|---|---|
| Installed, Linux | `~/.local/share/changeling/` (or `$XDG_DATA_HOME`) | `~/.config/changeling/config.yaml` (or `$XDG_CONFIG_HOME`) |
| Installed, Windows | `%LOCALAPPDATA%\changeling\` | `%APPDATA%\changeling\config.yaml` |
| Source checkout | `./data/`, `./out/gui/` | `changeling/config/config.yaml` (the shipped defaults) until you save Settings, then `./config.local.yaml` (git-ignored) |
| `CHANGELING_HOME` set | `$CHANGELING_HOME/data/` | `$CHANGELING_HOME/config.yaml` |

The configuration file is created from the built-in default the first time it is needed. `--db`, `--config`,
`--out-dir` and `--workdir` always override these locations. The results database and live-capture folders
hold fingerprints and packets of your own traffic; they are created private (mode 700) and are never uploaded
anywhere.

### Development setup

```bash
git clone <repository> && cd <repository>
python -m venv venv && source venv/bin/activate
pip install -e .[dev]
python -m pytest -q                      # no network or root needed
node --test tests/js/*.test.mjs          # GUI unit tests (optional, needs Node)
```

## Usage

```bash
changeling demo [--report R.md] [--llm]                     # 21 synthetic labeled scenarios + metrics
changeling analyze capture.pcap [--keylog keys.log] [--report R.md] [--llm] [--no-db]
changeling gui [--port 8765] [--no-browser]                 # local dashboard on http://localhost:8765
changeling setup                                            # what works on this machine
changeling check-capture [--iface wlo1]                     # can dumpcap capture here? prints the fix
changeling live-capture --iface wlo1 [--window 30] [--horizon 10] [--max-minutes 60] [--keylog keys.log] [--no-db]
changeling db-summary                                       # what the results database holds
changeling export-csv flows [--run latest] [-o flows.csv]   # CSV of a stored run
changeling build-dataset [-o reports/dataset]               # train/test dataset from stored, labeled runs
changeling verify-log A.jsonl                               # exit 1 = chain broken, 2 = file missing
```

From a source checkout, `python -m changeling.cli …` and `python -m changeling.gui.server` do the same.

The dashboard is a local-only web app (it listens on 127.0.0.1): Run, Overview, Sessions, Flows, History,
Evaluation and Audit screens, a Settings drawer, four themes (Light, Dark, Cyberpunk, Matrix), and analyses
that run in the background with their real pipeline stages shown.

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
changeling live-capture --iface eth0 --max-minutes 1 --keylog ~/sslkeys.log   # Ctrl-C stops, analyzes and stores
changeling analyze mine.pcap --keylog ~/sslkeys.log --report mine.md               # or: a capture file you already have
```

The key log contains session secrets. Keep it private. The GUI deletes an uploaded key log
right after using it.

### Live capture

`live-capture` (and the GUI's Run → Live capture panel) records with Wireshark's `dumpcap` in rolling
windows: every window (30 s by default) the last 10 minutes are re-analyzed as a preview, and Stop (Ctrl-C)
analyzes the whole capture once and stores it as one ordinary run. Previews are never stored or audited.
The capture folder (`<data folder>/live/<UTC stamp>/` from the CLI, `<workdir>/live/<stamp>/` from the GUI) is kept,
since it holds your traffic. A connection that crosses a window boundary is still whole in the final run;
in a preview its later half can look like it began mid-connection.

Capture permission is granted **once**, with your system's usual Wireshark step; this program never runs
sudo or changes your system. `changeling setup` (or `check-capture`) tells you what's missing:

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

Every `analyze` run is stored in the results database (SQLite, `results.db` in the data folder above): fingerprints, check
results with evidence, verdicts and explanations. It's our own corpus for later
evaluation and possible future comparison. Detection never reads it.

### Scoring

Weights and thresholds live in your configuration file (see the table above; the GUI's Settings drawer edits it). `null` means the built-in default.
Per-layer weights scale the points of the checks that compare that layer.

## Status

Working end to end:
- pcap/pcapng loading (IPv4 and IPv6 defragmentation), flow construction, gap-tolerant TCP reassembly
- JA4 / JA4S / JA4T / JA4H / JA4H2 / JA4X extraction and the QUIC variant of JA4, validated against FoxIO's
  reference outputs (`tests/test_foxio_vectors.py`)
- decryption of your own captures with a TLS key log: TLS 1.2 and 1.3, QUIC, HTTP/1.1, HTTP/2, HTTP/3
- 14 per-flow consistency checks and 1 cross-flow session check, including certificate chain validation
  against the public root list (the `certifi` package, with real signature verification), static configurable scoring, four verdicts
  (CONSISTENT / UNCERTAIN / SUSPICIOUS / FLAGGED)
- hash-chained audit log, SQLite results database, labeling, dataset builder
- evaluation metrics, Markdown report with charts, optional explanations written by a local model
- live capture in rolling windows, CLI and local web dashboard

Known limits (details in [`docs/limitations.md`](docs/limitations.md)): an impersonator running on the same operating
system it claims is not caught; without a key log only the visible-layer checks run (a TLS 1.3 certificate chain
is not visible either); chain failures are judged only for captures within a year of the root list's date; the
labeled real captures all come from one Linux laptop, so the measured numbers show that
the checks work on real traffic, not a real-world detection rate.

## Licence

The project's own code is MIT-licensed (`LICENSE`). The JA4+ fingerprinting methods it implements belong to
FoxIO and stay under FoxIO's licences (JA4: BSD 3-Clause; JA4S, JA4H, JA4X, JA4T and the other JA4+ methods:
FoxIO License 1.1, non-commercial use). See `NOTICE` and `licenses/`. This is a free, non-commercial
student and research project and is not affiliated with FoxIO.
