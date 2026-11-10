"""
Section 14 -- LLM explanation layer (local model via Ollama).

Turns the detector's structured evidence into plain-language explanations
and an executive summary for the report. The model EXPLAINS; it never DECIDES:

  - Verdicts, scores and failed checks come from the rule-based detector and
    are passed to the model as fixed facts. The response schema has no
    verdict field, and nothing from the response is used except prose.
  - The rule-based Reasons stay in every Explanation, so the report always
    shows the detector's exact evidence next to the model's wording.
  - Any failure -- Ollama not running, model not pulled, timeout, output that
    doesn't parse or was cut off -- falls back to the rule-based explanations
    (reporting/explanation.py). The pipeline never fails because of the LLM.

Provider: a local Ollama server (https://ollama.com), default model
qwen2.5:14b. It replaced Claude on 2026-11-04 (the user's choice: no API
credits needed). 14B became the default the same day, after a live side-by-
side: 7B invented numbers ("40 out of 6 checks") and misstated the summary,
14B made no factual error, at ~3x the time on an RTX 4050 (6 GB VRAM, so
the model runs ~65% on CPU). qwen2.5:7b-instruct-q4_K_M remains the fast
option via --llm-model. Talks to Ollama's REST API (POST /api/chat)
with the standard library only, so there is no SDK dependency.

  - Structured output: the JSON schema below is passed as Ollama's `format`,
    which constrains decoding to it. The parsed result is still validated
    defensively (unknown session ids are ignored, missing ones fall back).
  - One session per request, then one small request for the run summary.
    A 7B model given several sessions at once skipped some and mixed facts
    between them (seen live on the FoxIO Chrome/Cloudflare capture), so it
    only ever sees one session's evidence. A session that fails falls back
    to rule text on its own; an unreachable server stops the run at once
    instead of timing out once per session.
  - Hallucination guard: each flow carries `layers_seen`, computed by code
    from the fingerprint fields, so the model doesn't have to infer what was
    visible (live, it claimed an HTTP layer was hidden in a decrypted flow).
  - Counting: the summary's first sentence (sessions per verdict) is
    written by code; live, the model miscounted 20 sessions as 16.
  - Context: Ollama silently drops the START of a prompt that exceeds
    `num_ctx` -- that would cut the system prompt -- so a response whose
    prompt_eval_count reached num_ctx is rejected.
  - Server: OLLAMA_HOST if set (same variable the ollama CLI uses), else
    http://127.0.0.1:11434. With the default host nothing leaves this
    machine; if OLLAMA_HOST points elsewhere, capture metadata (hostnames,
    User-Agents, fingerprints, IPs unless redact_ips=True) goes there.
    Still opt-in (CLI --llm, GUI checkbox) because a local model is slow
    and adds nothing to the verdicts.
"""

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, replace
from typing import Any, Iterable, Optional

from changeling.detection.session_scoring import SessionResult
from changeling.models.flow_fingerprint import FlowFingerprint
from changeling.reporting.explanation import Explanation, explain_session

DEFAULT_MODEL = "qwen2.5:14b"
FAST_MODEL = "qwen2.5:7b-instruct-q4_K_M"   # suggested for quick runs (--llm-model)
DEFAULT_HOST = "http://127.0.0.1:11434"
NUM_CTX = 16384                    # context window requested from Ollama (qwen2.5 supports 32k)
NUM_PREDICT = 1024                 # cap on generated tokens per request (a few sentences of JSON)
TEMPERATURE = 0.2                  # low: we want faithful restatement, not creativity
REQUEST_TIMEOUT_SECONDS = 600      # 14B partly on CPU: ~40 s per session here

SYSTEM_PROMPT = """You write the explanation section of a network-security report produced by a \
cross-layer fingerprint impersonation detector.

How the detector works: for each connection it extracts fingerprints from every layer (TCP/IP, TLS \
ClientHello and ServerHello, HTTP, certificate, DNS seen in the same capture) and runs rule-based \
consistency checks that ask whether the connection's layers agree with each other. It never compares \
against a database of known clients. Each check is "applicable" only when the capture contained the data \
it needs; inapplicable checks are neither passes nor failures. A session's verdict is CONSISTENT (enough \
checks applied, none failed), UNCERTAIN (too few checks applied to judge), SUSPICIOUS (some failed, below \
the flag threshold) or FLAGGED (at or above it).

Your job is to explain, not to judge:
- Treat every verdict, score and check result as fixed. Never suggest a different verdict.
- Use only the evidence given. Do not invent fingerprints, hosts, software names or attack attributions. \
If you mention what a pattern is typical of, say it is typical, not that it happened.
- Write for a security analyst who knows networking but not this tool: what was compared, what disagreed, \
why that matters, plausible benign explanations where they exist, and the most useful next step.
- For CONSISTENT sessions, say briefly what was verified and what could not be seen (e.g. the HTTP layer \
of an encrypted connection without a key log).
- For UNCERTAIN sessions, say what evidence was missing.
- What was visible is stated in each flow's `layers_seen` (computed by the detector, always correct). \
`decrypted_with_keylog: true` means the encrypted traffic WAS decrypted, so its HTTP layer and certificate \
were seen. If a layer is in `layers_seen`, it WAS observed (plain or decrypted) -- whether or not \
decrypted_with_keylog is true. Never claim a layer was hidden, missing or unverifiable when it is listed in \
`layers_seen`.
- Do not invent numbers: no maximum scores, no totals or counts that are not given.
- Be concise: 2-5 sentences. Plain text, no Markdown headings."""

SESSION_INSTRUCTION = "Explain this one session's detector result. The session is given as JSON."
SUMMARY_INSTRUCTION = ("Write the executive summary for this whole run, 3-6 sentences. Each session is given "
                       "as JSON with its fixed verdict and the checks that failed. The report already states how "
                       "many sessions got each verdict, so do NOT count sessions or give totals; describe the "
                       "main findings and what to look at first.")

_SESSION_SCHEMA = {
    "type": "object",
    "properties": {
        "explanation": {"type": "string", "description": "2-5 sentences explaining this session's result."},
        "recommended_action": {"type": "string", "description": "The most useful next step, one sentence."},
    },
    "required": ["explanation", "recommended_action"],
    "additionalProperties": False,
}

_SUMMARY_SCHEMA = {
    "type": "object",
    "properties": {"summary": {"type": "string", "description": "3-6 sentence executive summary of the run."}},
    "required": ["summary"],
    "additionalProperties": False,
}

RESPONSE_SCHEMAS = (_SESSION_SCHEMA, _SUMMARY_SCHEMA)   # neither has a verdict field, on purpose


@dataclass
class LLMReport:
    explanations: list[Explanation]
    summary: str              # executive summary; "" when the LLM wasn't used
    source: str               # "llm" | "rules"
    note: Optional[str] = None  # why the fallback was used, if it was


# ---------------------------------------------------------------------------
# evidence payload
# ---------------------------------------------------------------------------

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")


class _Redactor:
    """Replaces IP addresses with stable placeholders (host-1, host-2, ...)
    so the same address reads the same everywhere in one request."""

    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.names: dict[str, str] = {}

    def __call__(self, ip: Optional[str]) -> Optional[str]:
        if not self.enabled or not ip:
            return ip
        return self.names.setdefault(ip, f"host-{len(self.names) + 1}")

    def text(self, value: str) -> str:
        if not self.enabled:
            return value
        value = _IPV4.sub(lambda m: self(m.group(0)), value)
        return _IPV6.sub(lambda m: self(m.group(0)) if m.group(0).count(":") >= 2 else m.group(0), value)


def layers_seen(bundle: FlowFingerprint) -> list[str]:
    """Which layers the capture actually showed for this flow, from the
    fingerprint fields alone (so the LLM never has to guess)."""
    seen = []
    if bundle.ja4t or bundle.originator_ttls:
        seen.append("tcp/ip")
    if bundle.ja4q:
        seen.append("quic")
    if bundle.ja4 or bundle.ja4q:
        seen.append("tls client hello")
    if bundle.ja4s:
        seen.append("tls server hello")
    if bundle.ja4h or bundle.user_agent or bundle.http_host_header:
        seen.append("http")
    if bundle.ja4x or bundle.cert_is_self_signed is not None:
        seen.append("certificate")
    if bundle.dns_answers_for_sni or bundle.dns_addresses_for_name:
        seen.append("dns")
    return seen


def _flow_evidence(bundle: Optional[FlowFingerprint], redact: _Redactor) -> dict[str, Any]:
    if bundle is None:
        return {}
    return {
        "protocol": bundle.protocol,
        "layers_seen": layers_seen(bundle),
        "client": redact(bundle.src_ip),
        "server": redact(bundle.dst_ip),
        "sni": bundle.sni,
        "http_host": bundle.http_host_header,
        "user_agent": bundle.user_agent,
        "http_version": bundle.http_version_family,
        "tls_version_code": bundle.tls_version_code,
        "alpn_offered": bundle.alpn_offered,
        "alpn_selected": bundle.alpn_selected,
        "decrypted_with_keylog": bundle.decrypted,
        "fingerprints": {k: getattr(bundle, k) for k in ("ja4t", "ja4", "ja4s", "ja4h", "ja4h2", "ja4q", "ja4x")
                         if getattr(bundle, k)},
        "certificate": None if bundle.cert_is_self_signed is None else {
            "common_name": bundle.cert_subject_common_name, "san": bundle.cert_san_dns_names,
            "self_signed": bundle.cert_is_self_signed, "expired": bundle.cert_is_expired},
    }


def session_evidence(result: SessionResult, bundles: dict[str, FlowFingerprint],
                     redact: Optional[_Redactor] = None) -> dict[str, Any]:
    """The structured facts the model gets for one session -- everything the
    detector recorded, nothing it didn't."""
    redact = redact or _Redactor(False)

    def _redact_evidence(evidence: dict) -> dict:
        if not redact.enabled:
            return evidence
        out = dict(evidence)
        if "dst_ip" in out:
            out["dst_ip"] = redact(out["dst_ip"])
        if "dns_answers" in out:
            out["dns_answers"] = [redact(ip) for ip in out["dns_answers"]]
        return out

    return {
        "session_id": result.session_id,
        "verdict": result.verdict,
        "score": result.score.score,
        "applicable_checks": result.score.applicable_count,
        "points_by_failed_check": result.score.contributions,
        "flows": [
            {
                "flow_id": j.flow_id,
                "flow_verdict": j.verdict,
                **_flow_evidence(bundles.get(j.flow_id), redact),
                "checks": [
                    {"check": c.check_name, "passed": c.passed, "severity": c.severity,
                     "layers": list(c.layers), "detail": redact.text(c.detail),
                     "evidence": _redact_evidence(c.evidence)}
                    for c in j.checks if c.applicable
                ],
                "inapplicable_checks": [c.check_name for c in j.checks if not c.applicable],
            }
            for j in result.flow_judgements
        ],
        "session_checks": [
            {"check": c.check_name, "passed": c.passed, "severity": c.severity,
             "layers": list(c.layers), "detail": redact.text(c.detail), "evidence": c.evidence}
            for c in result.session_checks if c.applicable
        ],
        "drift_events": [
            {"flow_id": d.flow_id, "field": d.field_name, "baseline": d.baseline_value,
             "observed": d.observed_value, "detail": d.detail}
            for d in result.drift_events
        ],
    }


# ---------------------------------------------------------------------------
# explainer
# ---------------------------------------------------------------------------

def _rules_report(results: list[SessionResult], note: Optional[str]) -> LLMReport:
    return LLMReport([explain_session(r) for r in results], "", "rules", note)


def ollama_host() -> str:
    """OLLAMA_HOST the way the ollama CLI reads it: no scheme -> http on
    port 11434; an explicit http:// or https:// scheme defaults to port
    80 / 443; 0.0.0.0 (a bind address) means "this machine"."""
    raw = os.environ.get("OLLAMA_HOST", "").strip()
    if not raw:
        return DEFAULT_HOST
    default_port = "11434"
    if "://" in raw:
        scheme, rest = raw.split("://", 1)
        default_port = {"http": "80", "https": "443"}.get(scheme, default_port)
    else:
        scheme, rest = "http", raw
    hostport = rest.split("/", 1)[0]
    if hostport.startswith("0.0.0.0"):
        hostport = "127.0.0.1" + hostport[len("0.0.0.0"):]
    if ":" not in hostport.rsplit("]", 1)[-1]:
        hostport += ":" + default_port
    return f"{scheme}://{hostport}"


def open_url(request, timeout: float):
    """urlopen, except that a server on this machine is asked directly.

    urllib sends every http request through `http_proxy` when that variable is
    set, including one for 127.0.0.1 unless `no_proxy` lists it. A proxy
    cannot reach OUR loopback, so the local Ollama looked unreachable on any
    machine with a proxy configured. A remote OLLAMA_HOST keeps the system's
    proxy settings."""
    url = request if isinstance(request, str) else request.full_url
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host == "localhost" or host == "::1" or host.startswith("127."):
        return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=timeout)
    return urllib.request.urlopen(request, timeout=timeout)


class OllamaClient:
    """Minimal client for POST /api/chat (non-streaming)."""

    def __init__(self, host: Optional[str] = None, timeout: float = REQUEST_TIMEOUT_SECONDS):
        self.host = (host or ollama_host()).rstrip("/")
        self.timeout = timeout

    def chat(self, body: dict) -> dict:
        request = urllib.request.Request(self.host + "/api/chat", data=json.dumps(body).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
        try:
            with open_url(request, timeout=self.timeout) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as exc:   # e.g. 404 "model ... not found, try pulling it first"
            try:
                message = json.loads(exc.read()).get("error", "")
            except Exception:
                message = ""
            raise RuntimeError(f"Ollama returned HTTP {exc.code}" + (f": {message}" if message else "")) from None
        except urllib.error.URLError as exc:
            raise ConnectionError(f"cannot reach Ollama at {self.host} ({exc.reason}); "
                                  "is `ollama serve` running?") from None


class LLMExplainer:
    def __init__(self, client: Any = None, model: str = DEFAULT_MODEL, redact_ips: bool = False):
        self._client = client
        self.model = model
        self.redact_ips = redact_ips

    def _get_client(self):
        if self._client is None:
            self._client = OllamaClient()
        return self._client

    def _request(self, instruction: str, payload: Any, schema: dict) -> dict:
        reply = self._get_client().chat({
            "model": self.model,
            "stream": False,
            "format": schema,
            "options": {"temperature": TEMPERATURE, "num_ctx": NUM_CTX, "num_predict": NUM_PREDICT},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": instruction + "\n\n" + json.dumps(payload, indent=1, default=str)},
            ],
        })
        if reply.get("error"):
            raise RuntimeError(str(reply["error"]))
        if reply.get("done_reason") == "length":
            raise RuntimeError("the response was cut off (num_predict reached)")
        if (reply.get("prompt_eval_count") or 0) >= NUM_CTX:
            raise RuntimeError("the prompt filled the whole context window and was truncated")
        text = (reply.get("message") or {}).get("content")
        if not text:
            raise RuntimeError("the response contained no text")
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("the response was not a JSON object")
        return data

    def explain(self, results: Iterable[SessionResult], bundles: Iterable[FlowFingerprint]) -> LLMReport:
        results = list(results)
        if not results:
            return _rules_report(results, None)
        by_flow = {b.flow_id: b for b in bundles}
        redact = _Redactor(self.redact_ips)
        base = {r.session_id: explain_session(r) for r in results}
        written: dict[str, dict] = {}
        problems: list[str] = []
        try:
            for result in results:
                try:
                    item = self._request(SESSION_INSTRUCTION, session_evidence(result, by_flow, redact),
                                         _SESSION_SCHEMA)
                except (ConnectionError, TimeoutError):
                    raise                          # server gone: don't wait out a timeout per session
                except Exception as exc:
                    problems.append(f"{type(exc).__name__}: {exc}")
                    continue
                if _clean(item.get("explanation")):
                    written[result.session_id] = item
            if not written:
                raise RuntimeError(problems[0] if problems else "no session explanation was returned")
            try:
                summary = _clean(self._request(SUMMARY_INSTRUCTION, [_overview(r, by_flow) for r in results],
                                               _SUMMARY_SCHEMA).get("summary"))
                if summary:
                    summary = verdict_counts_sentence(results) + " " + summary
            except (ConnectionError, TimeoutError):
                raise
            except Exception as exc:
                summary = ""
                problems.append(f"summary: {type(exc).__name__}: {exc}")
        except Exception as exc:  # any failure -> rule-based report, never a crash
            return _rules_report(results, f"LLM explanation unavailable ({type(exc).__name__}: {exc}); "
                                          "showing rule-based explanations.")

        explanations = []
        for result in results:
            item = written.get(result.session_id)
            if item is None:
                explanations.append(base[result.session_id])
                continue
            explanations.append(replace(base[result.session_id], narrative=_clean(item["explanation"]),
                                        recommended_action=(_clean(item.get("recommended_action"))
                                                            or base[result.session_id].recommended_action),
                                        source="llm"))
        notes = []
        missing = sum(1 for r in results if r.session_id not in written)
        if missing:
            notes.append(f"The LLM returned no explanation for {missing} session(s); rule-based text used there.")
        if not summary:
            notes.append("The LLM summary could not be written.")
        if problems:
            notes.append("First problem: " + problems[0])
        return LLMReport(explanations, summary, "llm", " ".join(notes) or None)


VERDICT_ORDER = ("FLAGGED", "SUSPICIOUS", "UNCERTAIN", "CONSISTENT")


def verdict_counts_sentence(results: list[SessionResult]) -> str:
    """The run's numbers, written by code, never by the model."""
    counts = {v: sum(1 for r in results if r.verdict == v) for v in VERDICT_ORDER}
    parts = ", ".join(f"{n} {v}" for v, n in counts.items() if n)
    return f"{len(results)} session{'s' if len(results) != 1 else ''} analysed: {parts}."


def _clean(text: Any) -> str:
    """Strip whitespace and the stray closing braces/quotes small models
    sometimes leave at the end of a constrained-JSON string (seen live)."""
    return str(text or "").strip().rstrip('}"').strip()


def _overview(result: SessionResult, by_flow: dict[str, FlowFingerprint]) -> dict[str, Any]:
    """Rule facts only (no LLM-written text), so the summary can't compound
    an error made in one session's explanation."""
    bundles = [by_flow[j.flow_id] for j in result.flow_judgements if j.flow_id in by_flow]
    return {
        "session_id": result.session_id,
        "verdict": result.verdict,
        "score": result.score.score,
        "flows": len(result.flow_judgements),
        "protocols": sorted({b.protocol for b in bundles if b.protocol}),
        "decrypted_with_keylog": any(b.decrypted for b in bundles),
        "layers_seen": sorted({layer for b in bundles for layer in layers_seen(b)}),
        "failed_checks": sorted(result.score.contributions),
        "drift_events": len(result.drift_events),
    }
