"""LLM explanation layer (Ollama), with a fake client -- no network, no Ollama needed."""

import datetime
import json

from crosslayer.detection.session_grouping import group_into_sessions
from crosslayer.detection.session_scoring import analyze_session
import pytest

from crosslayer.explanation import llm_explainer
from crosslayer.explanation.llm_explainer import LLMExplainer, OllamaClient, ollama_host, session_evidence
from crosslayer.models.flow_fingerprint import FlowFingerprint


def _bundle(flow_id, **kw):
    base = dict(flow_id=flow_id, protocol="tcp", captured_at=datetime.datetime(2026, 1, 1), src_ip="198.51.100.7",
                dst_ip="203.0.113.9", ja4t="t", ja4="j", sni="example.com", http_host_header="evil.example",
                alpn_selected="http/1.1", http_version_family="http1", user_agent="Mozilla/5.0 Chrome/131")
    base.update(kw)
    return FlowFingerprint(**base)


class _FakeClient:
    """Mimics OllamaClient.chat(body) and records each request body.
    Answers a session request or the summary request, by the schema asked for."""

    def __init__(self, session_reply=None, raises=None, done_reason="stop", content=None,
                 prompt_eval_count=100, fail_on_call=None):
        self.calls = []
        self.session_reply, self.raises, self.done_reason = session_reply, raises, done_reason
        self.content, self.prompt_eval_count, self.fail_on_call = content, prompt_eval_count, fail_on_call

    def chat(self, body):
        self.calls.append(body)
        if self.raises:
            raise self.raises
        if self.fail_on_call == len(self.calls):
            raise ValueError("bad output")
        if "summary" in body["format"]["properties"]:
            reply = {"summary": "One session flagged."}
        else:
            reply = self.session_reply or {"explanation": "SNI and Host differ.", "recommended_action": "Check the proxy."}
        content = self.content if self.content is not None else json.dumps(reply)
        return {"message": {"role": "assistant", "content": content}, "done": True,
                "done_reason": self.done_reason, "prompt_eval_count": self.prompt_eval_count}


def _sent_payload(call):
    return json.loads(call["messages"][1]["content"].split("\n\n", 1)[1])


def _results():
    bundles = [_bundle("f1")]
    return [analyze_session(s) for s in group_into_sessions(bundles)], bundles


def test_llm_text_is_added_but_verdict_and_reasons_stay_the_detectors():
    results, bundles = _results()
    client = _FakeClient()
    report = LLMExplainer(client=client).explain(results, bundles)
    explanation = report.explanations[0]
    assert report.source == "llm" and report.summary == "1 session analysed: 1 FLAGGED. One session flagged."
    assert explanation.source == "llm" and explanation.narrative == "SNI and Host differ."
    assert explanation.verdict == results[0].verdict == "FLAGGED"
    assert [r.source for r in explanation.reasons] == ["sni_matches_host_header"]   # rule evidence kept
    assert len(client.calls) == 2                                            # 1 session + 1 summary
    call = client.calls[0]
    assert call["model"] == "qwen2.5:14b" and call["stream"] is False
    assert call["format"] == llm_explainer._SESSION_SCHEMA                   # constrained decoding
    assert client.calls[1]["format"] == llm_explainer._SUMMARY_SCHEMA
    for schema in llm_explainer.RESPONSE_SCHEMAS:
        assert "verdict" not in json.dumps(schema)                           # the model can't return one
    assert call["messages"][0]["role"] == "system"
    assert call["options"]["num_ctx"] == llm_explainer.NUM_CTX


def test_any_llm_failure_falls_back_to_rule_based_text():
    results, bundles = _results()
    for client in (_FakeClient(raises=ConnectionError("cannot reach Ollama")),
                   _FakeClient(raises=RuntimeError("Ollama returned HTTP 404: model not found")),
                   _FakeClient(done_reason="length"),                       # cut off
                   _FakeClient(prompt_eval_count=llm_explainer.NUM_CTX),     # prompt silently truncated
                   _FakeClient(content="not json"),
                   _FakeClient(content="[1, 2]")):
        report = LLMExplainer(client=client).explain(results, bundles)
        assert report.source == "rules" and report.explanations[0].narrative == ""
        assert "unavailable" in report.note


def test_one_bad_session_falls_back_alone_and_the_run_continues():
    bundles = [_bundle(f"f{i}", src_ip=f"198.51.100.{i}") for i in range(3)]
    results = [analyze_session(s) for s in group_into_sessions(bundles)]
    client = _FakeClient(fail_on_call=2)
    report = LLMExplainer(client=client).explain(results, bundles)
    assert [e.source for e in report.explanations] == ["llm", "rules", "llm"]
    assert report.summary.endswith("One session flagged.") and len(client.calls) == 4
    assert "no explanation for 1" in report.note and "bad output" in report.note


def test_unreachable_server_stops_after_the_first_request():
    bundles = [_bundle(f"f{i}", src_ip=f"198.51.100.{i}") for i in range(5)]
    results = [analyze_session(s) for s in group_into_sessions(bundles)]
    client = _FakeClient(raises=ConnectionError("cannot reach Ollama"))
    report = LLMExplainer(client=client).explain(results, bundles)
    assert report.source == "rules" and len(client.calls) == 1


def test_redaction_hides_ip_addresses_everywhere_in_the_payload():
    results, bundles = _results()
    client = _FakeClient()
    LLMExplainer(client=client, redact_ips=True).explain(results, bundles)
    sent = client.calls[0]["messages"][1]["content"]
    assert "198.51.100.7" not in sent and "203.0.113.9" not in sent and "host-1" in sent


def test_evidence_contains_only_applicable_checks_with_their_layers():
    results, bundles = _results()
    evidence = session_evidence(results[0], {b.flow_id: b for b in bundles})
    names = {c["check"] for c in evidence["flows"][0]["checks"]}
    assert "sni_matches_host_header" in names
    assert all(c["layers"] for c in evidence["flows"][0]["checks"])
    assert "client_ttl_is_stable" in evidence["flows"][0]["inapplicable_checks"]


def test_entries_without_text_fall_back_to_rules():
    results, bundles = _results()
    client = _FakeClient(session_reply={"explanation": "  ", "recommended_action": ""})
    report = LLMExplainer(client=client).explain(results, bundles)
    assert report.source == "rules" and report.explanations[0].narrative == ""


def test_each_request_carries_exactly_one_session_and_the_summary_only_rule_facts():
    bundles = [_bundle(f"f{i}", src_ip=f"198.51.100.{i}") for i in range(4)]
    results = [analyze_session(s) for s in group_into_sessions(bundles)]
    client = _FakeClient()
    report = LLMExplainer(client=client).explain(results, bundles)
    assert all(e.source == "llm" for e in report.explanations) and report.note is None
    sessions = [_sent_payload(c)["session_id"] for c in client.calls[:-1]]
    assert sorted(sessions) == sorted(r.session_id for r in results)
    overview = _sent_payload(client.calls[-1])
    assert {o["verdict"] for o in overview} == {"FLAGGED"}
    assert overview[0]["protocols"] == ["tcp"] and overview[0]["decrypted_with_keylog"] is False
    assert "SNI and Host differ." not in json.dumps(overview)               # no LLM text fed back in


def test_layers_seen_tells_the_model_what_was_visible():
    seen = session_evidence(_results()[0][0], {"f1": _bundle("f1", decrypted=True, ja4h="h")})
    assert seen["flows"][0]["layers_seen"] == ["tcp/ip", "tls client hello", "http"]
    quic = session_evidence(_results()[0][0], {"f1": _bundle("f1", protocol="quic", ja4t=None, ja4=None,
                                                             ja4q="q", http_host_header=None, user_agent=None)})
    assert quic["flows"][0]["layers_seen"] == ["quic", "tls client hello"]


@pytest.mark.parametrize("env, expected", [
    (None, "http://127.0.0.1:11434"),
    ("0.0.0.0", "http://127.0.0.1:11434"),
    ("0.0.0.0:9999", "http://127.0.0.1:9999"),
    ("gpu-box:11434", "http://gpu-box:11434"),
    ("https://ollama.example/", "https://ollama.example:443"),
    ("http://10.0.0.5", "http://10.0.0.5:80"),
])
def test_ollama_host_follows_the_ollama_cli_convention(monkeypatch, env, expected):
    if env is None:
        monkeypatch.delenv("OLLAMA_HOST", raising=False)
    else:
        monkeypatch.setenv("OLLAMA_HOST", env)
    assert ollama_host() == expected


def test_unreachable_ollama_gives_a_clear_fallback_note():
    results, bundles = _results()
    client = OllamaClient(host="http://127.0.0.1:9", timeout=2)        # discard port: nothing listens
    report = LLMExplainer(client=client).explain(results, bundles)
    assert report.source == "rules" and "is `ollama serve` running?" in report.note


def test_stray_json_debris_is_trimmed_from_model_text():
    results, bundles = _results()
    client = _FakeClient(session_reply={"explanation": "SNI and Host differ. }", "recommended_action": "Check.\"}"})
    explanation = LLMExplainer(client=client).explain(results, bundles).explanations[0]
    assert explanation.narrative == "SNI and Host differ." and explanation.recommended_action == "Check."


def test_counts_in_the_summary_come_from_code_not_the_model():
    bundles = [_bundle("f1"), _bundle("f2", src_ip="198.51.100.8", http_host_header="example.com")]
    results = [analyze_session(s) for s in group_into_sessions(bundles)]
    report = LLMExplainer(client=_FakeClient()).explain(results, bundles)
    assert report.summary.startswith("2 sessions analysed: 1 FLAGGED, 1 CONSISTENT.")
