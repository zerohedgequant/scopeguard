import json

from demo.mock_llm import SEEN
from scopeguard.classify import Vault, verhoeff_check_digit
from scopeguard.llm_proxy import StreamRestorer

BODY = "12345678901"
AADHAAR = "2" + BODY[1:] + verhoeff_check_digit("2" + BODY[1:])
AADHAAR_SPACED = f"{AADHAAR[:4]} {AADHAAR[4:8]} {AADHAAR[8:]}"
PROMPT = f"Borrower Asha, Aadhaar {AADHAAR_SPACED}, PAN ABCPE1234K, a/c no 50100234567812. Is KYC complete?"


def _openai(env, key, stream=False, **extra):
    return env.c.post("/llm/openai/v1/chat/completions", headers={"Authorization": f"Bearer {key}"},
                      json={"model": "gpt-x", "stream": stream,
                            "messages": [{"role": "user", "content": PROMPT}], **extra})


def test_openai_model_never_sees_pii_and_reply_is_restored(env):
    a = env.agent()
    SEEN.clear()
    r = _openai(env, a["agent_key"])
    sent = json.dumps(SEEN[-1]["body"])
    assert AADHAAR not in sent and AADHAAR_SPACED not in sent and "ABCPE1234K" not in sent
    assert "50100234567812" not in sent
    assert "<AADHAAR_1>" in sent and "<PAN_1>" in sent and "<ACCOUNT_1>" in sent
    assert SEEN[-1]["auth"] == "Bearer sk-provider-openai"  # provider key held by ScopeGuard, not the app
    reply = r.json()["choices"][0]["message"]["content"]
    assert AADHAAR_SPACED in reply and "ABCPE1234K" in reply  # user still sees real values


def test_audit_entry_has_counts_not_content(env):
    a = env.agent()
    _openai(env, a["agent_key"])
    ev = [e for e in env.get("/v1/events") if e["action"] == "llm/send"][0]
    assert ev["decision"] == "redact" and ev["reasons"] == ["pii_redacted"]
    assert ev["detail"]["pii_counts"] == {"aadhaar": 1, "pan": 1, "account": 1}
    assert ev["resource_sensitivity"] == "restricted" and ev["source"] == "llm_proxy"
    assert AADHAAR not in json.dumps(ev) and "ABCPE1234K" not in json.dumps(ev)
    assert env.get("/v1/audit/verify")["ok"]


def test_mask_mode_keeps_reply_masked(env):
    env.patch("/v1/tenant", {"llm_mode": "mask"})
    a = env.agent()
    reply = _openai(env, a["agent_key"]).json()["choices"][0]["message"]["content"]
    assert "<PAN_1>" in reply and "ABCPE1234K" not in reply


def test_off_mode_passes_through_but_records(env):
    env.patch("/v1/tenant", {"llm_mode": "off"})
    a = env.agent()
    SEEN.clear()
    _openai(env, a["agent_key"])
    assert "ABCPE1234K" in json.dumps(SEEN[-1]["body"])
    ev = [e for e in env.get("/v1/events") if e["action"] == "llm/send"][0]
    assert ev["reasons"] == ["pii_sent"] and ev["detail"]["pii_counts"]["pan"] == 1


def test_openai_streaming_restores_split_placeholders(env):
    a = env.agent()
    with env.c.stream("POST", "/llm/openai/v1/chat/completions", headers={"Authorization": f"Bearer {a['agent_key']}"},
                      json={"model": "gpt-x", "stream": True,
                            "messages": [{"role": "user", "content": PROMPT}]}) as r:
        raw = r.read().decode()
    text = ""
    for line in raw.splitlines():
        if line.startswith("data:") and line[5:].strip() != "[DONE]":
            for ch in json.loads(line[5:])["choices"]:
                text += ch["delta"].get("content") or ""
    assert text == "I received: " + PROMPT
    assert raw.rstrip().endswith("data: [DONE]")


def test_anthropic_messages_and_stream(env):
    a = env.agent()
    SEEN.clear()
    h = {"x-api-key": a["agent_key"], "anthropic-version": "2023-06-01"}
    body = {"model": "claude-x", "max_tokens": 100, "system": "Customer PAN is ABCPE1234K",
            "messages": [{"role": "user", "content": [{"type": "text", "text": PROMPT}]}]}
    r = env.c.post("/llm/anthropic/v1/messages", headers=h, json=body)
    sent = json.dumps(SEEN[-1]["body"])
    assert "ABCPE1234K" not in sent and SEEN[-1]["auth"] == "sk-provider-anthropic"
    assert "ABCPE1234K" in r.json()["content"][0]["text"]
    with env.c.stream("POST", "/llm/anthropic/v1/messages", headers=h, json={**body, "stream": True}) as s:
        raw = s.read().decode()
    events = [b for b in raw.split("\n\n") if b.strip()]
    assert all(b.startswith("event: ") for b in events)  # every event keeps its name
    text = "".join(json.loads(b.split("data: ", 1)[1])["delta"]["text"] for b in events
                   if b.startswith("event: content_block_delta"))
    assert text == "I received: " + PROMPT


def test_unknown_key_and_unknown_route(env):
    r = env.c.post("/llm/openai/v1/chat/completions", headers={"Authorization": "Bearer nope"}, json={})
    assert r.status_code == 401
    a = env.agent()
    r = env.c.post("/llm/openai/v1/embeddings", headers={"Authorization": f"Bearer {a['agent_key']}"}, json={})
    assert r.status_code == 404


def test_stream_restorer_unit():
    v = Vault()
    t = v.tokenize("PAN ABCPE1234K end")
    r = StreamRestorer(v)
    parts = [t[i:i + 2] for i in range(0, len(t), 2)]
    assert "".join(r.feed(p) for p in parts) + r.flush() == "PAN ABCPE1234K end"
    r2 = StreamRestorer(v)
    assert r2.feed("x < y") == "x < y"  # a lone '<' is released immediately
