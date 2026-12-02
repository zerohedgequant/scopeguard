import os

import pytest
from sqlalchemy import create_engine, inspect, text

from scopeguard import ner
from scopeguard.classify import Vault, classify_text
from scopeguard.db import make_engine


def test_rule_names_in_lending_text():
    v = Vault()
    out = v.tokenize("Borrower: Asha Verma. Guarantor - Imran Shaikh. Cc Smt. Lakshmi Devi. Dear Priya,")
    assert "Asha" not in out and "Imran" not in out and "Lakshmi" not in out and "Priya" not in out
    assert out.count("<PERSON_") == 4
    assert v.restore(out).startswith("Borrower: Asha Verma.")


def test_rule_names_skip_non_names():
    assert "<PERSON" not in Vault().tokenize("Name: Not provided. Customer: The account is overdue.")


def test_names_do_not_raise_file_sensitivity():
    assert classify_text("Dear Priya, the meeting moved to 4pm.").sensitivity == "internal"


def test_names_off(monkeypatch):
    monkeypatch.setenv("SCOPEGUARD_NER", "off")
    assert "<PERSON" not in Vault().tokenize("Borrower: Asha Verma")


def test_presidio_finds_names_without_labels(monkeypatch):
    monkeypatch.setenv("SCOPEGUARD_NER", "auto")
    ner._presidio.cache_clear()
    if not ner.presidio_available():
        pytest.skip("presidio or spaCy model not installed")
    out = Vault().tokenize("Ravi Shankar met Meena Iyer at the Pune branch on Monday.")
    assert "Ravi" not in out and "Meena" not in out and "Pune" in out


def test_additive_migration(tmp_path):
    url = f"sqlite:///{tmp_path}/old.db"
    eng = create_engine(url)
    with eng.begin() as c:  # a database from before tenants.llm_mode existed
        c.execute(text("CREATE TABLE tenants (id VARCHAR PRIMARY KEY, name VARCHAR, mode VARCHAR, "
                       "approvals_enabled BOOLEAN, default_sensitivity VARCHAR, admin_key_hash VARCHAR, "
                       "slack_webhook VARCHAR, created_at DATETIME)"))
        c.execute(text("INSERT INTO tenants (id, name, mode, admin_key_hash) VALUES ('t1','Old','monitor','h')"))
    eng = make_engine(url)
    assert "llm_mode" in {c["name"] for c in inspect(eng).get_columns("tenants")}
    with eng.begin() as c:
        assert c.execute(text("SELECT llm_mode FROM tenants WHERE id='t1'")).scalar() == "tokenize"
    assert os.path.exists(f"{tmp_path}/old.db")


def test_roles(env):
    comp = env.post("/v1/keys", {"name": "cco@lender.in", "role": "compliance"})["key"]
    aud = env.post("/v1/keys", {"name": "ext-auditor", "role": "auditor"})
    H = lambda k: {"Authorization": f"Bearer {k}"}  # noqa: E731
    # compliance can create walls but not agents or keys
    assert env.c.post("/v1/barriers", headers=H(comp), json={"group_a": "a", "group_b": "b"}).status_code == 200
    assert env.c.post("/v1/agents", headers=H(comp), json={"name": "x", "owner_email": "x@y"}).status_code == 403
    assert env.c.post("/v1/keys", headers=H(comp), json={"name": "me2", "role": "admin"}).status_code == 403
    assert env.c.get("/v1/keys", headers=H(comp)).status_code == 403
    # auditor: read and verify only
    assert env.c.get("/v1/audit/verify", headers=H(aud["key"])).json()["ok"]
    assert env.c.get("/v1/reports/export?format=md", headers=H(aud["key"])).status_code == 200
    assert env.c.post("/v1/barriers", headers=H(aud["key"]), json={"group_a": "a", "group_b": "c"}).status_code == 403
    # the audit chain records which key really made the change
    ev = [e for e in env.get("/v1/events") if e["action"] == "barrier/create"][0]
    assert ev["detail"]["via_key"] == "cco@lender.in (compliance)"
    # revoked keys stop working
    env.c.delete(f"/v1/keys/{aud['id']}", headers=env.admin)
    assert env.c.get("/v1/audit/verify", headers=H(aud["key"])).status_code == 401


def _wall_pending(env):
    env.post("/v1/rules", {"pattern": "loans://**", "groups": ["own"]})
    env.post("/v1/rules", {"pattern": "colending://bank-x/**", "groups": ["bankx"]})
    env.post("/v1/barriers", {"group_a": "own", "group_b": "bankx"})
    a = env.agent(name="collections-bot", group="collections")
    t = env.task(a["id"], ["loans://**", "colending://**"], broad_scope_reason="Month-end collections run")
    env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-1042")
    r = env.call(a["agent_key"], "get_colending_book", t["id"], partner="bank-x")
    return r["error"]["data"]["approval_id"]


def _slack_post(env, secret, approval_id, action="sg_approve", ts=None, tamper=False):
    import hashlib
    import hmac
    import json as j
    import time
    from urllib.parse import urlencode
    ts = str(int(time.time())) if ts is None else ts
    body = urlencode({"payload": j.dumps({"user": {"username": "cco"},
                                          "actions": [{"action_id": action, "value": approval_id}]})})
    sig = "v0=" + hmac.new(secret.encode(), f"v0:{ts}:{body}".encode(), hashlib.sha256).hexdigest()
    if tamper:
        body = body.replace("cco", "eve")
    return env.c.post("/slack/actions", content=body, headers={
        "content-type": "application/x-www-form-urlencoded", "x-slack-request-timestamp": ts,
        "x-slack-signature": sig})


def test_slack_buttons(env):
    env.patch("/v1/tenant", {"slack_signing_secret": "s3cret"})
    apr = _wall_pending(env)
    assert _slack_post(env, "wrong", apr).status_code == 401
    assert _slack_post(env, "s3cret", apr, tamper=True).status_code == 401
    assert _slack_post(env, "s3cret", apr, ts="1000").status_code == 401  # replay of an old request
    r = _slack_post(env, "s3cret", apr)
    assert r.status_code == 200 and "Approved" in r.json()["text"]
    a = [x for x in env.get("/v1/approvals") if x["id"] == apr][0]
    assert a["status"] == "approved" and a["decided_by"] == "slack:cco"
    assert "Already approved" in _slack_post(env, "s3cret", apr, action="sg_deny").json()["text"]
