"""Virtual patches: validation, shadow -> active lifecycle, replay, tripwire, patch-lag, drafting."""
import json
from pathlib import Path

import pytest

from scopeguard import vpatch

FEED = json.loads((Path(__file__).resolve().parents[1] / "demo" / "feeds" / "osv-demo.json").read_text())
SERVER = {"server": "lender-loans-mcp", "server_versions": "<1.4.3"}


@pytest.mark.parametrize("match,effect,msg", [
    ({"tool": "get_loan"}, "allow", "only restrict"),
    ({"tool": "*"}, "deny", "too broad"),
    ({"tool": "get_loan", "pattern": "(a+)+$"}, "deny", "nested quantifier"),
    ({"tool": "get_loan", "pattern": "(x)\\1"}, "deny", "backreference"),
    ({"tool": "get_loan", "pattern": "["}, "deny", "does not compile"),
    ({"tool": "get_loan", "pattern": "a" * 201}, "deny", "longer than"),
    ({"tool": "get_loan", "action": "allow"}, "deny", "unknown match fields"),
    ({"tool": "get_loan", "arg": "loan_id"}, "deny", "arg needs a pattern"),
    ({"tool": "get_loan", "server_versions": "<2"}, "deny", "needs server"),
])
def test_validate_rejects(match, effect, msg):
    with pytest.raises(vpatch.PatchError, match=msg):
        vpatch.validate(match, effect)


def test_matches():
    m = vpatch.validate({**SERVER, "tool": "get_*", "arg": "loan_id", "pattern": "^LN-10[0-4]"}, "deny")
    srv = {"name": "lender-loans-mcp", "version": "1.4.2"}
    assert vpatch.matches(m, srv, "get_loan", {"loan_id": "LN-1042"}, None)
    assert not vpatch.matches(m, srv, "get_loan", {"loan_id": "LN-1099"}, None)
    assert not vpatch.matches(m, {**srv, "version": "1.4.3"}, "get_loan", {"loan_id": "LN-1042"}, None)
    assert not vpatch.matches(m, srv, "read_ticket", {"loan_id": "LN-1042"}, None)
    # Replay has only the URI: the pattern runs over the decoded URI.
    assert vpatch.matches(m, srv, "get_loan", None, "loans://LN-1042/record")


def _setup(env, mode="enforce"):
    a = env.agent()
    env.mcp(a["agent_key"], "initialize", {})
    t = env.task(a["id"], ["loans://**"], broad_scope_reason="servicing desk, whole book", ceiling="restricted",
                 max_reads=1000)
    env.patch("/v1/tenant", {"mode": mode})
    return a, t


def _patch(env, **kw):
    body = {"name": "block LN-1042 lookups", "advisory_id": "SGA-DEMO-2026-0001",
            "match": {**SERVER, "tool": "get_loan", "arg": "loan_id", "pattern": "^LN-1042$"}, **kw}
    return env.post("/v1/patches", body)


def test_lifecycle_replay_shadow_active(env):
    a, t = _setup(env)
    call = lambda lid: env.call(a["agent_key"], "get_loan", t["id"], loan_id=lid)  # noqa: E731
    assert "result" in call("LN-1042")
    p = _patch(env)
    assert p["state"] == "draft"
    r = env.c.post(f"/v1/patches/{p['id']}/state", json={"state": "active"}, headers=env.admin)
    assert r.status_code == 422 and "replay" in r.text  # replay first
    rep = env.post(f"/v1/patches/{p['id']}/replay")
    assert rep["would_match"] == 1 and rep["previously_allowed"] == 1
    assert rep["sample_previously_allowed"][0]["uri"] == "loans://LN-1042/record"

    env.post(f"/v1/patches/{p['id']}/state", {"state": "shadow"})
    assert "result" in call("LN-1042")  # shadow: logs only
    ev = [e for e in env.get("/v1/events?limit=5") if e["tool"] == "get_loan"][0]
    assert ev["detail"]["shadow_patches"] == [p["id"]]

    too_long = env.c.post(f"/v1/patches/{p['id']}/state", json={"state": "active", "ttl_days": 31},
                          headers=env.admin)
    assert too_long.status_code == 422
    act = env.post(f"/v1/patches/{p['id']}/state", {"state": "active", "ttl_days": 3})
    assert act["expires_at"]
    r = call("LN-1042")
    assert r["error"]["data"]["reasons"] == ["virtual_patch"] and r["error"]["data"]["virtual_patch"] == p["id"]
    assert "result" in call("LN-1043")  # narrow: other loans unaffected
    env.patch("/v1/tenant", {"mode": "monitor"})
    assert "error" in call("LN-1042")  # an active patch blocks in monitor mode too
    got = [x for x in env.get("/v1/patches") if x["id"] == p["id"]][0]
    assert got["blocks"] == 2 and got["shadow_hits"] == 1
    assert env.get("/v1/audit/verify")["ok"]


def test_tripwire_rolls_back(env):
    a, t = _setup(env)
    p = _patch(env, on_trip="rollback", max_blocks_per_hour=2)
    env.post(f"/v1/patches/{p['id']}/state", {"state": "active", "force": True})
    for _ in range(3):
        assert "error" in env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-1042")
    got = env.get("/v1/patches")[0]
    assert got["state"] == "shadow" and got["tripped_at"]
    assert any(x["detector"] == "patch_tripwire" for x in env.get("/v1/alerts"))
    assert "result" in env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-1042")


def test_tripwire_alert_keeps_blocking(env):
    a, t = _setup(env)
    p = _patch(env, max_blocks_per_hour=1)  # on_trip defaults to alert
    env.post(f"/v1/patches/{p['id']}/state", {"state": "active", "force": True})
    for _ in range(3):
        assert "error" in env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-1042")
    assert env.get("/v1/patches")[0]["state"] == "active"
    assert any(x["detector"] == "patch_tripwire" for x in env.get("/v1/alerts"))


def test_patch_lag_and_advisory_shield(env):
    a, t = _setup(env)
    env.post("/v1/advisories", FEED)
    lag = env.get("/v1/patch-lag")
    assert [(x["advisory_id"], x["status"]) for x in lag] == [("SGA-DEMO-2026-0001", "exposed")]
    d = env.post("/v1/patches/from-advisory", {"advisory_id": "SGA-DEMO-2026-0001", "tool": "search_borrowers"})
    assert d["match"] == {"server": "lender-loans-mcp", "server_versions": "<1.4.3", "tool": "search_borrowers"}
    assert d["state"] == "draft" and d["source"] == "advisory"
    env.post(f"/v1/patches/{d['id']}/replay")
    env.post(f"/v1/patches/{d['id']}/state", {"state": "active"})
    lag = env.get("/v1/patch-lag")
    assert lag[0]["status"] == "shielded" and lag[0]["shielded_by"] == [d["id"]]
    r = env.call(a["agent_key"], "search_borrowers", t["id"], query="Asha")
    assert r["error"]["data"]["reasons"] == ["virtual_patch"]
    assert "result" in env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-1042")


def test_model_drafted_patch_is_validated(env, monkeypatch):
    _setup(env)
    env.post("/v1/advisories", FEED)
    body = {"advisory_id": "SGA-DEMO-2026-0001", "use_model": True}
    off = env.c.post("/v1/patches/from-advisory", json=body, headers=env.admin)
    assert off.status_code == 422 and "SCOPEGUARD_DRAFT_MODEL" in off.text
    seen = {}

    def fake(answer):
        def ask(prompt):
            seen["prompt"] = prompt
            return answer
        return ask

    monkeypatch.setattr(vpatch, "_ask_model", fake({"tool": "search_borrowers", "arg": "query",
                                                    "pattern": "(.+)+", "rationale": "x"}))
    bad = env.c.post("/v1/patches/from-advisory", json=body, headers=env.admin)
    assert bad.status_code == 422 and "nested quantifier" in bad.text
    monkeypatch.setattr(vpatch, "_ask_model", fake({"tool": "drop_tables", "arg": "", "pattern": "", "rationale": ""}))
    assert env.c.post("/v1/patches/from-advisory", json=body, headers=env.admin).status_code == 422
    monkeypatch.setattr(vpatch, "_ask_model", fake({"tool": "search_borrowers", "arg": "query",
                                                    "pattern": "^\\*$", "rationale": "wildcard dumps all"}))
    p = env.post("/v1/patches/from-advisory", body)
    assert p["source"] == "llm" and p["state"] == "draft" and p["on_trip"] == "rollback"
    assert p["match"]["pattern"] == "^\\*$" and "search_borrowers" in seen["prompt"]
    assert "<advisory" in seen["prompt"]


def test_roles_can_not_create_patches_as_analyst(env):
    k = env.post("/v1/keys", {"name": "soc@lender.in", "role": "analyst"})["key"]
    r = env.c.post("/v1/patches", json={"name": "x", "match": {"tool": "get_loan"}},
                   headers={"Authorization": f"Bearer {k}"})
    assert r.status_code == 403
