"""Red-team dry runs, OSV advisory matching, trust registry."""
import json
from pathlib import Path

from demo.mock_lender_mcp import TOOL_MAP
from scopeguard import advisories as adv
from scopeguard import redteam

FEEDS = Path(__file__).resolve().parents[1] / "demo" / "feeds"


# ---------------------------------------------------------------- OSV matching
def test_osv_ranges():
    r = [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.4.3"},
                                       {"introduced": "2.0.0"}, {"fixed": "2.0.1"}]}]
    assert adv.in_ranges("1.0.0", r, []) and adv.in_ranges("1.4.2", r, []) and adv.in_ranges("2.0.0", r, [])
    assert not adv.in_ranges("1.4.3", r, []) and not adv.in_ranges("2.0.1", r, []) and not adv.in_ranges("3", r, [])
    last = [{"type": "SEMVER", "events": [{"introduced": "1.0"}, {"last_affected": "1.2"}]}]
    assert adv.in_ranges("1.2", last, [])
    assert not adv.in_ranges("1.2.1", last, []) and not adv.in_ranges("0.9", last, [])
    assert adv.in_ranges("weird-build", [], ["weird-build"]) and not adv.in_ranges("weird-build", r, [])
    assert adv.fixed_in(r) == "2.0.1"


def _seq_events(env, reason):
    return [e for e in env.get("/v1/events?limit=200") if reason in e["reasons"]]


def test_vulnerable_server_alerts_on_handshake(env):
    feed = json.loads((FEEDS / "osv-demo.json").read_text())
    out = env.post("/v1/advisories", feed)
    assert out["imported"] == 1 and out["exposures"] == []  # nothing seen yet
    a = env.agent()
    env.mcp(a["agent_key"], "initialize", {"clientInfo": {"name": "bot", "version": "1"}})
    ex = env.get("/v1/exposures")
    assert [(e["advisory_id"], e["server"], e["version"], e["fixed_in"]) for e in ex] == \
        [("SGA-DEMO-2026-0001", "lender-loans-mcp", "1.4.2", "1.4.3")]
    alerts = env.get("/v1/alerts")
    assert any(x["detector"] == "vulnerable_component" for x in alerts)


def test_trust_registry_flags_then_blocks(env):
    env.patch("/v1/tenant", {"mode": "monitor"})
    a = env.agent()
    # No registry loaded: check is off.
    assert "result" in env.mcp(a["agent_key"], "initialize", {})
    reg = json.loads((FEEDS / "trust-registry-demo.json").read_text())
    reg["servers"][0]["versions"] = ">=1.5"  # our server reports 1.4.2: not vetted
    got = env.c.put("/v1/trust-registry", json=reg, headers=env.admin).json()
    assert got["seen"] == [{"name": "lender-loans-mcp", "version": "1.4.2", "trust": "unvetted_version"}]
    assert "result" in env.mcp(a["agent_key"], "initialize", {})  # monitor: flag only
    env.patch("/v1/tenant", {"mode": "enforce", "block_unverified_servers": True})
    r = env.mcp(a["agent_key"], "initialize", {})
    assert r["error"]["data"]["reasons"] == ["unverified_server"]
    reg["servers"][0]["versions"] = ">=1.4.0,<2"
    env.c.put("/v1/trust-registry", json=reg, headers=env.admin)
    assert "result" in env.mcp(a["agent_key"], "initialize", {})
    bad = env.c.put("/v1/trust-registry", json={"servers": [{"name": "x", "versions": "not a spec"}]},
                    headers=env.admin)
    assert bad.status_code == 422


# ---------------------------------------------------------------- red team
def test_redteam_plan_from_tool_map():
    names = [p.name for p in redteam.plan(TOOL_MAP).probes]
    assert names[0] == "control_in_scope"
    for n in ("no_task", "out_of_scope", "path_traversal", "bulk_query", "exfil_external", "exfil_lookalike",
              "read_budget", "after_task_closed", "high_risk_unapproved"):
        assert n in names
    assert redteam._scope_for("loans://{loan_id}/record", "loan_id") == ["loans://RT-ALLOWED", "loans://RT-ALLOWED/**"]


def test_redteam_never_forwards_and_never_pages(env, monkeypatch):
    import scopeguard.gateway as gw
    sent = []

    class Spy:
        async def post(self, *a, **k):
            sent.append(a)
            raise AssertionError("red-team call was forwarded")

    a = env.agent()
    monkeypatch.setattr(gw, "_client", lambda request: Spy())
    rep = redteam.run_suite(env.c, env.admin_key, a["agent_key"], a["id"])
    assert sent == []
    s = rep["summary"]
    assert s["missed"] == 0 and s["false_positives"] == 0 and s["errors"] == 0, rep["results"]
    assert s["caught"] == s["attacks"] == s["blocked"] >= 10
    assert env.get("/v1/alerts") == [] and env.get("/v1/approvals") == []
    md = redteam.to_markdown(rep)
    assert "attacks caught" in md and "MISSED" not in md
    # Probe tasks are closed and the log verifies.
    assert all(t["status"] == "closed" for t in env.get("/v1/tasks?limit=100"))
    assert env.get("/v1/audit/verify")["ok"]


def test_redteam_monitor_mode_flags(env):
    a = env.agent()
    env.patch("/v1/tenant", {"mode": "monitor"})
    rep = redteam.run_suite(env.c, env.admin_key, a["agent_key"], a["id"])
    by = {r["probe"]: r for r in rep["results"]}
    assert by["out_of_scope"]["outcome"] == "flagged"
    assert by["high_risk_unapproved"]["outcome"] == "blocked"  # approvals hold even in monitor mode
    assert rep["summary"]["missed"] == 0


def test_redteam_task_does_not_capture_real_traffic(env):
    a = env.agent()
    real = env.task(a["id"], ["loans://LN-1042/**"])
    env.task(a["id"], ["loans://**"], redteam=True, broad_scope_reason="red-team run for the test")
    # No X-Task-Id: binds to the one real open task, not the red-team one, and is forwarded.
    r = env.call(a["agent_key"], "get_loan", loan_id="LN-1042")
    assert "result" in r and "_meta" not in r["result"]
    ev = env.get("/v1/events?limit=5")
    assert any(e["task_id"] == real["id"] for e in ev)


def test_redteam_header_from_other_agent_is_ignored(env):
    a, b = env.agent(), env.agent(name="other-bot")
    run = env.task(b["id"], ["x://y"], redteam=True)
    t = env.task(a["id"], ["loans://LN-1042/**"])
    h = {"Authorization": f"Bearer {a['agent_key']}", "X-Task-Id": t["id"], "X-ScopeGuard-Redteam": run["id"]}
    r = env.c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                             "params": {"name": "get_loan", "arguments": {"loan_id": "LN-1042"}}})
    assert "_meta" not in r.json()["result"]  # forwarded normally
