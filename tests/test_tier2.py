import json


def setup_walls(env):
    env.post("/v1/restricted-list", [
        {"term": "Project Atlas", "kind": "deal_code", "group": "ib-deals", "mnpi": True},
        {"term": "ZENITH", "kind": "ticker", "group": "ib-deals", "mnpi": True},
    ])
    env.post("/v1/barriers", {"group_a": "ib-deals", "group_b": "treasury"})
    env.patch("/v1/tenant", {"internal_domains": ["lender.in"]})


def test_restricted_term_in_content_triggers_wall(env):
    setup_walls(env)
    a = env.agent(name="treasury-bot", group="treasury")
    t = env.task(a["id"], ["deals://**"], broad_scope_reason="Treasury desk research sweep")
    r = env.call(a["agent_key"], "read_deal_note", t["id"], deal="Q4-pipeline")  # path says nothing about Atlas
    assert r["error"]["data"]["reasons"] == ["wall_crossing"]  # the content did
    ev = [e for e in env.get("/v1/events") if e["action"] == "read"][0]
    assert "Project Atlas" in ev["detail"]["restricted_hits"]


def test_mnpi_taint_blocks_egress_and_trading(env):
    setup_walls(env)
    a = env.agent(name="ib-analyst-bot", group="ib-deals")
    t = env.task(a["id"], ["deals://**", "mail://**", "oms://**"], broad_scope_reason="Deal team drafting session",
                 allowed_destinations=["lender.in", "gmail.com"])
    assert "result" in env.call(a["agent_key"], "place_order", t["id"], symbol="GSEC", qty=1)  # before MNPI: fine
    assert "result" in env.call(a["agent_key"], "read_deal_note", t["id"], deal="atlas")
    assert env.get(f"/v1/tasks/{t['id']}")["touched_groups"] == ["ib-deals"]
    r = env.call(a["agent_key"], "send_email", t["id"], to="friend@gmail.com", body="guess what")
    assert "mnpi_egress" in r["error"]["data"]["reasons"]
    assert "result" in env.call(a["agent_key"], "send_email", t["id"], to="md@lender.in", body="draft attached")
    r = env.call(a["agent_key"], "place_order", t["id"], symbol="ZENITH", qty=1000)
    assert "mnpi_egress" in r["error"]["data"]["reasons"]


def test_high_value_payment_needs_one_time_approval(env):
    a = env.agent(name="ap-bot", group="finance-ops")
    t = env.task(a["id"], ["payments://**"], broad_scope_reason="Vendor payment run, December")
    assert "result" in env.call(a["agent_key"], "pay_vendor", t["id"], vendor="acme", amount=5000)
    r = env.call(a["agent_key"], "pay_vendor", t["id"], vendor="acme", amount=750000)
    assert r["error"]["code"] == -32002 and r["error"]["data"]["kind"] == "action"
    apr = r["error"]["data"]["approval_id"]
    assert env.call(a["agent_key"], "pay_vendor", t["id"], vendor="acme", amount=750000)["error"]["data"][
        "approval_id"] == apr  # retries reuse the pending request
    env.post(f"/v1/approvals/{apr}/approve", {"decided_by": "cfo@lender.in", "reason": "Invoice INV-77 verified"})
    # a different amount is a different call: not covered
    assert "error" in env.call(a["agent_key"], "pay_vendor", t["id"], vendor="acme", amount=760000)
    assert "result" in env.call(a["agent_key"], "pay_vendor", t["id"], vendor="acme", amount=750000)
    # single use
    r = env.call(a["agent_key"], "pay_vendor", t["id"], vendor="acme", amount=750000)
    assert r["error"]["code"] == -32002


def test_action_approval_applies_even_in_monitor_mode(env):
    env.patch("/v1/tenant", {"mode": "monitor"})
    a = env.agent(name="ap-bot")
    t = env.task(a["id"], ["payments://**"], broad_scope_reason="Vendor payment run, December")
    assert env.call(a["agent_key"], "pay_vendor", t["id"], vendor="x", amount=1e6)["error"]["code"] == -32002


def test_rag_filter(env):
    setup_walls(env)
    env.post("/v1/rules", {"pattern": "kb://hr/**", "sensitivity": "restricted"})
    env.post("/v1/rules", {"pattern": "kb://treasury/**", "groups": ["treasury"]})
    a = env.agent(name="treasury-rag", group="treasury")
    t = env.task(a["id"], ["kb://**"], broad_scope_reason="Treasury knowledge-base assistant")
    chunks = [
        {"id": "c1", "uri": "kb://treasury/alm-policy#2", "text": "ALM limits for the quarter"},
        {"id": "c2", "uri": "kb://hr/salaries#1", "text": "salary bands"},
        {"id": "c3", "uri": "kb://general/q4-pipeline#5", "text": "Project Atlas term sheet draft"},
        {"id": "c4", "uri": "kb://general/holidays#1", "text": "Bank holidays in December"},
    ]
    r = env.c.post("/v1/rag/filter", headers={"Authorization": f"Bearer {a['agent_key']}"},
                   json={"task_id": t["id"], "chunks": chunks}).json()
    assert r["allowed"] == ["c1", "c4"]
    why = {d["id"]: d["reasons"] for d in r["dropped"]}
    assert "sensitivity_exceeded" in why["c2"] and "wall_crossing" in why["c3"]
    import scopeguard.sdk as sg
    agent = sg.Agent("http://t", a["agent_key"], http=env.c)
    assert [c["id"] for c in agent.filter_chunks(chunks, t["id"])] == ["c1", "c4"]


def test_llm_prompt_with_deal_code_blocked(env):
    setup_walls(env)
    a = env.agent()
    r = env.c.post("/llm/openai/v1/chat/completions", headers={"Authorization": f"Bearer {a['agent_key']}"},
                   json={"model": "m", "messages": [{"role": "user", "content": "Summarise Project Atlas terms"}]})
    assert r.status_code == 403 and "Project Atlas" in r.json()["error"]["message"]
    ev = [e for e in env.get("/v1/events") if e["action"] == "llm/send"][0]
    assert ev["reasons"] == ["mnpi_in_prompt"] and json.dumps(ev).count("Summarise") == 0
