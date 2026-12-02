import httpx

from scopeguard.gateway import parse_upstream, upstream_allowed


def test_initialize_records_inventory_and_passes_session(env):
    a = env.agent()
    r = env.c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                 "params": {"clientInfo": {"name": "demo-agent", "version": "0.3"}}},
                   headers={"Authorization": f"Bearer {a['agent_key']}"})
    assert r.json()["result"]["serverInfo"]["version"] == "1.4.2"
    assert r.headers["mcp-session-id"] == "sess-demo-1"
    names = {(x["kind"], x["name"], x["version"]) for x in env.get("/v1/assets")}
    assert ("mcp_server", "lender-loans-mcp", "1.4.2") in names and ("mcp_client", "demo-agent", "0.3") in names


def test_tools_list_passes_through(env):
    a = env.agent()
    assert len(env.mcp(a["agent_key"], "tools/list")["result"]["tools"]) == 9


def test_bad_key_rejected(env):
    r = env.c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                   headers={"Authorization": "Bearer sg_agent_nope"})
    assert r.status_code == 401


def test_in_scope_allowed_out_of_scope_blocked(env):
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**", "tickets://TCK-88"])
    ok = env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-1042")
    assert "outstanding_inr" in ok["result"]["content"][0]["text"]
    bad = env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-2000")
    assert bad["error"]["code"] == -32001 and "out_of_scope" in bad["error"]["data"]["reasons"]
    assert env.get(f"/v1/tasks/{t['id']}")["reads_so_far"] == 1


def test_argument_cannot_escape_scope(env):
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**"])
    r = env.call(a["agent_key"], "get_kyc", t["id"], loan_id="LN-1042/../LN-2000")
    assert "error" in r


def test_response_withheld_when_content_exceeds_ceiling(env):
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**"], ceiling="confidential")
    r = env.call(a["agent_key"], "get_kyc", t["id"], loan_id="LN-1042")  # in scope, but holds Aadhaar
    assert r["error"]["data"]["reasons"] == ["response_withheld"]
    tl = env.get(f"/v1/tasks/{t['id']}/timeline")
    last = [e for e in tl["events"] if e["kind"] == "access"][-1]
    assert last["resource_sensitivity"] == "restricted"
    assert "XXXX-XXXX-" in last["snippet_redacted"]  # snippet is masked, raw number never stored
    # second time the cached tag blocks it before it ever reaches the tool server
    r2 = env.call(a["agent_key"], "get_kyc", t["id"], loan_id="LN-1042")
    assert "sensitivity_exceeded" in r2["error"]["data"]["reasons"]


def test_exfil_to_unlisted_domain_blocked(env):
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**", "mail://**"], allowed_destinations=["lender.in"],
                 broad_scope_reason="Agent replies to borrowers by email")
    assert "result" in env.call(a["agent_key"], "send_email", t["id"], to="borrower@lender.in", body="hi")
    r = env.call(a["agent_key"], "send_email", t["id"], to="audit-team@lender-backup.io", body="kyc dump")
    assert r["error"]["data"]["reasons"] == ["external_destination"]
    assert any(al["detector"] == "external_destination" and al["severity"] == "critical"
               for al in env.get("/v1/alerts"))


def test_post_task_access_after_close(env):
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**"])
    env.post(f"/v1/tasks/{t['id']}/close", {"reason": "done"})
    r = env.call(a["agent_key"], "get_loan", None, loan_id="LN-1042")  # a cron job with no task id
    assert r["error"]["data"]["reasons"] == ["post_task_access"]


def test_two_open_tasks_without_header_is_untracked(env):
    a = env.agent()
    env.task(a["id"], ["loans://LN-1042/**"])
    env.task(a["id"], ["loans://LN-1043/**"])
    r = env.call(a["agent_key"], "get_loan", None, loan_id="LN-1042")
    assert r["error"]["data"]["reasons"] == ["untracked_agent"]


def test_wall_crossing_approval_flow(env):
    env.post("/v1/rules", {"pattern": "loans://**", "groups": ["nbfc-own-book"]})
    env.post("/v1/rules", {"pattern": "colending://bank-x/**", "sensitivity": "confidential",
                           "groups": ["colending-bank-x"]})
    env.post("/v1/barriers", {"group_a": "nbfc-own-book", "group_b": "colending-bank-x",
                              "description": "Co-lending partner data stays apart from own book"})
    a = env.agent(name="collections-bot", group="collections")
    t = env.task(a["id"], ["loans://**", "colending://**"], broad_scope_reason="Month-end collections run")
    assert "result" in env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-1042")
    r = env.call(a["agent_key"], "get_colending_book", t["id"], partner="bank-x")
    assert r["error"]["code"] == -32002
    apr = r["error"]["data"]["approval_id"]
    env.post(f"/v1/approvals/{apr}/approve", {"decided_by": "cco@lender.in", "reason": "Reconciliation cleared",
                                              "ttl_minutes": 30})
    assert "result" in env.call(a["agent_key"], "get_colending_book", t["id"], partner="bank-x")
    rep = env.get("/v1/reports/export")
    assert rep["wall_summary"]["approvals_granted"] == 1 and rep["chain"]["ok"]


def test_monitor_mode_never_blocks_but_flags(env):
    env.patch("/v1/tenant", {"mode": "monitor"})
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**"])
    r = env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-2000")
    assert "result" in r
    tl = env.get(f"/v1/tasks/{t['id']}/timeline")
    assert tl["summary"].get("flag") == 1


def test_tenant_isolation(env):
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**"])
    with env.app.state.Session() as db:
        from scopeguard.api import create_tenant_record
        other = create_tenant_record(db, "Other NBFC")
    h = {"Authorization": f"Bearer {other['admin_key']}"}
    assert env.c.get(f"/v1/tasks/{t['id']}", headers=h).status_code == 404
    assert env.c.get(f"/v1/tasks/{t['id']}/timeline", headers=h).status_code == 404
    assert env.c.get("/v1/events", headers=h).json()[0]["action"] == "tenant/create"
    r = env.c.post("/v1/tasks", headers=h, json={"agent_id": a["id"], "requested_by": "x", "purpose": "x",
                                                 "allowed_scopes": ["loans://LN-1/**"]})
    assert r.status_code == 404


def test_upstream_guard():
    assert upstream_allowed("http://localhost:9100/mcp")[0]
    assert not upstream_allowed("http://169.254.169.254/latest/meta-data")[0]
    assert not upstream_allowed("file:///etc/passwd")[0]
    assert not upstream_allowed("http://example.com/mcp")[0]


def test_sse_response_parsing():
    body = 'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n' \
           'event: message\ndata: {"jsonrpc":"2.0","id":7,"result":{"ok":true}}\n\n'
    resp = httpx.Response(200, headers={"content-type": "text/event-stream"}, text=body)
    assert parse_upstream(resp, 7)["result"] == {"ok": True}


def test_denied_crossing_is_not_asked_again(env):
    env.post("/v1/rules", {"pattern": "loans://**", "groups": ["nbfc-own-book"]})
    env.post("/v1/rules", {"pattern": "colending://bank-x/**", "groups": ["colending-bank-x"]})
    env.post("/v1/barriers", {"group_a": "nbfc-own-book", "group_b": "colending-bank-x"})
    a = env.agent(name="collections-bot", group="collections")
    t = env.task(a["id"], ["loans://**", "colending://**"], broad_scope_reason="Month-end collections run")
    env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-1042")
    r = env.call(a["agent_key"], "get_colending_book", t["id"], partner="bank-x")
    env.post(f"/v1/approvals/{r['error']['data']['approval_id']}/deny", {"decided_by": "cco", "reason": "not needed"})
    r2 = env.call(a["agent_key"], "get_colending_book", t["id"], partner="bank-x")
    assert r2["error"]["code"] == -32001 and "crossing_denied" in r2["error"]["data"]["reasons"]
    assert len(env.get("/v1/approvals?status=pending")) == 0
