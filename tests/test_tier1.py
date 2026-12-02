def H(k):
    return {"Authorization": f"Bearer {k}"}


def test_compliance_packs(env):
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**"])
    env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-1042")
    env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-2000")
    r = env.get("/v1/reports/compliance?framework=dpdp")
    p = r["packs"][0]
    assert p["framework"] == "dpdp" and r["chain_ok"]
    by = {c["id"]: c for c in p["controls"]}
    assert by["DPDP-1"]["status"] == "evidenced" and "1 out-of-scope attempts blocked" in by["DPDP-1"]["evidence"]
    assert by["DPDP-3"]["status"] == "gap"            # no shadow AI scan yet
    assert by["DPDP-2"]["ref"] == "Act s.8(5)"
    allp = env.get("/v1/reports/compliance")
    assert {x["framework"] for x in allp["packs"]} == {"rbi-itgov", "rbi-outsourcing", "dpdp", "sebi-cscrf", "iso42001"}
    md = env.c.get("/v1/reports/compliance?format=md&framework=rbi-itgov", headers=env.admin).text
    assert "RBI Master Direction on IT Governance" in md and "not legal advice" in md


def _scim(env):
    return H(env.post("/v1/keys", {"name": "okta", "role": "scim"})["key"])


def test_scim_user_lifecycle_quarantines_leavers_agents(env):
    h = _scim(env)
    a = env.agent(owner="ravi@lender.in")
    r = env.c.post("/scim/v2/Users", headers=h, json={"schemas": [], "userName": "Ravi@lender.in",
                                                       "name": {"givenName": "Ravi", "familyName": "K"}})
    assert r.status_code == 201
    uid = r.json()["id"]
    assert env.c.post("/scim/v2/Users", headers=h, json={"userName": "ravi@lender.in"}).status_code == 409
    found = env.c.get('/scim/v2/Users?filter=userName eq "ravi@lender.in"', headers=h).json()
    assert found["totalResults"] == 1
    # Entra-style deactivation with a string boolean
    r = env.c.patch(f"/scim/v2/Users/{uid}", headers=h,
                    json={"Operations": [{"op": "Replace", "path": "active", "value": "False"}]})
    assert r.json()["active"] is False
    assert [x for x in env.get("/v1/agents") if x["id"] == a["id"]][0]["status"] == "quarantined"
    ev = [e for e in env.get("/v1/events") if e["action"] == "identity/leaver"][0]
    assert ev["detail"]["agents_quarantined"] == [a["id"]]
    # scim keys can't touch the rest of the API
    assert env.c.get("/v1/tasks", headers=h).status_code == 403


def test_scim_groups_drive_walls(env):
    h = _scim(env)
    env.post("/v1/rules", {"pattern": "colending://bank-x/**", "groups": ["colending-bank-x"]})
    env.post("/v1/barriers", {"group_a": "collections", "group_b": "colending-bank-x"})
    a = env.agent(name="coll-bot", group=None, owner="meena@lender.in")
    t = env.task(a["id"], ["colending://**"], broad_scope_reason="Partner reconciliation run")
    # before directory sync, the owner has no group: no wall
    assert "result" in env.call(a["agent_key"], "get_colending_book", t["id"], partner="bank-x")
    uid = env.c.post("/scim/v2/Users", headers=h, json={"userName": "meena@lender.in"}).json()["id"]
    gid = env.c.post("/scim/v2/Groups", headers=h, json={"displayName": "collections", "members": []}).json()["id"]
    env.c.patch(f"/scim/v2/Groups/{gid}", headers=h,
                json={"Operations": [{"op": "add", "path": "members", "value": [{"value": uid}]}]})
    t2 = env.task(a["id"], ["colending://**"], broad_scope_reason="Partner reconciliation run")
    r = env.call(a["agent_key"], "get_colending_book", t2["id"], partner="bank-x")
    assert r["error"]["code"] == -32002  # owner now sits in 'collections', behind the wall
    env.c.patch(f"/scim/v2/Groups/{gid}", headers=h,
                json={"Operations": [{"op": "remove", "path": f'members[value eq "{uid}"]'}]})
    assert env.c.get(f"/scim/v2/Groups/{gid}", headers=h).json()["members"] == []
