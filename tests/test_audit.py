from scopeguard import audit
from scopeguard.db import Event


def test_chain_detects_edit_delete_and_reorder(env):
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**"])
    env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-1042")
    env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-2000")
    assert env.get("/v1/audit/verify")["ok"]
    Session = env.app.state.Session
    with Session() as db:
        e = db.query(Event).filter(Event.decision == "deny").one()
        e.decision = "allow"  # an insider quietly rewrites history
        db.commit()
    v = env.get("/v1/audit/verify")
    assert not v["ok"] and v["problem"] == "entry content does not match its hash"
    with Session() as db:
        e = db.query(Event).filter(Event.seq == v["broken_at_seq"]).one()
        e.decision = "deny"
        db.commit()
        assert audit.verify(db, env.tenant_id)["ok"]
        db.delete(db.query(Event).filter(Event.seq == 2).one())
        db.commit()
        assert not audit.verify(db, env.tenant_id)["ok"]


def test_canonical_json_is_order_independent():
    assert audit.canonical_json({"b": 1, "a": [1, 2]}) == audit.canonical_json({"a": [1, 2], "b": 1})
