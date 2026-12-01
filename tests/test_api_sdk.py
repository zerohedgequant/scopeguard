from datetime import datetime, timedelta, timezone

import scopeguard.sdk as sg
from scopeguard.db import Task


def test_sdk_guard_and_context_manager(env):
    a = env.agent(name="sdk-bot")
    admin = sg.Admin("http://t", env.admin_key, http=env.c)
    agent = sg.Agent("http://t", a["agent_key"], http=env.c)
    with admin.task(a["id"], purpose="ticket", scopes=["loans://LN-1042/**"], requested_by="ops@lender.in",
                    ceiling="confidential") as task:
        @agent.guard(action="read", uri="loans://{loan_id}/record", task=task)
        def read_loan(loan_id):
            return f"data for {loan_id}"

        assert read_loan("LN-1042") == "data for LN-1042"
        try:
            read_loan("LN-2000")
            raise AssertionError("should be blocked")
        except sg.Blocked as b:
            assert "out_of_scope" in b.decision["reasons"]
        tid = task.id
    assert env.get(f"/v1/tasks/{tid}")["status"] == "closed"


def test_sweeper_closes_expired_and_saas_import_flags_late_access(env):
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**"])
    with env.app.state.Session() as db:
        row = db.get(Task, t["id"])
        row.expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=1)
        db.commit()
    assert env.post("/v1/admin/sweep")["tasks_closed"] == 1
    late = (datetime.now(timezone.utc) + timedelta(minutes=20)).isoformat()
    out = env.post("/v1/events", [{"agent_id": a["id"], "ts": late, "resource_uri": "loans://LN-1042/record"}])
    assert out[0]["reasons"][0] == "post_task_access"


def test_task_validation(env):
    a = env.agent()
    r = env.c.post("/v1/tasks", headers=env.admin, json={"agent_id": a["id"], "requested_by": "x", "purpose": "x",
                                                         "allowed_scopes": ["loans://**"]})
    assert r.status_code == 422  # whole-system scope refused


def test_evidence_exports(env):
    a = env.agent()
    t = env.task(a["id"], ["loans://LN-1042/**"])
    env.call(a["agent_key"], "get_loan", t["id"], loan_id="LN-2000")
    md = env.c.get("/v1/reports/export?format=md", headers=env.admin).text
    assert "Verified: **YES**" in md and "out_of_scope" in md
    csv = env.c.get("/v1/reports/export?format=csv", headers=env.admin).text
    assert csv.splitlines()[0].startswith("seq,ts,kind")
