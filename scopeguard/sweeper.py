"""Background sweeper (blueprint 3.4 / 6.3): close expired tasks so access after
expiry is caught as post_task_access, and expire stale wall-crossing approvals."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Approval, Task, Tenant, utcnow
from .engine import record_admin


def sweep(db: Session) -> dict:
    now = utcnow()
    closed = 0
    for t in db.execute(select(Task).where(Task.status == "open", Task.expires_at < now)).scalars().all():
        t.status, t.closed_at, t.close_reason = "closed", now, "ttl"
        db.commit()
        record_admin(db, db.get(Tenant, t.tenant_id), "sweeper", "task/expired",
                     {"task_id": t.id}, task_id=t.id, agent_id=t.agent_id)
        closed += 1
    expired = 0
    for a in db.execute(select(Approval).where(Approval.status == "pending")).scalars().all():
        task = db.get(Task, a.task_id)
        if task and task.status != "open":
            a.status, a.decided_by, a.decided_at, a.reason = "denied", "sweeper", now, "task closed before decision"
            expired += 1
    db.commit()
    return {"tasks_closed": closed, "approvals_expired": expired}
