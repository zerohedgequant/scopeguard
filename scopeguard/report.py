"""Evidence report: the answer to an auditor's "what did your AI touch, and why?"."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit
from .db import Agent, Alert, Approval, Barrier, Event, Task, Tenant, utcnow


def build_report(db: Session, t: Tenant, since: datetime | None, until: datetime | None) -> dict:
    from .api import alert_out, approval_out, event_out, task_out  # avoid import cycle

    q = select(Event).where(Event.tenant_id == t.id).order_by(Event.seq)
    events = db.execute(q).scalars().all()
    if since:
        events = [e for e in events if e.ts >= audit.iso(since.replace(tzinfo=None))]
    if until:
        events = [e for e in events if e.ts <= audit.iso(until.replace(tzinfo=None))]
    access = [e for e in events if e.kind == "access"]
    by_decision: dict[str, int] = {}
    by_reason: dict[str, int] = {}
    for e in access:
        by_decision[e.decision] = by_decision.get(e.decision, 0) + 1
        for r in e.reasons or []:
            by_reason[r] = by_reason.get(r, 0) + 1
    walls = db.execute(select(Barrier).where(Barrier.tenant_id == t.id)).scalars().all()
    approvals = db.execute(select(Approval).where(Approval.tenant_id == t.id)).scalars().all()
    wall_events = [e for e in access if "wall_crossing" in (e.reasons or [])]
    return {
        "tenant": {"id": t.id, "name": t.name, "mode": t.mode},
        "generated_at": audit.iso(utcnow()),
        "chain": audit.verify(db, t.id),
        "agents": [{"id": a.id, "name": a.name, "owner": a.owner_email, "owner_group": a.owner_group,
                    "status": a.status}
                   for a in db.execute(select(Agent).where(Agent.tenant_id == t.id)).scalars()],
        "walls": [{"groups": [b.group_a, b.group_b], "description": b.description} for b in walls],
        "wall_summary": {
            "crossings_attempted": len(wall_events),
            "crossings_blocked_or_pending": sum(1 for e in wall_events if e.decision in ("deny", "approve_required")),
            "approvals_granted": sum(1 for a in approvals if a.status == "approved"),
            "approvals_denied": sum(1 for a in approvals if a.status == "denied"),
        },
        "access_summary": {"total": len(access), "by_decision": by_decision, "by_reason": by_reason},
        "tasks": [task_out(x) for x in db.execute(select(Task).where(Task.tenant_id == t.id)
                                                  .order_by(Task.opened_at)).scalars()],
        "approvals": [approval_out(a) for a in approvals],
        "alerts": [alert_out(a) for a in db.execute(select(Alert).where(Alert.tenant_id == t.id)
                                                    .order_by(Alert.created_at)).scalars()],
        "events": [event_out(e) for e in events],
    }


def to_markdown(r: dict) -> str:
    c = r["chain"]
    lines = [
        f"# ScopeGuard evidence report: {r['tenant']['name']}",
        "",
        f"Generated {r['generated_at']} · mode **{r['tenant']['mode']}**",
        "",
        "## Audit chain",
        f"- Verified: **{'YES' if c['ok'] else 'NO'}** over {c['entries']} entries"
        + (f", head `{c.get('head', '')[:16]}…`" if c["ok"] else f", first broken entry #{c.get('broken_at_seq')}: {c.get('problem')}"),
        "",
        "## Information barriers in force",
    ]
    lines += [f"- {w['groups'][0]} ⟷ {w['groups'][1]}" + (f": {w['description']}" if w["description"] else "")
              for w in r["walls"]] or ["- none configured"]
    ws = r["wall_summary"]
    lines += ["", f"Crossings attempted {ws['crossings_attempted']}, blocked or held {ws['crossings_blocked_or_pending']}, "
                  f"approved {ws['approvals_granted']}, denied {ws['approvals_denied']}.", "",
              "## Approval decisions", ""]
    lines += [f"- {a['status'].upper()} {a['groups'][0]} ⟷ {a['groups'][1]} for task {a['task_id']} by "
              f"{a['decided_by'] or '-'}: {a['reason'] or '-'}" for a in r["approvals"]] or ["- none"]
    s = r["access_summary"]
    lines += ["", "## Agent accesses", "", f"Total {s['total']}. By decision: "
              + ", ".join(f"{k} {v}" for k, v in sorted(s["by_decision"].items()))
              + ". By reason: " + (", ".join(f"{k} {v}" for k, v in sorted(s["by_reason"].items())) or "none"), "",
              "## Task Contracts", "", "| Task | Agent | Purpose | Scopes | Ceiling | Reads | Status |",
              "|---|---|---|---|---|---|---|"]
    lines += [f"| {t['id']} | {t['agent_id']} | {t['purpose']} | {', '.join(t['allowed_scopes'])} | "
              f"{t['sensitivity_ceiling']} | {t['reads_so_far']}/{t['max_reads']} | {t['status']} |" for t in r["tasks"]]
    lines += ["", "## Alerts", ""]
    lines += [f"- [{a['severity']}] {a['detector']} ({a['status']}): {a['explanation']}" for a in r["alerts"]] or ["- none"]
    lines += ["", "## Decisions log (non-allow)", "", "| # | Time | Agent | Action | Resource | Decision | Reasons |",
              "|---|---|---|---|---|---|---|"]
    lines += [f"| {e['seq']} | {e['ts']} | {e['agent_id']} | {e['action']} | {e['resource_uri'] or ''} | "
              f"{e['decision']} | {', '.join(e['reasons'] or [])} |"
              for e in r["events"] if e["kind"] == "access" and e["decision"] != "allow"]
    return "\n".join(lines) + "\n"
