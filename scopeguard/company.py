"""Company check: is the whole company safe, not only its AI agents?

Every check, whatever it looks at, ends in the same place: a list of findings a
person can act on. A finding says what is wrong, why it matters, and how to fix
it. This file keeps that list; the checks themselves live next door:

    inventory.py  known flaws in the software you build and run
    domains.py    can someone fake your email, is your website's lock valid
    people.py     staff accounts, plus a short list of basic safeguards
    logwatch.py   break-in attempts in sign-in and web server logs

Two rules keep the picture honest:
  1. An area nobody has checked says "not checked". It never shows as fine.
  2. A re-check closes what it no longer sees, except where it could not look
     (a DNS timeout is not proof that the problem went away).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Alert, Finding, ScanRun, Tenant, utcnow

LEVELS = ("low", "medium", "high", "critical")
STATUSES = ("open", "resolved", "accepted", "false_alarm")
STALE_DAYS = {"basics": 180}  # every other area: 30 days
EVENT_AREAS = ("signin", "web")  # findings about things that happened, not about a state that can be re-checked

AREAS = {
    "people": ("Staff accounts", "Upload the user list from Microsoft 365 or Google Workspace."),
    "domains": ("Email and website", "Add your domain names."),
    "software": ("Software you build", "Upload a lock file or an SBOM of each application."),
    "basics": ("Basic safeguards", "Answer the questions about backups, updates and devices."),
    "signin": ("Sign-in attacks", "Upload the sign-in log of Microsoft 365, Google or a Linux server."),
    "web": ("Website attacks", "Upload the access log of your web server."),
}
NOT_COVERED = [
    "Viruses on laptops and servers: you still need endpoint protection (EDR or antivirus).",
    "Network traffic: you still need a firewall.",
    "Phishing emails as they arrive: you still need your mail provider's filter.",
    "Flaws in code you wrote yourself: you still need code review and a penetration test.",
    "People watching around the clock: ScopeGuard sends alerts, someone has to read them.",
]


class CheckError(ValueError):
    """The input could not be checked. The message is shown to the person who sent it."""


@dataclass
class Found:
    key: str
    title: str
    subject: str
    severity: str
    why: str
    fix: str
    evidence: dict = field(default_factory=dict)
    event_at: datetime | None = None


def rank(severity: str) -> int:
    return LEVELS.index(severity)


def store(db: Session, tenant: Tenant, area: str, scan: str, found: list[Found], facts: dict | None = None,
          notes: list[str] | None = None, unsure: tuple[str, ...] = (), ok: bool = True) -> dict:
    """Save one run of one check. `unsure` lists key prefixes the check could not look at this time."""
    now = utcnow()
    run = db.execute(select(ScanRun).where(ScanRun.tenant_id == tenant.id, ScanRun.scan == scan)).scalar_one_or_none()
    if run is None:
        run = ScanRun(tenant_id=tenant.id, scan=scan, area=area)
        db.add(run)
    run.last_try, run.facts, run.notes = now, facts or {}, notes or []
    if ok:
        run.last_ok = now
    have = {f.key: f for f in db.execute(select(Finding).where(Finding.tenant_id == tenant.id,
                                                               Finding.scan == scan)).scalars()}
    fresh, seen = [], set()
    for x in found:
        key = f"{scan}|{x.key}"
        if key in seen:
            continue
        seen.add(key)
        row = have.get(key)
        if row is None:
            row = Finding(tenant_id=tenant.id, area=area, scan=scan, key=key, status="open")
            db.add(row)
            fresh.append(row)
        elif _reopens(row, x, area):
            row.status, row.decided_by, row.decided_at, row.reason = "open", None, None, None
            fresh.append(row)
        elif row.status == "open" and rank(x.severity) > rank(row.severity):
            fresh.append(row)  # it got worse: tell people again
        if area in EVENT_AREAS and row.event_at and x.event_at and x.event_at < row.event_at:
            continue  # an older log must not overwrite what a newer one showed
        row.title, row.subject, row.severity, row.why, row.fix = x.title, x.subject, x.severity, x.why, x.fix
        row.evidence, row.last_seen, row.event_at = x.evidence, now, x.event_at
    closed = 0
    if area not in EVENT_AREAS:
        for key, row in have.items():
            if key in seen or row.status not in ("open", "accepted"):
                continue
            if any(key.startswith(f"{scan}|{p}") for p in unsure):
                continue
            row.status, row.decided_by, row.decided_at = "resolved", "re-check", now
            row.reason = "The latest check no longer finds it."
            closed += 1
    db.commit()
    _announce(db, tenant, area, scan, [f for f in fresh if rank(f.severity) >= rank("high")])
    return {"scan": scan, "found": len(seen), "new": len(fresh), "closed": closed, "facts": run.facts,
            "notes": run.notes}


def _reopens(row: Finding, x: Found, area: str) -> bool:
    if row.status == "open":
        return False
    if area in EVENT_AREAS:  # the same log sent twice must not undo a decision; a newer event must
        return bool(x.event_at and row.event_at and x.event_at > row.event_at)
    if row.status == "resolved":
        return True  # someone said it was fixed, and it is still there
    return rank(x.severity) > rank(row.severity)


def _announce(db: Session, tenant: Tenant, area: str, scan: str, fresh: list[Finding]) -> None:
    """One alert per run. A first check can find fifty things; fifty messages would be ignored."""
    from .engine import record
    if not fresh:
        return
    fresh.sort(key=lambda f: -rank(f.severity))
    top = fresh[0]
    msg = f"{AREAS[area][0]}: {top.title} ({top.subject}). {top.why} What to do: {top.fix}"
    if len(fresh) > 1:
        msg += f" And {len(fresh) - 1} more serious finding(s) from the same check."
    msg = msg.replace("<", "‹").replace(">", "›")  # Slack reads <...> as markup, and log text is not ours
    record(db, tenant, None, None, action="company_check", uri=f"finding://{top.id}/{area}", decision="flag",
           reasons=["company_finding"], res=None, confidence=1.0, severity=top.severity, source="company_check",
           detail={"message": msg[:3000], "scan": scan, "findings": [f.id for f in fresh][:100]})


def finding_out(f: Finding, items: int = 25) -> dict:
    from .audit import iso
    ev = {k: (v[:items] + [f"and {len(v) - items} more"] if isinstance(v, list) and len(v) > items else v)
          for k, v in (f.evidence or {}).items()}
    return {"id": f.id, "area": f.area, "scan": f.scan, "title": f.title, "subject": f.subject,
            "severity": f.severity, "why": f.why, "fix": f.fix, "evidence": ev, "status": f.status,
            "first_seen": iso(f.first_seen), "last_seen": iso(f.last_seen),
            "event_at": iso(f.event_at) if f.event_at else None, "decided_by": f.decided_by, "reason": f.reason}


def list_findings(db: Session, tenant: Tenant, status: str | None = "open", area: str | None = None,
                  limit: int = 500) -> list[Finding]:
    q = select(Finding).where(Finding.tenant_id == tenant.id)
    if status:
        q = q.where(Finding.status == status)
    if area:
        q = q.where(Finding.area == area)
    rows = list(db.execute(q).scalars())
    rows.sort(key=lambda f: (-rank(f.severity), -f.last_seen.timestamp(), f.id))
    return rows[:limit]


def decide(db: Session, tenant: Tenant, f: Finding, status: str, by: str, reason: str) -> Finding:
    from .engine import record_admin
    f.status, f.decided_by, f.decided_at, f.reason = status, by, utcnow(), reason
    db.commit()
    record_admin(db, tenant, by, f"finding/{status}", {"finding": f.id, "title": f.title, "subject": f.subject,
                                                       "reason": reason})
    return f


def overview(db: Session, tenant: Tenant) -> dict:
    from .audit import iso
    runs = list(db.execute(select(ScanRun).where(ScanRun.tenant_id == tenant.id).order_by(ScanRun.scan)).scalars())
    open_ = list_findings(db, tenant, "open", limit=100_000)
    now = utcnow()
    areas = []
    for area, (name, how) in AREAS.items():
        mine = [r for r in runs if r.area == area]
        good = [r for r in mine if r.last_ok]
        fs = [f for f in open_ if f.area == area]
        counts = {lv: sum(1 for f in fs if f.severity == lv) for lv in reversed(LEVELS)}
        # The oldest check decides: ten fresh domains do not make an eleventh, forgotten one fresh.
        oldest = min((r.last_ok for r in good), default=None)
        stale = oldest is not None and now - oldest > timedelta(days=STALE_DAYS.get(area, 30))
        unfinished = [r.scan for r in mine if r.last_ok is None or r.last_try > r.last_ok]
        # Open questions and a database that is still loading are explained in the notes, not called failures.
        failed = unfinished if area == "domains" else []
        if counts["critical"] or counts["high"]:
            status = "act_now"
        elif fs:
            status = "improve"
        elif not good:
            status = "not_checked"
        elif stale or unfinished:
            status = "out_of_date"
        else:
            status = "ok"
        areas.append({"id": area, "name": name, "status": status, "open": counts, "how": how, "stale": stale,
                      "failed": failed, "checked_at": iso(oldest) if oldest else None,
                      "checks": [{"scan": r.scan, "facts": r.facts, "notes": r.notes,
                                  "last_ok": iso(r.last_ok) if r.last_ok else None} for r in mine][:100]})
    agent_alerts = db.execute(select(Alert.severity).where(Alert.tenant_id == tenant.id, Alert.status == "open",
                                                           Alert.detector != "company_finding")).scalars().all()
    return {"areas": areas, "open": len(open_), "agent_alerts_open": len(agent_alerts),
            "not_covered": NOT_COVERED, "analyst_mode": tenant.analyst_mode or "rules"}
