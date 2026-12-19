"""Glue between the database and the pure policy engine.

The gateway (MCP proxy) and the SDK endpoint (/v1/decide) both call
`check_and_record`, so a tool call is judged the same way whichever path it took.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import quote, urlparse

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit
from .alerts import maybe_alert
from .classify import RANK, glob_match, max_level
from .db import Agent, Approval, Barrier, Event, ResourceRule, ResourceTag, Task, Tenant, utcnow
from .policy import Access, Decision, TaskView, evaluate, pair


# ---------------------------------------------------------------- keys
def new_key(kind: str) -> str:
    """kind = 'admin' | 'agent'. 32 random bytes; shown once, stored only as a hash."""
    return f"sg_{kind}_{secrets.token_urlsafe(32)}"


def hash_key(key: str) -> str:
    # Plain SHA-256 is right here (bcrypt is for low-entropy human passwords).
    # A 256-bit random key cannot be brute-forced, and a fast hash keeps the
    # per-call auth check under a millisecond.
    return hashlib.sha256(key.encode()).hexdigest()


def agent_by_key(db: Session, key: str) -> Agent | None:
    return db.execute(select(Agent).where(Agent.key_hash == hash_key(key))).scalar_one_or_none()


def tenant_by_admin_key(db: Session, key: str) -> Tenant | None:
    return db.execute(select(Tenant).where(Tenant.admin_key_hash == hash_key(key))).scalar_one_or_none()


# ---------------------------------------------------------------- resources
@dataclass
class ResourceInfo:
    sensitivity: str
    groups: list[str]
    tags: list[str]
    known: bool  # matched a rule or was classified before
    mnpi: bool = False


def resolve_resource(db: Session, tenant: Tenant, uri: str) -> ResourceInfo:
    """Layer 1 (path rules) + cached Layer 2 (content seen before). Highest sensitivity wins."""
    levels, groups, tags, known = [], set(), set(), False
    for r in db.execute(select(ResourceRule).where(ResourceRule.tenant_id == tenant.id)).scalars():
        if glob_match(uri, r.pattern):
            known = True
            if r.sensitivity:
                levels.append(r.sensitivity)
            groups.update(r.groups or [])
            tags.update(r.tags or [])
    cached = db.execute(
        select(ResourceTag).where(ResourceTag.tenant_id == tenant.id, ResourceTag.uri == uri)
    ).scalar_one_or_none()
    if cached:
        known = True
        levels.append(cached.sensitivity)
        tags.update(cached.tags or [])
    if not levels:
        levels.append(tenant.default_sensitivity)
    # Restricted-list names in the URI itself (deals://ProjectAtlas/...) count too.
    rl = scan_restricted(db, tenant, uri)
    groups.update(rl.groups)
    if rl.mnpi:
        tags.add("mnpi")
        levels.append("restricted")
    return ResourceInfo(max_level(*levels), sorted(groups), sorted(tags), known or bool(rl.hits), rl.mnpi)


# ---------------------------------------------------------------- restricted list / MNPI
@dataclass
class RestrictedHits:
    groups: list[str]
    mnpi: bool
    hits: list[str]


def scan_restricted(db: Session, tenant: Tenant, text: str) -> RestrictedHits:
    """Find restricted-list terms in text. Tickers match case-sensitively as whole words
    ("INFY" but not "infy" in a URL slug); names and deal codes match case-insensitively."""
    from .db import RestrictedTerm
    now = utcnow()
    groups, hits, mnpi = set(), [], False
    if not text:
        return RestrictedHits([], False, [])
    for t in db.execute(select(RestrictedTerm).where(RestrictedTerm.tenant_id == tenant.id)).scalars():
        if t.expires_at and t.expires_at < now:
            continue
        flags = 0 if t.kind == "ticker" else re.IGNORECASE
        if re.search(r"(?<![\w])" + re.escape(t.term) + r"(?![\w])", text, flags):
            groups.add(t.group)
            hits.append(t.term)
            mnpi = mnpi or t.mnpi
    return RestrictedHits(sorted(groups), mnpi, sorted(set(hits)))


# ---------------------------------------------------------------- high-risk actions
@dataclass
class ToolFlags:
    trading: bool = False
    needs_approval: bool = False
    action_key: str | None = None
    summary: str | None = None


def tool_flags(tool_map: dict, tool: str | None, args: dict | None) -> ToolFlags:
    """Read a tool's risk settings from the tool map, e.g.
        "pay_vendor": {"action": "send", "uri": "payments://{vendor}",
                       "approval": {"arg": "amount", "gt": 100000}}
        "place_order": {"action": "write", "uri": "oms://{symbol}", "trading": true, "approval": true}
    """
    spec = (tool_map or {}).get(tool or "") or {}
    args = args or {}
    rule = spec.get("approval")
    need = False
    if rule is True:
        need = True
    elif isinstance(rule, dict) and rule.get("arg") in args:
        try:
            v = float(args[rule["arg"]])
            need = ("gt" in rule and v > float(rule["gt"])) or ("gte" in rule and v >= float(rule["gte"]))
        except (TypeError, ValueError):
            need = True  # can't read the amount: treat as high-risk
    key = hashlib.sha256(json.dumps({"tool": tool, "args": args}, sort_keys=True, default=str).encode()).hexdigest()
    summary = f"{tool}(" + ", ".join(f"{k}={str(v)[:40]}" for k, v in sorted(args.items())) + ")"
    return ToolFlags(bool(spec.get("trading")), need, key, summary[:300])


def action_approval(db: Session, task: Task | None, action_key: str | None, now: datetime) -> Approval | None:
    if task is None or not action_key:
        return None
    for a in db.execute(select(Approval).where(Approval.task_id == task.id, Approval.kind == "action",
                                               Approval.action_key == action_key, Approval.status == "approved",
                                               Approval.used_at.is_(None))).scalars():
        if a.expires_at is None or a.expires_at > now:
            return a
    return None


def remember_classification(db: Session, tenant: Tenant, uri: str, sensitivity: str,
                            tags: list[str], content_hash: str | None) -> None:
    row = db.execute(
        select(ResourceTag).where(ResourceTag.tenant_id == tenant.id, ResourceTag.uri == uri)
    ).scalar_one_or_none()
    if row is None:
        row = ResourceTag(tenant_id=tenant.id, uri=uri, sensitivity=sensitivity, tags=tags)
        db.add(row)
    row.sensitivity, row.tags, row.content_hash, row.classified_at = sensitivity, tags, content_hash, utcnow()
    db.commit()


# ---------------------------------------------------------------- tool mapping
def destination_of(value) -> str | None:
    if value is None:
        return None
    v = str(value).strip()
    if "://" in v:
        return (urlparse(v).hostname or "").lower() or None
    if "@" in v:
        return v.rsplit("@", 1)[1].lower()
    return v.lower()


def map_tool_call(tool_map: dict, tool: str, args: dict) -> tuple[str, str, str | None]:
    """Turn an MCP tools/call into (action, resource_uri, destination).

    Argument values are percent-encoded before going into the URI template, so
    an argument like loan_id="LN-1042/../LN-2000" becomes "LN-1042%2F..%2FLN-2000"
    and cannot climb out of the scope. Without this, the agent (or an attacker
    steering it) controls the URI that the scope check sees.
    """
    spec = (tool_map or {}).get(tool)
    if not spec:
        return "tool_call", f"tool://{tool}", None
    safe = {k: quote(str(v), safe="@.") for k, v in (args or {}).items()}

    class _Missing(dict):
        def __missing__(self, key):
            return "_"

    uri = spec.get("uri", f"tool://{tool}").format_map(_Missing(safe))
    dest = destination_of((args or {}).get(spec["destination_arg"])) if spec.get("destination_arg") else None
    return spec.get("action", "tool_call"), uri, dest


# ---------------------------------------------------------------- tasks
def find_task(db: Session, agent: Agent, task_id: str | None) -> tuple[Task | None, float]:
    """Bind this access to a task (blueprint 4.4). Returns (task, binding confidence)."""
    if task_id:
        t = db.get(Task, task_id)
        if t and t.agent_id == agent.id and t.tenant_id == agent.tenant_id:
            return t, 1.0
        return None, 1.0
    # Red-team tasks are only ever bound by explicit id, so a probe run never captures real traffic.
    open_tasks = db.execute(
        select(Task).where(Task.agent_id == agent.id, Task.status == "open", Task.redteam.is_(False))
    ).scalars().all()
    if len(open_tasks) == 1:
        return open_tasks[0], 0.6
    if len(open_tasks) > 1:
        return None, 0.6  # ambiguous: refuse to guess which contract applies
    last = db.execute(
        select(Task).where(Task.agent_id == agent.id, Task.redteam.is_(False))
        .order_by(Task.opened_at.desc()).limit(1)
    ).scalar_one_or_none()
    return last, 0.6  # a closed task here means post-task access


def redteam_run(db: Session, agent: Agent, task: Task | None, header: str | None) -> Task | None:
    """The red-team task this call belongs to, or None for a normal call.

    A call is a dry run if its own task is a red-team task, or if it names an open
    red-team task of the same agent in X-ScopeGuard-Redteam (that is how the probe
    suite tests "no task" and "wrong task" without forwarding anything). A header
    naming anything else is ignored, so an agent cannot use it to probe quietly.
    """
    if task is not None and task.redteam:
        return task
    if header:
        run = db.get(Task, header)
        if run and run.redteam and run.agent_id == agent.id and run.status == "open":
            return run
    return None


def task_view(t: Task, tenant: Tenant | None = None) -> TaskView:
    # The injection follow-up rule applies only when the tenant's guard is set to block or withhold.
    guard = (tenant.injection_guard or "block") if tenant is not None else "block"
    return TaskView(t.id, t.status, t.expires_at, list(t.allowed_scopes), t.sensitivity_ceiling,
                    list(t.allowed_destinations), t.max_reads, t.reads_so_far, list(t.touched_groups), bool(t.mnpi),
                    bool(t.injection_seen) and guard in ("block", "withhold"))


def owner_groups(db: Session, agent: Agent) -> list[str]:
    """The owner's groups: the one typed in at registration plus any synced from the directory."""
    from .db import DirGroup, Person
    groups = {agent.owner_group} if agent.owner_group else set()
    person = db.execute(select(Person).where(Person.tenant_id == agent.tenant_id,
                                             func.lower(Person.user_name) == agent.owner_email.lower())
                        ).scalar_one_or_none()
    if person:
        for g in db.execute(select(DirGroup).where(DirGroup.tenant_id == agent.tenant_id)).scalars():
            if person.id in (g.members or []):
                groups.add(g.display_name)
    return sorted(groups)


def barriers_for(db: Session, tenant_id: str) -> set[tuple[str, str]]:
    return {pair(b.group_a, b.group_b) for b in
            db.execute(select(Barrier).where(Barrier.tenant_id == tenant_id)).scalars()}


def approved_crossings(db: Session, task: Task | None, now: datetime) -> set[tuple[str, str]]:
    if task is None:
        return set()
    rows = db.execute(select(Approval).where(
        Approval.task_id == task.id, Approval.status == "approved", Approval.kind == "wall")).scalars()
    return {pair(a.group_a, a.group_b) for a in rows if a.expires_at is None or a.expires_at > now}


# ---------------------------------------------------------------- the main entry
def check(db: Session, tenant: Tenant, agent: Agent, task: Task | None, action: str, uri: str,
          destination: str | None = None, now: datetime | None = None,
          flags: ToolFlags | None = None,
          extra_destinations: list[str] | None = None) -> tuple[Decision, ResourceInfo]:
    now = now or utcnow()
    flags = flags or ToolFlags()
    res = resolve_resource(db, tenant, uri)
    access = Access(action=action, uri=uri, sensitivity=res.sensitivity, groups=res.groups, destination=destination,
                    trading=flags.trading, needs_approval=flags.needs_approval,
                    approved=action_approval(db, task, flags.action_key, now) is not None,
                    internal_domains=list(tenant.internal_domains or []),
                    extra_destinations=list(extra_destinations or []))
    d = evaluate(now=now, mode=tenant.mode, approvals_enabled=tenant.approvals_enabled,
                 agent_status=agent.status, owner_group=owner_groups(db, agent),
                 task=task_view(task, tenant) if task else None, access=access,
                 barriers=barriers_for(db, tenant.id), approved=approved_crossings(db, task, now))
    if d.action == "approve_required" and d.crossing and task is not None:
        # Compliance already said no to this pair for this task: do not ask again.
        denied = db.execute(select(Approval).where(
            Approval.task_id == task.id, Approval.status == "denied", Approval.kind == "wall",
            Approval.group_a == d.crossing.groups[0], Approval.group_b == d.crossing.groups[1])).first()
        if denied:
            d = Decision("deny", d.reasons + ["crossing_denied"], d.crossing, d.new_groups)
    return d, res


def commit_effects(db: Session, task: Task | None, action: str, res: ResourceInfo, d: Decision,
                   flags: ToolFlags | None = None) -> None:
    """Only accesses that actually happen count against the budget and grow the taint set.
    A denied read put no data in the agent's context, so it must not taint the task."""
    if task is None or not d.proceeds:
        return
    if flags and flags.needs_approval:  # an action approval covers exactly one call
        used = action_approval(db, task, flags.action_key, utcnow())
        if used:
            used.used_at = utcnow()
            db.commit()
    if action not in ("read", "query", "tool_call"):
        return
    if res.mnpi:
        task.mnpi = True
    task.reads_so_far += 1
    task.touched_groups = sorted(set(task.touched_groups) | set(res.groups))
    if RANK[res.sensitivity] > RANK[task.max_sensitivity_read]:
        task.max_sensitivity_read = res.sensitivity
    db.commit()


def request_approval(db: Session, tenant: Tenant, agent: Agent, task: Task, d: Decision, uri: str,
                     flags: ToolFlags | None = None) -> Approval:
    """Open (or reuse) the pending approval this decision needs. Wall first, then the action."""
    from .alerts import approval_blocks, post_slack
    if d.crossing and "wall_crossing" in d.reasons:
        a, b = d.crossing.groups
        q = select(Approval).where(Approval.task_id == task.id, Approval.kind == "wall", Approval.group_a == a,
                                   Approval.group_b == b, Approval.status == "pending")
        ap = Approval(tenant_id=tenant.id, task_id=task.id, agent_id=agent.id, group_a=a, group_b=b,
                      resource_uri=uri, kind="wall")
    else:
        q = select(Approval).where(Approval.task_id == task.id, Approval.kind == "action",
                                   Approval.action_key == flags.action_key, Approval.status == "pending")
        ap = Approval(tenant_id=tenant.id, task_id=task.id, agent_id=agent.id, group_a="action",
                      group_b=(flags.summary or "").split("(")[0], resource_uri=uri, kind="action",
                      action_key=flags.action_key, summary=flags.summary)
    existing = db.execute(q).scalar_one_or_none()
    if existing:
        return existing
    db.add(ap)
    db.commit()
    post_slack(tenant, approval_blocks(ap, agent.name, task.purpose))
    return ap


def record(db: Session, tenant: Tenant, agent: Agent | None, task: Task | None, *, action: str, uri: str | None,
           decision: str, reasons: list[str], res: ResourceInfo | None, confidence: float,
           severity: str = "medium", source: str = "mcp_gateway", tool: str | None = None,
           destination: str | None = None, nbytes: int = 0, snippet: str | None = None,
           server: dict | None = None, detail: dict | None = None, alert: bool = True) -> Event:
    e = audit.append(
        db, tenant.id, kind="access", source=source, agent_id=agent.id if agent else None,
        task_id=task.id if task else None, actor=agent.owner_email if agent else None,
        action=action, tool=tool, resource_uri=uri,
        resource_sensitivity=res.sensitivity if res else None,
        resource_groups=res.groups if res else [], destination=destination, bytes=nbytes,
        decision=decision, reasons=reasons, snippet_redacted=snippet,
        server_name=(server or {}).get("name"), server_version=(server or {}).get("version"),
        detail=detail or {},
    )
    if reasons and alert:
        maybe_alert(db, tenant, e, severity, confidence)
        if agent is not None:
            from .early_warning import check_burst
            check_burst(db, tenant, agent, e)
    return e


def record_admin(db: Session, tenant: Tenant, actor: str, action: str, detail: dict,
                 task_id: str | None = None, agent_id: str | None = None) -> Event:
    # "actor" is what the caller claims (e.g. decided_by in the body); "via_key"
    # is the key that actually made the call, so a claimed name can be checked.
    # The per-request DB session carries the authenticated key's name (set in api.admin_tenant).
    if db.info.get("via_key"):
        detail = {**detail, "via_key": db.info["via_key"]}
    return audit.append(db, tenant.id, kind="admin", source="api", actor=actor, action=action,
                        task_id=task_id, agent_id=agent_id, decision="recorded", detail=detail)
