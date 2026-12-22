"""Control-plane REST API: tenants, agents, contracts, walls, approvals, alerts, evidence."""
from __future__ import annotations

import csv
import io
import os
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from . import audit
from . import engine as eng
from .classify import LEVELS, glob_match
from .compliance import PACKS
from .detectors import DEFAULT_REGIONS, normalize_regions
from .sectors import SECTORS, normalize_sectors
from .db import Agent, Alert, ApiKey, Approval, Asset, Barrier, Event, ResourceRule, Task, Tenant, utcnow
from .gateway import get_db, upstream_allowed
from .policy import Access, pair
from .sweeper import sweep

router = APIRouter(prefix="/v1")


# ---------------------------------------------------------------- auth + roles
ROLES = ("admin", "compliance", "analyst", "auditor", "scim")
ALL = {"admin", "compliance", "analyst", "auditor"}  # "scim" keys may only call /scim/v2
# First match wins: (HTTP method, route path prefix, roles allowed). Anything unlisted is admin-only.
# Read this table to know exactly who can do what.
PERMISSIONS = [
    ("GET", "/v1/keys", {"admin"}),
    ("GET", "/v1/", ALL),
    ("POST", "/v1/approvals/", {"admin", "compliance"}),
    ("POST", "/v1/barriers", {"admin", "compliance"}),
    ("POST", "/v1/rules", {"admin", "compliance"}),
    ("POST", "/v1/restricted-list", {"admin", "compliance"}),
    ("PATCH", "/v1/alerts/", {"admin", "compliance", "analyst"}),
    ("POST", "/v1/agents/{agent_id}/quarantine", {"admin", "compliance", "analyst"}),
    ("POST", "/v1/agents/{agent_id}/release", {"admin", "compliance"}),
    ("POST", "/v1/shadow-ai/", {"admin", "compliance", "analyst"}),
    ("POST", "/v1/advisories", {"admin", "compliance"}),
    ("PUT", "/v1/trust-registry", {"admin", "compliance"}),
    ("POST", "/v1/patches", {"admin", "compliance"}),
    ("POST", "/v1/tool-baselines/", {"admin", "compliance"}),
    ("POST", "/v1/tasks/{task_id}/clear-injection", {"admin", "compliance"}),
    ("POST", "/v1/threat-watch/sync", {"admin", "compliance", "analyst"}),
    ("PATCH", "/v1/threat-matches/", {"admin", "compliance", "analyst"}),
    ("POST", "/v1/stack", {"admin", "compliance", "analyst"}),
    ("POST", "/v1/company/", {"admin", "compliance", "analyst"}),
    ("PATCH", "/v1/findings/", {"admin", "compliance", "analyst"}),
    ("POST", "/v1/cases", {"admin", "compliance", "analyst"}),  # approving an action also needs that action's role
    ("POST", "/v1/sectors/", {"admin", "compliance"}),
]


def allowed_roles(method: str, path: str) -> set[str]:
    if path.startswith("/scim/"):
        return {"admin", "scim"}
    for m, prefix, roles in PERMISSIONS:
        if m == method and path.startswith(prefix):
            return roles
    return {"admin"}


def admin_tenant(request: Request, authorization: str | None = Header(None),
                 db: Session = Depends(get_db)) -> Tenant:
    """Authenticate a tenant key (bootstrap admin key or a named role key) and check its role."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Missing API key")
    key = authorization[7:]
    t = eng.tenant_by_admin_key(db, key)
    role, name = "admin", "bootstrap-admin"
    if t is None:
        k = db.execute(select(ApiKey).where(ApiKey.key_hash == eng.hash_key(key),
                                            ApiKey.revoked_at.is_(None))).scalar_one_or_none()
        if k is None:
            raise HTTPException(401, "Invalid API key")
        t, role, name = db.get(Tenant, k.tenant_id), k.role, f"{k.name} ({k.role})"
    route = request.scope.get("route")
    path = getattr(route, "path", request.url.path)
    if role not in allowed_roles(request.method, path):
        raise HTTPException(403, f"Role '{role}' may not {request.method} {path}")
    request.state.role = role
    db.info["via_key"] = name
    return t


def agent_auth(authorization: str | None = Header(None), db: Session = Depends(get_db)) -> Agent:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Missing agent key")
    a = eng.agent_by_key(db, authorization[7:])
    if a is None:
        raise HTTPException(401, "Invalid agent key")
    return a


def owned(db: Session, model, obj_id: str, tenant: Tenant):
    """Fetch by id AND tenant. Every lookup goes through here so one tenant can never read another's rows."""
    obj = db.get(model, obj_id)
    if obj is None or obj.tenant_id != tenant.id:
        raise HTTPException(404, f"{model.__name__} not found")
    return obj


def check_level(v: str) -> str:
    if v not in LEVELS:
        raise ValueError(f"must be one of {LEVELS}")
    return v


# ---------------------------------------------------------------- tenants
class TenantIn(BaseModel):
    name: str
    mode: str = "monitor"


@router.post("/tenants")
def create_tenant(body: TenantIn, x_bootstrap_token: str | None = Header(None), db: Session = Depends(get_db)):
    expected = os.environ.get("SCOPEGUARD_BOOTSTRAP_TOKEN")
    if not expected or not x_bootstrap_token or not secrets.compare_digest(expected, x_bootstrap_token):
        raise HTTPException(403, "Tenant creation needs X-Bootstrap-Token (set SCOPEGUARD_BOOTSTRAP_TOKEN)")
    return create_tenant_record(db, body.name, body.mode)


def create_tenant_record(db: Session, name: str, mode: str = "monitor") -> dict:
    key = eng.new_key("admin")
    t = Tenant(name=name, mode=mode, admin_key_hash=eng.hash_key(key))
    db.add(t)
    db.commit()
    eng.record_admin(db, t, "bootstrap", "tenant/create", {"name": name, "mode": mode})
    return {"tenant_id": t.id, "admin_key": key, "note": "Store the admin key now; it is not shown again."}


class TenantPatch(BaseModel):
    mode: str | None = None
    approvals_enabled: bool | None = None
    default_sensitivity: str | None = None
    slack_webhook: str | None = None
    slack_signing_secret: str | None = None
    llm_mode: str | None = None
    internal_domains: list[str] | None = None
    block_unverified_servers: bool | None = None
    injection_guard: str | None = None
    block_tool_drift: bool | None = None
    burst_threshold: int | None = None
    burst_quarantine: bool | None = None
    threat_response: str | None = None
    autorun_guard: str | None = None
    analyst_mode: str | None = Field(default=None, pattern="^(rules|model)$")
    pii_regions: list[str] | None = None
    sectors: list[str] | None = None
    changed_by: str = "admin"

    @field_validator("injection_guard")
    @classmethod
    def _guard(cls, v):
        from .early_warning import GUARD_LEVELS
        if v is not None and v not in GUARD_LEVELS:
            raise ValueError(f"injection_guard must be one of {GUARD_LEVELS}")
        return v

    @field_validator("threat_response")
    @classmethod
    def _response(cls, v):
        from .threatwatch import RESPONSES
        if v is not None and v not in RESPONSES:
            raise ValueError(f"threat_response must be one of {RESPONSES}")
        return v

    @field_validator("autorun_guard")
    @classmethod
    def _autorun(cls, v):
        from .command_guard import GUARD_LEVELS
        if v is not None and v not in GUARD_LEVELS:
            raise ValueError(f"autorun_guard must be one of {GUARD_LEVELS}")
        return v

    @field_validator("burst_threshold")
    @classmethod
    def _burst(cls, v):
        if v is not None and not 0 <= v <= 10_000:
            raise ValueError("burst_threshold must be between 0 (off) and 10000")
        return v

    @field_validator("sectors")
    @classmethod
    def _sectors(cls, v):
        if v is not None:
            normalize_sectors(v)  # raises on an unknown sector
            v = sorted({s.lower() for s in v})
        return v

    @field_validator("pii_regions")
    @classmethod
    def _regions(cls, v):
        if v is not None:
            normalize_regions(v)  # raises on an unknown region
            v = sorted({r.lower() for r in v})
        return v

    @field_validator("mode")
    @classmethod
    def _mode(cls, v):
        if v is not None and v not in ("monitor", "enforce"):
            raise ValueError("mode must be monitor or enforce")
        return v

    @field_validator("llm_mode")
    @classmethod
    def _llm_mode(cls, v):
        if v is not None and v not in ("tokenize", "mask", "off"):
            raise ValueError("llm_mode must be tokenize, mask or off")
        return v


@router.get("/tenant")
def get_tenant(t: Tenant = Depends(admin_tenant)):
    return {"id": t.id, "name": t.name, "mode": t.mode, "approvals_enabled": t.approvals_enabled,
            "default_sensitivity": t.default_sensitivity, "slack_configured": bool(t.slack_webhook),
            "llm_mode": t.llm_mode, "internal_domains": t.internal_domains or [],
            "block_unverified_servers": bool(t.block_unverified_servers),
            "injection_guard": t.injection_guard or "block", "block_tool_drift": bool(t.block_tool_drift),
            "burst_threshold": t.burst_threshold if t.burst_threshold is not None else 10,
            "burst_quarantine": bool(t.burst_quarantine), "threat_response": t.threat_response or "shield",
            "autorun_guard": t.autorun_guard or "alert", "analyst_mode": t.analyst_mode or "rules",
            "pii_regions": t.pii_regions or list(DEFAULT_REGIONS),
            "sectors": t.sectors or []}


@router.patch("/tenant")
def patch_tenant(body: TenantPatch, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    t = db.get(Tenant, t.id)
    changes = body.model_dump(exclude_none=True, exclude={"changed_by"})
    for k, v in changes.items():
        setattr(t, k, v)
    db.commit()
    for secret in ("slack_webhook", "slack_signing_secret"):
        if changes.pop(secret, None):
            changes[secret] = "(set)"
    eng.record_admin(db, t, body.changed_by, "tenant/update", changes)
    return get_tenant(t)


# ---------------------------------------------------------------- agents
class AgentIn(BaseModel):
    name: str
    owner_email: str
    owner_group: str | None = None
    upstream_url: str | None = None
    tool_map: dict = Field(default_factory=dict)


def agent_out(a: Agent) -> dict:
    return {"id": a.id, "name": a.name, "owner_email": a.owner_email, "owner_group": a.owner_group,
            "upstream_url": a.upstream_url, "tool_map": a.tool_map, "status": a.status}


@router.post("/agents")
def create_agent(body: AgentIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    if body.upstream_url:
        ok, why = upstream_allowed(body.upstream_url)
        if not ok:
            raise HTTPException(400, why)
    key = eng.new_key("agent")
    a = Agent(tenant_id=t.id, key_hash=eng.hash_key(key), **body.model_dump())
    db.add(a)
    db.commit()
    eng.record_admin(db, t, "admin", "agent/register", agent_out(a), agent_id=a.id)
    return {**agent_out(a), "agent_key": key, "note": "Store the agent key now; it is not shown again."}


@router.get("/agents")
def list_agents(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return [agent_out(a) for a in db.execute(select(Agent).where(Agent.tenant_id == t.id)).scalars()]


class Actor(BaseModel):
    by: str = "admin"
    reason: str = ""


@router.post("/agents/{agent_id}/quarantine")
def quarantine(agent_id: str, body: Actor, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    a = owned(db, Agent, agent_id, t)
    a.status = "quarantined"
    db.commit()
    eng.record_admin(db, t, body.by, "agent/quarantine", {"reason": body.reason}, agent_id=a.id)
    return agent_out(a)


@router.post("/agents/{agent_id}/release")
def release(agent_id: str, body: Actor, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    a = owned(db, Agent, agent_id, t)
    a.status = "active"
    db.commit()
    eng.record_admin(db, t, body.by, "agent/release", {"reason": body.reason}, agent_id=a.id)
    return agent_out(a)


# ---------------------------------------------------------------- classification rules and walls
class RuleIn(BaseModel):
    pattern: str
    sensitivity: str | None = None
    groups: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)

    @field_validator("sensitivity")
    @classmethod
    def _lvl(cls, v):
        return None if v is None else check_level(v)


@router.post("/rules")
def create_rule(body: RuleIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    r = ResourceRule(tenant_id=t.id, **body.model_dump())
    db.add(r)
    db.commit()
    eng.record_admin(db, t, "admin", "rule/create", body.model_dump())
    return {"id": r.id, **body.model_dump()}


@router.get("/rules")
def list_rules(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return [{"id": r.id, "pattern": r.pattern, "sensitivity": r.sensitivity, "groups": r.groups, "tags": r.tags}
            for r in db.execute(select(ResourceRule).where(ResourceRule.tenant_id == t.id)).scalars()]


class BarrierIn(BaseModel):
    group_a: str
    group_b: str
    description: str | None = None
    created_by: str = "compliance"


@router.post("/barriers")
def create_barrier(body: BarrierIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    if body.group_a == body.group_b:
        raise HTTPException(400, "A barrier needs two different groups")
    a, b = pair(body.group_a, body.group_b)
    bar = Barrier(tenant_id=t.id, group_a=a, group_b=b, description=body.description)
    db.add(bar)
    db.commit()
    eng.record_admin(db, t, body.created_by, "barrier/create", {"groups": [a, b], "description": body.description})
    return {"id": bar.id, "group_a": a, "group_b": b, "description": bar.description}


@router.get("/barriers")
def list_barriers(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return [{"id": b.id, "group_a": b.group_a, "group_b": b.group_b, "description": b.description}
            for b in db.execute(select(Barrier).where(Barrier.tenant_id == t.id)).scalars()]


# ---------------------------------------------------------------- sector packs
@router.get("/sectors")
def list_sectors(t: Tenant = Depends(admin_tenant)):
    """Every sector pack: who it is for, the data it detects, the compliance packs it maps to."""
    from .sectors import summary
    on = set(t.sectors or [])
    return [{**summary(s), "enabled": s.id in on} for s in SECTORS.values()]


@router.get("/sectors/{sector_id}")
def get_sector(sector_id: str, t: Tenant = Depends(admin_tenant)):
    """The full starter template: detectors, name labels, rules, walls, an example tool map and Task Contract."""
    from .sectors import template
    if sector_id not in SECTORS:
        raise HTTPException(404, f"unknown sector; choose from {sorted(SECTORS)}")
    return template(SECTORS[sector_id])


class SectorApply(BaseModel):
    changed_by: str = "admin"
    rules: bool = True     # create the starter classification rules
    barriers: bool = True  # create the starter walls


@router.post("/sectors/{sector_id}/apply")
def apply_sector(sector_id: str, body: SectorApply, t: Tenant = Depends(admin_tenant),
                 db: Session = Depends(get_db)):
    """Turn a sector pack on: its detectors start running, and its starter rules and walls
    are added (skipping any pattern or wall the tenant already has). Safe to run twice."""
    if sector_id not in SECTORS:
        raise HTTPException(404, f"unknown sector; choose from {sorted(SECTORS)}")
    s = SECTORS[sector_id]
    t = db.get(Tenant, t.id)
    t.sectors = sorted(set(t.sectors or []) | {sector_id})
    have_rules = {r.pattern for r in db.execute(select(ResourceRule).where(ResourceRule.tenant_id == t.id)).scalars()}
    have_walls = {(b.group_a, b.group_b) for b in db.execute(select(Barrier).where(Barrier.tenant_id == t.id)).scalars()}
    new_rules, new_walls = [], []
    if body.rules:
        for r in s.rules:
            if r["pattern"] not in have_rules:
                db.add(ResourceRule(tenant_id=t.id, **r))
                new_rules.append(r["pattern"])
    if body.barriers:
        for a, b, why in s.barriers:
            a, b = pair(a, b)
            if (a, b) not in have_walls:
                db.add(Barrier(tenant_id=t.id, group_a=a, group_b=b, description=why))
                new_walls.append([a, b])
    db.commit()
    out = {"sector": sector_id, "sectors": t.sectors, "rules_added": new_rules, "barriers_added": new_walls,
           "compliance_packs": list(s.packs)}
    eng.record_admin(db, t, body.changed_by, "sector/apply", out)
    return out


# ---------------------------------------------------------------- tasks (Task Contracts)
class TaskIn(BaseModel):
    agent_id: str
    requested_by: str
    purpose: str
    allowed_scopes: list[str]
    sensitivity_ceiling: str = "internal"
    allowed_destinations: list[str] = Field(default_factory=list)
    max_reads: int = Field(100, ge=1, le=100000)
    ttl_minutes: int = Field(120, ge=1, le=7 * 24 * 60)
    # A scope covering a whole system (loans://**) needs a written reason, kept in the audit log.
    broad_scope_reason: str | None = None
    # Dry-run task for the red-team probe suite: calls are judged and logged, never forwarded.
    redteam: bool = False

    @model_validator(mode="after")
    def _broad(self):
        broad = [p for p in self.allowed_scopes if p.split("://", 1)[1] in ("**", "*")]
        if broad and not (self.broad_scope_reason and len(self.broad_scope_reason.strip()) >= 10):
            raise ValueError(f"scopes {broad} cover a whole system; name a narrower path "
                             "or give broad_scope_reason (10+ characters)")
        return self

    @field_validator("sensitivity_ceiling")
    @classmethod
    def _lvl(cls, v):
        return check_level(v)

    @field_validator("allowed_scopes")
    @classmethod
    def _scopes(cls, v):
        if not v:
            raise ValueError("at least one scope is required")
        for p in v:
            if "://" not in p:
                raise ValueError(f"scope {p!r} must look like scheme://path")
        return v


def task_out(task: Task) -> dict:
    return {"id": task.id, "agent_id": task.agent_id, "requested_by": task.requested_by, "purpose": task.purpose,
            "allowed_scopes": task.allowed_scopes, "sensitivity_ceiling": task.sensitivity_ceiling,
            "allowed_destinations": task.allowed_destinations, "max_reads": task.max_reads,
            "reads_so_far": task.reads_so_far, "touched_groups": task.touched_groups,
            "max_sensitivity_read": task.max_sensitivity_read, "status": task.status,
            "broad_scope_reason": task.broad_scope_reason, "redteam": bool(task.redteam),
            "opened_at": audit.iso(task.opened_at), "expires_at": audit.iso(task.expires_at),
            "closed_at": audit.iso(task.closed_at) if task.closed_at else None, "close_reason": task.close_reason,
            "injection_seen": bool(task.injection_seen), "injection_source": task.injection_source}


@router.post("/tasks")
def create_task(body: TaskIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    owned(db, Agent, body.agent_id, t)
    now = utcnow()
    data = body.model_dump(exclude={"ttl_minutes"})
    task = Task(tenant_id=t.id, opened_at=now, expires_at=now + timedelta(minutes=body.ttl_minutes), **data)
    db.add(task)
    db.commit()
    eng.record_admin(db, t, body.requested_by, "task/open", task_out(task), task_id=task.id, agent_id=task.agent_id)
    return task_out(task)


@router.get("/tasks")
def list_tasks(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db),
               status: str | None = None, limit: int = Query(50, le=500)):
    q = select(Task).where(Task.tenant_id == t.id).order_by(Task.opened_at.desc()).limit(limit)
    if status:
        q = q.where(Task.status == status)
    return [task_out(x) for x in db.execute(q).scalars()]


@router.get("/tasks/{task_id}")
def get_task(task_id: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return task_out(owned(db, Task, task_id, t))


class CloseIn(BaseModel):
    closed_by: str = "orchestrator"
    reason: str = "done"


@router.post("/tasks/{task_id}/close")
def close_task(task_id: str, body: CloseIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    task = owned(db, Task, task_id, t)
    if task.status == "open":
        task.status, task.closed_at, task.close_reason = "closed", utcnow(), body.reason
        db.commit()
        eng.record_admin(db, t, body.closed_by, "task/close", {"reason": body.reason},
                         task_id=task.id, agent_id=task.agent_id)
    return task_out(task)


def event_out(e: Event) -> dict:
    return {"seq": e.seq, "ts": e.ts, "kind": e.kind, "source": e.source, "agent_id": e.agent_id,
            "task_id": e.task_id, "actor": e.actor, "action": e.action, "tool": e.tool,
            "resource_uri": e.resource_uri, "resource_sensitivity": e.resource_sensitivity,
            "resource_groups": e.resource_groups, "destination": e.destination, "bytes": e.bytes,
            "decision": e.decision, "reasons": e.reasons, "snippet_redacted": e.snippet_redacted,
            "server_name": e.server_name, "server_version": e.server_version, "detail": e.detail,
            "hash": e.hash}


@router.get("/tasks/{task_id}/timeline")
def timeline(task_id: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """The hero screen: what the contract allowed versus what the agent actually touched."""
    task = owned(db, Task, task_id, t)
    events = db.execute(select(Event).where(Event.tenant_id == t.id, Event.task_id == task.id)
                        .order_by(Event.seq)).scalars().all()
    access = [e for e in events if e.kind == "access"]
    summary: dict[str, int] = {}
    for e in access:
        summary[e.decision] = summary.get(e.decision, 0) + 1
    approvals = db.execute(select(Approval).where(Approval.task_id == task.id)).scalars().all()
    return {
        "contract": task_out(task),
        "summary": summary,
        "in_scope": sorted({e.resource_uri for e in access
                            if e.resource_uri and any(glob_match(e.resource_uri, p) for p in task.allowed_scopes)}),
        "out_of_scope": sorted({e.resource_uri for e in access if "out_of_scope" in (e.reasons or [])}),
        "events": [event_out(e) for e in events],
        "approvals": [approval_out(a) for a in approvals],
    }


# ---------------------------------------------------------------- SDK decide + external events
class DecideIn(BaseModel):
    action: str = "read"
    resource_uri: str
    destination: str | None = None
    task_id: str | None = None
    tool: str | None = None


@router.post("/decide")
def decide(body: DecideIn, agent: Agent = Depends(agent_auth), db: Session = Depends(get_db)):
    """The SDK asks before running a tool. The answer is logged exactly like a gateway call."""
    tenant = db.get(Tenant, agent.tenant_id)
    task, conf = eng.find_task(db, agent, body.task_id)
    dest = eng.destination_of(body.destination)
    d, res = eng.check(db, tenant, agent, task, body.action, body.resource_uri, dest)
    approval = None
    if d.action == "approve_required" and task is not None:
        approval = eng.request_approval(db, tenant, agent, task, d, body.resource_uri)
    eng.commit_effects(db, task, body.action, res, d)
    ev = eng.record(db, tenant, agent, task, action=body.action, uri=body.resource_uri, decision=d.action,
                    reasons=d.reasons, res=res, confidence=conf, severity=d.severity(res.sensitivity),
                    source="sdk", tool=body.tool, destination=dest,
                    detail={"approval_id": approval.id if approval else None})
    return {"decision": d.action, "reasons": d.reasons, "task_id": task.id if task else None,
            "resource_sensitivity": res.sensitivity, "resource_groups": res.groups,
            "approval_id": approval.id if approval else None, "event_seq": ev.seq}


class ExternalEvent(BaseModel):
    agent_id: str
    ts: datetime
    action: str = "read"
    resource_uri: str
    source: str = "saas_log"
    destination: str | None = None


@router.post("/events")
def ingest_events(events: list[ExternalEvent], t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Detect-only path: import accesses seen in a SaaS audit log (Drive, Slack, core banking).

    These carry no task id, so we bind by agent + time window. An access with no
    covering contract is post_task_access (a task existed before) or untracked_agent.
    """
    out = []
    for ev in events:
        agent = owned(db, Agent, ev.agent_id, t)
        ts = ev.ts.astimezone(timezone.utc).replace(tzinfo=None) if ev.ts.tzinfo else ev.ts
        task = db.execute(select(Task).where(
            Task.agent_id == agent.id, Task.opened_at <= ts,
            or_(Task.closed_at.is_(None), Task.closed_at >= ts), Task.expires_at >= ts)
            .order_by(Task.opened_at.desc()).limit(1)).scalar_one_or_none()
        if task is None:
            task = db.execute(select(Task).where(Task.agent_id == agent.id, Task.opened_at <= ts)
                              .order_by(Task.opened_at.desc()).limit(1)).scalar_one_or_none()
        # Observed after the fact: judge with the clock at the time of the access, as if
        # in enforce mode, but record "observed" because nothing could be blocked.
        dest = eng.destination_of(ev.destination)
        d, res = eng.check(db, t, agent, task, ev.action, ev.resource_uri, dest, now=ts)
        if task is not None and task.closed_at is not None and ts > task.closed_at \
                and "post_task_access" not in d.reasons:
            d.reasons.insert(0, "post_task_access")
        e = eng.record(db, t, agent, task, action=ev.action, uri=ev.resource_uri,
                       decision="observed" if d.reasons else "allow", reasons=d.reasons, res=res,
                       confidence=0.9, severity=d.severity(res.sensitivity), source=ev.source,
                       destination=dest, detail={"observed_ts": audit.iso(ts)})
        out.append({"seq": e.seq, "task_id": task.id if task else None, "reasons": d.reasons})
    return out


@router.get("/events")
def list_events(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db),
                agent_id: str | None = None, limit: int = Query(100, le=1000)):
    q = select(Event).where(Event.tenant_id == t.id).order_by(Event.seq.desc()).limit(limit)
    if agent_id:
        q = q.where(Event.agent_id == agent_id)
    return [event_out(e) for e in db.execute(q).scalars()]


# ---------------------------------------------------------------- alerts
def alert_out(a: Alert) -> dict:
    return {"id": a.id, "event_id": a.event_id, "detector": a.detector, "severity": a.severity, "score": a.score,
            "status": a.status, "explanation": a.explanation, "created_at": audit.iso(a.created_at)}


@router.get("/alerts")
def list_alerts(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db), status: str | None = None):
    q = select(Alert).where(Alert.tenant_id == t.id).order_by(Alert.created_at.desc())
    if status:
        q = q.where(Alert.status == status)
    return [alert_out(a) for a in db.execute(q).scalars()]


class AlertPatch(BaseModel):
    status: str
    by: str = "analyst"
    note: str = ""

    @field_validator("status")
    @classmethod
    def _st(cls, v):
        if v not in ("open", "acknowledged", "resolved", "false_positive"):
            raise ValueError("bad status")
        return v


@router.patch("/alerts/{alert_id}")
def patch_alert(alert_id: str, body: AlertPatch, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    a = owned(db, Alert, alert_id, t)
    a.status = body.status
    db.commit()
    eng.record_admin(db, t, body.by, "alert/update", {"alert_id": a.id, "status": body.status, "note": body.note})
    return alert_out(a)


# ---------------------------------------------------------------- approvals (wall crossings)
def approval_out(a: Approval) -> dict:
    return {"id": a.id, "kind": a.kind, "summary": a.summary, "task_id": a.task_id, "agent_id": a.agent_id,
            "groups": [a.group_a, a.group_b], "used": a.used_at is not None,
            "resource_uri": a.resource_uri, "status": a.status, "decided_by": a.decided_by, "reason": a.reason,
            "requested_at": audit.iso(a.requested_at),
            "expires_at": audit.iso(a.expires_at) if a.expires_at else None}


@router.get("/approvals")
def list_approvals(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db), status: str | None = None):
    q = select(Approval).where(Approval.tenant_id == t.id).order_by(Approval.requested_at.desc())
    if status:
        q = q.where(Approval.status == status)
    return [approval_out(a) for a in db.execute(q).scalars()]


class DecisionIn(BaseModel):
    decided_by: str
    reason: str = Field(min_length=3)
    ttl_minutes: int = Field(60, ge=1, le=7 * 24 * 60)


def _decide(approval_id: str, body: DecisionIn, status: str, t: Tenant, db: Session) -> dict:
    a = owned(db, Approval, approval_id, t)
    return decide_approval(db, t, a, status, body)


def decide_approval(db: Session, t: Tenant, a: Approval, status: str, body: DecisionIn) -> dict:
    if a.status != "pending":
        raise HTTPException(409, f"Approval already {a.status}")
    a.status, a.decided_by, a.decided_at, a.reason = status, body.decided_by, utcnow(), body.reason
    if status == "approved":
        a.expires_at = utcnow() + timedelta(minutes=body.ttl_minutes)
    db.commit()
    eng.record_admin(db, t, body.decided_by, f"approval/{status}", approval_out(a), task_id=a.task_id,
                     agent_id=a.agent_id)
    return approval_out(a)


@router.post("/approvals/{approval_id}/approve")
def approve(approval_id: str, body: DecisionIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return _decide(approval_id, body, "approved", t, db)


@router.post("/approvals/{approval_id}/deny")
def deny(approval_id: str, body: DecisionIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return _decide(approval_id, body, "denied", t, db)


# ---------------------------------------------------------------- audit + evidence
@router.get("/audit/verify")
def audit_verify(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return audit.verify(db, t.id)


@router.get("/audit/head")
def audit_head(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Publish this somewhere the DB admin cannot edit (email, separate bucket) as a checkpoint."""
    return audit.head(db, t.id)


@router.get("/assets")
def list_assets(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return [{"kind": a.kind, "name": a.name, "version": a.version, "agent_id": a.agent_id,
             "first_seen": audit.iso(a.first_seen), "last_seen": audit.iso(a.last_seen)}
            for a in db.execute(select(Asset).where(Asset.tenant_id == t.id)).scalars()]


# ---------------------------------------------------------------- advisories + trust registry
@router.post("/advisories")
async def import_advisories(request: Request, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Import OSV advisories (a list, or {"advisories": [...]}, or one record). Returns current exposures."""
    from . import advisories as adv
    body = await request.json()
    records = body if isinstance(body, list) else body.get("advisories", [body])
    try:
        rows = adv.import_osv(db, t, records)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    eng.record_admin(db, t, "admin", "advisories/import", {"advisories": sorted({r.advisory_id for r in rows})})
    return {"imported": len(rows), "exposures": adv.exposures(db, t.id)}


@router.get("/advisories")
def list_advisories(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from .db import Advisory
    return [{"advisory_id": a.advisory_id, "package": a.package, "aliases": a.aliases, "severity": a.severity,
             "summary": a.summary, "ranges": a.ranges, "versions": a.versions, "references": a.references}
            for a in db.execute(select(Advisory).where(Advisory.tenant_id == t.id)).scalars()]


@router.get("/exposures")
def list_exposures(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """MCP servers seen in handshakes that a known advisory covers, with the version that fixes it."""
    from . import advisories as adv
    return adv.exposures(db, t.id)


@router.put("/trust-registry")
def put_registry(body: dict, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from . import advisories as adv
    try:
        rows = adv.load_registry(db, t, body)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    eng.record_admin(db, t, "admin", "trust-registry/load",
                     {"registry": body.get("registry"), "servers": [f"{r.name} {r.versions}".strip() for r in rows]})
    return get_registry(t, db)


@router.get("/trust-registry")
def get_registry(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from . import advisories as adv
    from .db import TrustedServer
    rows = db.execute(select(TrustedServer).where(TrustedServer.tenant_id == t.id)).scalars().all()
    seen = db.execute(select(Asset).where(Asset.tenant_id == t.id, Asset.kind == "mcp_server")).scalars().all()
    return {"servers": [{"name": r.name, "publisher": r.publisher, "versions": r.versions, "source": r.source}
                        for r in rows],
            "seen": [{"name": a.name, "version": a.version, "trust": adv.trust_status(db, t.id, a.name, a.version)}
                     for a in seen]}


# ---------------------------------------------------------------- early warning
@router.get("/tool-baselines")
def list_tool_baselines(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db),
                        status: str | None = None):
    """Every MCP tool seen in tools/list, with its approved and pending definitions.
    status=pending lists only the tools waiting for review (changed, new or poisoned)."""
    from .db import ToolBaseline
    from .early_warning import baseline_out
    rows = db.execute(select(ToolBaseline).where(ToolBaseline.tenant_id == t.id)
                      .order_by(ToolBaseline.server, ToolBaseline.tool)).scalars().all()
    if status == "pending":
        rows = [b for b in rows if b.status == "pending" or b.poisoned]
    return [baseline_out(b) for b in rows]


@router.post("/tool-baselines/{baseline_id}/approve")
def approve_tool_baseline(baseline_id: str, body: Actor, t: Tenant = Depends(admin_tenant),
                          db: Session = Depends(get_db)):
    """A human read the new definition and accepts it; it becomes the baseline."""
    from .db import ToolBaseline
    from .early_warning import approve_tool, baseline_out
    b = owned(db, ToolBaseline, baseline_id, t)
    before = baseline_out(b)
    approve_tool(b, body.by)
    db.commit()
    eng.record_admin(db, t, body.by, "tool-baseline/approve",
                     {"baseline_id": b.id, "server": b.server, "tool": b.tool, "reason": body.reason,
                      "was_status": before["status"], "was_poisoned": before["poisoned"]})
    return baseline_out(b)


@router.post("/tasks/{task_id}/clear-injection")
def clear_injection(task_id: str, body: Actor, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """A human checked the content that tripped the injection scanner and judged it harmless,
    so the task may send and write again. The alert and the audit trail stay."""
    task = owned(db, Task, task_id, t)
    was = task.injection_source
    task.injection_seen, task.injection_source = False, None
    db.commit()
    eng.record_admin(db, t, body.by, "task/clear-injection", {"source": was, "reason": body.reason},
                     task_id=task.id, agent_id=task.agent_id)
    return task_out(task)


# ---------------------------------------------------------------- threat watch
@router.get("/threat-watch")
def threat_watch(days: int = Query(30, ge=1, le=365), t: Tenant = Depends(admin_tenant),
                 db: Session = Depends(get_db)):
    """The world picture for this tenant: counts by verdict, feed health, open matches, packs."""
    from . import threatwatch as tw
    return tw.overview(db, t, days)


@router.get("/threat-watch/brief")
def threat_brief(days: int = Query(7, ge=1, le=90), t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from . import threatwatch as tw
    return PlainTextResponse(tw.brief(db, t, days), media_type="text/markdown")


@router.post("/threat-watch/sync")
def threat_sync(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Check the feeds now instead of waiting for the hourly run. At most once every 5 minutes."""
    from . import threatwatch as tw
    return tw.sync(db)


@router.get("/threats")
def list_threats(days: int = Query(30, ge=1, le=365), verdict: str | None = None, source: str | None = None,
                 limit: int = Query(100, ge=1, le=1000), t: Tenant = Depends(admin_tenant),
                 db: Session = Depends(get_db)):
    from . import threatwatch as tw
    return tw.list_threats(db, days, verdict, source, limit)


class StackIn(BaseModel):
    vendor: str = Field("", max_length=100)
    product: str = Field("", max_length=200)
    ecosystem: str = Field("", pattern="^(npm|PyPI|)$")
    package: str = Field("", max_length=214)
    version: str = Field("", max_length=100)
    server_name: str = Field("", max_length=200)
    owner: str = Field("", max_length=200)

    @model_validator(mode="after")
    def _one_kind(self):
        from .threatwatch import product_error
        if bool(self.product) == bool(self.package):
            raise ValueError("give either a product (with its vendor) or a package (with its ecosystem)")
        if self.package and not self.ecosystem:
            raise ValueError("a package needs ecosystem npm or PyPI")
        if self.product and product_error(self.product, self.vendor):
            raise ValueError(product_error(self.product, self.vendor))
        return self


def stack_out(i) -> dict:
    return {"id": i.id, "vendor": i.vendor, "product": i.product, "ecosystem": i.ecosystem, "package": i.package,
            "version": i.version, "server_name": i.server_name, "owner": i.owner}


@router.post("/stack")
def add_stack(body: list[StackIn], t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """List what you run. Stays in this database; the feeds are compared here."""
    from . import threatwatch as tw
    from .db import StackItem
    rows = [StackItem(tenant_id=t.id, **x.model_dump()) for x in body]
    db.add_all(rows)
    db.commit()
    eng.record_admin(db, t, db.info.get("via_key", "admin"), "stack/add", {"items": [stack_out(r) for r in rows]})
    new = tw.match_tenant(db, t)
    # A misspelt product would sit here silently and never match, so say when no report has named it.
    unseen = [f"{r.vendor} {r.product}".strip() for r in rows if r.product and not tw.seen_in_catalog(db, r)]
    return {"items": [stack_out(r) for r in rows], "new_matches": len(new), "not_seen_in_catalog": unseen}


@router.get("/stack")
def list_stack(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from .db import StackItem
    return [stack_out(i) for i in db.execute(select(StackItem).where(StackItem.tenant_id == t.id)
                                             .order_by(StackItem.created_at)).scalars()]


@router.delete("/stack/{item_id}")
def delete_stack(item_id: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from sqlalchemy import delete

    from .db import StackItem, ThreatMatch
    i = owned(db, StackItem, item_id, t)
    out = stack_out(i)
    # Its matches go too, so adding the item back checks it afresh. The alerts stay in the audit log.
    db.execute(delete(ThreatMatch).where(ThreatMatch.tenant_id == t.id, ThreatMatch.stack_id == i.id))
    db.delete(i)
    db.commit()
    eng.record_admin(db, t, db.info.get("via_key", "admin"), "stack/remove", {"item": out})
    return {"removed": out}


@router.get("/threat-matches")
def list_threat_matches(status: str | None = None, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from . import threatwatch as tw
    return tw.list_matches(db, t, status)


class MatchPatch(BaseModel):
    status: str = Field(pattern="^(open|resolved|not_affected)$")
    by: str = Field(min_length=1)
    reason: str = Field(min_length=3)


@router.patch("/threat-matches/{match_id}")
def patch_threat_match(match_id: str, body: MatchPatch, t: Tenant = Depends(admin_tenant),
                       db: Session = Depends(get_db)):
    from . import threatwatch as tw
    from .db import Threat, ThreatMatch
    m = owned(db, ThreatMatch, match_id, t)
    m.status, m.decided_by, m.reason = body.status, body.by, body.reason
    db.commit()
    eng.record_admin(db, t, body.by, "threat-match/" + body.status,
                     {"match": m.id, "threat": m.threat_key, "subject": m.subject, "reason": body.reason})
    return tw.match_out(m, db.get(Threat, m.threat_key))


@router.get("/packs")
def list_packs(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Protection packs, what each would change, and what is still missing for it to work."""
    from . import packs
    return packs.pack_list(db, t)


class PackIn(BaseModel):
    by: str = Field(min_length=1)


@router.post("/packs/{pack_id}/{what}")
def switch_pack(pack_id: str, what: str, body: PackIn, t: Tenant = Depends(admin_tenant),
                db: Session = Depends(get_db)):
    from . import packs
    if pack_id not in packs.PACKS or what not in ("enable", "disable"):
        raise HTTPException(404, "No such pack")
    return (packs.enable if what == "enable" else packs.disable)(db, db.get(Tenant, t.id), pack_id, body.by)


# ---------------------------------------------------------------- virtual patches
class PatchIn(BaseModel):
    name: str
    description: str = ""
    advisory_id: str | None = None
    match: dict
    effect: str = "deny"
    on_trip: str = Field("alert", pattern="^(alert|rollback)$")
    max_blocks_per_hour: int = Field(100, ge=1, le=100000)
    created_by: str = "admin"


def _patch(db: Session, t: Tenant, pid: str):
    from .db import VirtualPatch
    return owned(db, VirtualPatch, pid, t)


@router.post("/patches")
def create_patch(body: PatchIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from . import vpatch
    from .db import VirtualPatch
    try:
        m = vpatch.validate(body.match, body.effect)
    except vpatch.PatchError as exc:
        raise HTTPException(422, str(exc)) from None
    p = VirtualPatch(tenant_id=t.id, **{**body.model_dump(), "match": m})
    db.add(p)
    db.commit()
    eng.record_admin(db, t, body.created_by, "patch/create", vpatch.patch_out(p))
    return vpatch.patch_out(p)


class FromAdvisoryIn(BaseModel):
    advisory_id: str
    tool: str | None = None
    created_by: str = "admin"
    use_model: bool = False


@router.post("/patches/from-advisory")
def patch_from_advisory(body: FromAdvisoryIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Draft a shield for an advisory. use_model=true asks a Claude model for a narrower rule
    (needs SCOPEGUARD_DRAFT_MODEL); either way the result is a draft a human must replay and activate."""
    from . import vpatch
    try:
        if body.use_model:
            p = vpatch.draft_with_model(db, t, body.advisory_id, body.created_by)
        else:
            p = vpatch.from_advisory(db, t, body.advisory_id, body.tool, body.created_by)
    except vpatch.PatchError as exc:
        raise HTTPException(422, str(exc)) from None
    eng.record_admin(db, t, body.created_by, "patch/draft", vpatch.patch_out(p))
    return vpatch.patch_out(p)


@router.get("/patches")
def list_patches(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from . import vpatch
    from .db import VirtualPatch
    return [vpatch.patch_out(p) for p in db.execute(
        select(VirtualPatch).where(VirtualPatch.tenant_id == t.id).order_by(VirtualPatch.created_at)).scalars()]


@router.post("/patches/{pid}/replay")
def replay_patch(pid: str, days: int = Query(30, ge=1, le=365), t: Tenant = Depends(admin_tenant),
                 db: Session = Depends(get_db)):
    from . import vpatch
    p = _patch(db, t, pid)
    out = vpatch.replay(db, t, p, days)
    eng.record_admin(db, t, "admin", "patch/replay", {"patch": p.id, **{k: v for k, v in out.items()
                                                                       if not k.startswith("sample")}})
    return out


class PatchStateIn(BaseModel):
    state: str
    ttl_days: int | None = None
    force: bool = False
    changed_by: str = "admin"


@router.post("/patches/{pid}/state")
def patch_state(pid: str, body: PatchStateIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from . import vpatch
    p = _patch(db, t, pid)
    before = p.state
    try:
        vpatch.set_state(db, p, body.state, body.ttl_days, body.force)
    except vpatch.PatchError as exc:
        raise HTTPException(422, str(exc)) from None
    eng.record_admin(db, t, body.changed_by, "patch/state",
                     {"patch": p.id, "from": before, "to": p.state, "forced": body.force,
                      "expires_at": audit.iso(p.expires_at) if p.expires_at else None})
    return vpatch.patch_out(p)


@router.get("/patch-lag")
def get_patch_lag(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Known-vulnerable MCP servers in use: how long each has been open and whether a patch shields it."""
    from . import vpatch
    return vpatch.patch_lag(db, t)


@router.post("/admin/sweep")
def run_sweep(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return sweep(db)


@router.get("/reports/export")
def export(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db),
           format: str = Query("json", pattern="^(json|csv|md)$"),
           since: datetime | None = None, until: datetime | None = None):
    """Evidence pack for an auditor: chain verification, walls, contracts, decisions, approvals."""
    from .report import build_report
    data = build_report(db, t, since, until)
    if format == "json":
        return data
    if format == "csv":
        buf = io.StringIO()
        cols = ["seq", "ts", "kind", "source", "agent_id", "task_id", "actor", "action", "tool", "resource_uri",
                "resource_sensitivity", "destination", "decision", "reasons", "hash"]
        w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for e in data["events"]:
            w.writerow({**e, "reasons": ";".join(e["reasons"] or [])})
        return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=scopeguard-evidence.csv"})
    from .report import to_markdown
    return PlainTextResponse(to_markdown(data), media_type="text/markdown")


# ---------------------------------------------------------------- shadow AI scan
class ShadowScanIn(BaseModel):
    google: str | None = None     # raw export text (tokens JSON or GAM CSV)
    microsoft: str | None = None  # raw export text (Graph JSON)
    anonymize: bool = True
    org: str = "Your organisation"
    requested_by: str = "admin"


@router.post("/shadow-ai/scan")
def shadow_scan(body: ShadowScanIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db),
                format: str = Query("json", pattern="^(json|html)$")):
    """Run the scan for a tenant and record a summary (not the user list) in the audit chain."""
    from fastapi.responses import HTMLResponse

    from . import shadow_ai as sa
    grants = (sa.parse_google(body.google) if body.google else []) + \
             (sa.parse_microsoft(body.microsoft) if body.microsoft else [])
    if not grants:
        raise HTTPException(400, "Provide a google and/or microsoft export")
    result = sa.scan(grants)
    if body.anonymize:
        result = sa.anonymize(result, secrets.token_hex(8))
    eng.record_admin(db, t, body.requested_by, "shadow_ai/scan",
                     {"summary": result["summary"], "apps": [f["app"] for f in result["findings"]]})
    return HTMLResponse(sa.to_html(result, body.org)) if format == "html" else result


# ---------------------------------------------------------------- role keys
class KeyIn(BaseModel):
    name: str = Field(min_length=2)
    role: str

    @field_validator("role")
    @classmethod
    def _role(cls, v):
        if v not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        return v


@router.post("/keys")
def create_key(body: KeyIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    key = eng.new_key(body.role)
    k = ApiKey(tenant_id=t.id, name=body.name, role=body.role, key_hash=eng.hash_key(key),
               created_by=db.info.get("via_key", "admin"))
    db.add(k)
    db.commit()
    eng.record_admin(db, t, k.created_by, "key/create", {"key_id": k.id, "name": k.name, "role": k.role})
    return {"id": k.id, "name": k.name, "role": k.role, "key": key, "note": "Store the key now; it is not shown again."}


@router.get("/keys")
def list_keys(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return [{"id": k.id, "name": k.name, "role": k.role, "created_by": k.created_by,
             "created_at": audit.iso(k.created_at), "revoked": k.revoked_at is not None}
            for k in db.execute(select(ApiKey).where(ApiKey.tenant_id == t.id)).scalars()]


@router.delete("/keys/{key_id}")
def revoke_key(key_id: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    k = owned(db, ApiKey, key_id, t)
    if k.revoked_at is None:
        k.revoked_at = utcnow()
        db.commit()
        eng.record_admin(db, t, db.info.get("via_key", "admin"), "key/revoke", {"key_id": k.id, "name": k.name})
    return {"id": k.id, "revoked": True}


# ---------------------------------------------------------------- Slack buttons
slack_router = APIRouter()


@slack_router.post("/slack/actions")
async def slack_actions(request: Request, db: Session = Depends(get_db)):
    """Slack interactivity endpoint for the Approve / Deny buttons.

    Security: Slack signs every request with the app's signing secret:
        v0= HMAC_SHA256(secret, "v0:" + timestamp + ":" + raw_body)
    We find the approval named in the button, take its tenant's secret, check the
    signature in constant time and reject requests older than 5 minutes (replay).
    Only then do we act. Anyone can POST here; only Slack can sign.
    """
    import hashlib
    import hmac
    import json as _json
    import time
    from urllib.parse import parse_qs

    raw = await request.body()
    ts = request.headers.get("x-slack-request-timestamp", "0")
    sig = request.headers.get("x-slack-signature", "")
    if not ts.isdigit() or abs(time.time() - int(ts)) > 300:
        raise HTTPException(401, "stale or missing timestamp")
    try:
        payload = _json.loads(parse_qs(raw.decode())["payload"][0])
        action = payload["actions"][0]
        approval = db.get(Approval, action["value"])
    except Exception:
        raise HTTPException(400, "bad payload")
    t = db.get(Tenant, approval.tenant_id) if approval else None
    if not t or not t.slack_signing_secret:
        raise HTTPException(401, "unknown approval or Slack not configured")
    expected = "v0=" + hmac.new(t.slack_signing_secret.encode(), f"v0:{ts}:".encode() + raw,
                                hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise HTTPException(401, "bad signature")
    user = payload.get("user", {}).get("username") or payload.get("user", {}).get("id", "unknown")
    status = "approved" if action["action_id"] == "sg_approve" else "denied"
    db.info["via_key"] = f"slack:{user}"
    if approval.status != "pending":
        return {"replace_original": True, "text": f"Already {approval.status} by {approval.decided_by}."}
    decide_approval(db, t, approval, status, DecisionIn(decided_by=f"slack:{user}",
                                                        reason=f"{status.title()} in Slack", ttl_minutes=60))
    return {"replace_original": True,
            "text": f"{'✅ Approved for 1 hour' if status == 'approved' else '⛔ Denied'} by @{user}: "
                    f"{approval.group_a} ⟷ {approval.group_b} for `{approval.resource_uri}`"}


@router.get("/reports/compliance")
def compliance_report(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db),
                      framework: str = Query("all", pattern="^(all|sector|" + "|".join(PACKS) + ")$"),
                      format: str = Query("json", pattern="^(json|md)$")):
    """Evidence mapped to one framework (compliance.PACKS), every framework (all), or the
    frameworks for the tenant's sectors plus DPDP and CERT-In (sector)."""
    from .compliance import build_pack, pack_markdown
    r = build_pack(db, t, framework)
    return PlainTextResponse(pack_markdown(r), media_type="text/markdown") if format == "md" else r


# ---------------------------------------------------------------- restricted / watch list
class TermIn(BaseModel):
    term: str = Field(min_length=2)
    kind: str = "company"
    group: str
    mnpi: bool = True
    expires_at: datetime | None = None

    @field_validator("kind")
    @classmethod
    def _kind(cls, v):
        if v not in ("ticker", "company", "deal_code", "person"):
            raise ValueError("kind must be ticker, company, deal_code or person")
        return v


@router.post("/restricted-list")
def add_terms(body: list[TermIn], t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Bulk add. Typical: compliance uploads today's restricted list each morning."""
    from .db import RestrictedTerm
    rows = [RestrictedTerm(tenant_id=t.id, added_by=db.info.get("via_key", "admin"),
                           **{**x.model_dump(), "expires_at": x.expires_at.replace(tzinfo=None) if x.expires_at else None})
            for x in body]
    db.add_all(rows)
    db.commit()
    eng.record_admin(db, t, db.info.get("via_key", "admin"), "restricted_list/add",
                     {"terms": [{"term": r.term, "kind": r.kind, "group": r.group, "mnpi": r.mnpi} for r in rows]})
    return [{"id": r.id, "term": r.term, "group": r.group} for r in rows]


@router.get("/restricted-list")
def list_terms(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from .db import RestrictedTerm
    return [{"id": r.id, "term": r.term, "kind": r.kind, "group": r.group, "mnpi": r.mnpi,
             "expires_at": audit.iso(r.expires_at) if r.expires_at else None}
            for r in db.execute(select(RestrictedTerm).where(RestrictedTerm.tenant_id == t.id)).scalars()]


@router.delete("/restricted-list/{term_id}")
def remove_term(term_id: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    from .db import RestrictedTerm
    r = owned(db, RestrictedTerm, term_id, t)
    eng.record_admin(db, t, db.info.get("via_key", "admin"), "restricted_list/remove", {"term": r.term})
    db.delete(r)
    db.commit()
    return {"removed": term_id}


# ---------------------------------------------------------------- permission-aware RAG
class Chunk(BaseModel):
    id: str
    uri: str                      # where the chunk came from, e.g. gdrive://Deals/Atlas/memo.pdf#p3
    text: str | None = None       # optional: lets ScopeGuard check restricted-list names in the chunk
    groups: list[str] = Field(default_factory=list)
    sensitivity: str | None = None


class RagIn(BaseModel):
    task_id: str | None = None
    chunks: list[Chunk] = Field(max_length=500)


@router.post("/rag/filter")
def rag_filter(body: RagIn, agent: Agent = Depends(agent_auth), db: Session = Depends(get_db)):
    """Closes leak path 6 (RAG): the vector store returns top-k chunks from everything it
    indexed; ScopeGuard keeps only those this agent may read *for this task*, before
    they reach the model. Same checks as a direct read: scope, ceiling, walls (path,
    chunk tags and restricted-list names in the text), taint, post-task.

    Chunks are evaluated in order, so the taint set grows as chunks are admitted:
    if chunk 1 is own-book and chunk 2 is partner data behind a wall, chunk 2 is dropped.
    Budget is not charged per chunk (top-k would exhaust it); one audit entry per call.
    """
    from .classify import RANK as _RANK
    from .policy import evaluate as _evaluate
    tenant = db.get(Tenant, agent.tenant_id)
    task, conf = eng.find_task(db, agent, body.task_id)
    kept, dropped = [], []
    now = utcnow()
    tv = eng.task_view(task) if task else None
    bars, appr, owners = eng.barriers_for(db, tenant.id), eng.approved_crossings(db, task, now), eng.owner_groups(db, agent)
    for c in body.chunks:
        res = eng.resolve_resource(db, tenant, c.uri)
        rl = eng.scan_restricted(db, tenant, c.text or "")
        groups = sorted(set(res.groups) | set(c.groups) | set(rl.groups))
        sens = max([res.sensitivity] + ([c.sensitivity] if c.sensitivity in _RANK else []) +
                   (["restricted"] if rl.mnpi else []), key=lambda x: _RANK[x])
        if tv is not None:
            tv.reads_so_far = 0  # budget not applied per chunk
        d = _evaluate(now=now, mode="enforce", approvals_enabled=False, agent_status=agent.status, owner_group=owners,
                      task=tv, access=Access(action="read", uri=c.uri, sensitivity=sens, groups=groups),
                      barriers=bars, approved=appr)
        if d.action == "allow":
            kept.append(c.id)
            if tv is not None:
                tv.touched_groups = sorted(set(tv.touched_groups) | set(groups))
            if task is not None and rl.mnpi:
                task.mnpi = True
        else:
            dropped.append({"id": c.id, "uri": c.uri, "reasons": d.reasons})
    if task is not None and tv is not None:
        task.touched_groups = tv.touched_groups
        db.commit()
    enforce = tenant.mode == "enforce"
    reasons = sorted({r for x in dropped for r in x["reasons"]})
    ev = eng.record(db, tenant, agent, task, action="rag/filter", uri=f"rag://{len(body.chunks)}-chunks",
                    decision=("deny" if enforce else "flag") if dropped else "allow", reasons=reasons, res=None,
                    confidence=conf, severity="medium", source="sdk",
                    detail={"kept": kept, "dropped": dropped})
    # Monitor mode: report what would be dropped but return everything.
    allowed = kept if enforce else [c.id for c in body.chunks]
    return {"allowed": allowed, "dropped": dropped, "mode": tenant.mode, "event_seq": ev.seq}
