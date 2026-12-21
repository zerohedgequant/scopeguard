"""Protection packs: one switch per kind of attack, instead of a page of settings.

A pack is a set of settings plus checks for the parts only the customer can do (load a registry, list
what they run). Switching a pack on only ever tightens a setting. Switching it off puts back what was
there before, unless another pack still needs it or a person has changed it since.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Agent, FeedState, StackItem, Tenant, TrustedServer, utcnow

# Loosest to strictest. Booleans run False -> True. burst_threshold is special: 0 is off, lower is stricter.
ORDER = {"injection_guard": ["off", "alert", "block", "withhold"], "autorun_guard": ["off", "alert", "approve"],
         "threat_response": ["alert", "shield", "contain"], "llm_mode": ["off", "tokenize", "mask"]}


def rank(key: str, value) -> float:
    if key == "burst_threshold":
        return -float(value) if value else float("-inf")
    if key in ORDER:
        return ORDER[key].index(value) if value in ORDER[key] else -1
    return float(bool(value))


@dataclass(frozen=True)
class Pack:
    id: str
    name: str
    stops: str
    settings: dict
    gaps: Callable[[Session, Tenant], list[str]]


def _agents(db: Session, t: Tenant) -> list[Agent]:
    return list(db.execute(select(Agent).where(Agent.tenant_id == t.id)).scalars())


def _no_registry(db: Session, t: Tenant) -> list[str]:
    n = db.execute(select(TrustedServer).where(TrustedServer.tenant_id == t.id).limit(1)).first()
    return [] if n else ["No trusted MCP servers are listed, so unknown servers are not refused. Load the list with "
                         "PUT /v1/trust-registry."]


def _no_stack(db: Session, t: Tenant) -> list[str]:
    out = []
    if not db.execute(select(StackItem).where(StackItem.tenant_id == t.id).limit(1)).first():
        out.append("Nothing you run is listed, so no attack can be matched to you. Add products with POST /v1/stack.")
    if not db.execute(select(FeedState).where(FeedState.last_ok.is_not(None)).limit(1)).first():
        out.append("No threat feed has loaded yet.")
    return out


def _payments(db: Session, t: Tenant) -> list[str]:
    pay = re.compile(r"(?i)(?:^|[_\-.])(?:pay|payout|payment|transfer|disburse|disbursal|disbursement|refund|remit|"
                     r"settle|withdraw)(?:$|[_\-.])")
    bare, seen = [], False
    for a in _agents(db, t):
        for tool, spec in (a.tool_map or {}).items():
            if pay.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", tool)):
                seen = True
                if not (isinstance(spec, dict) and spec.get("approval")):
                    bare.append(f"{a.name}: {tool}")
    if bare:
        return ["These payment tools run without approval; set \"approval\" in the tool map: " + ", ".join(bare[:10])]
    return [] if seen else ["No agent has a payment tool in its tool map, so there is nothing to hold for approval."]


def _internal(db: Session, t: Tenant) -> list[str]:
    return [] if t.internal_domains else ["No internal domains are set, so after inside information is read every send "
                                          "is refused. Set internal_domains."]


PACKS: dict[str, Pack] = {p.id: p for p in (
    Pack("agent-hijack", "Agent hijack", "Poisoned pages, tickets and skills that take over an agent",
         {"injection_guard": "withhold", "autorun_guard": "approve", "burst_threshold": 10}, lambda db, t: []),
    Pack("supply-chain", "Supply chain", "Malicious packages, fake MCP servers and tools that change after approval",
         {"block_unverified_servers": True, "block_tool_drift": True, "autorun_guard": "approve",
          "threat_response": "shield"}, _no_registry),
    Pack("ai-attacker", "AI attacker", "Automated attacks that try many things within minutes",
         {"burst_quarantine": True, "burst_threshold": 10, "threat_response": "contain"}, lambda db, t: []),
    Pack("data-theft", "Data theft", "Customer data leaving through an agent or an AI model",
         {"llm_mode": "tokenize", "injection_guard": "block"}, _internal),
    Pack("payment-fraud", "Payment fraud", "Payouts started or redirected through an agent",
         {"burst_quarantine": True, "burst_threshold": 10}, _payments),
    Pack("patch-watch", "Patch watch", "Newly exploited flaws in the software you run",
         {"threat_response": "shield"}, _no_stack),
)}


def _state(t: Tenant) -> tuple[dict, dict]:
    p = t.packs or {}
    return dict(p.get("on") or {}), dict(p.get("before") or {})


def _wanted(key: str, base, on) -> object:
    """The strictest of the value from before and what every enabled pack asks for."""
    vals = [base] + [PACKS[i].settings[key] for i in on if i in PACKS and key in PACKS[i].settings]
    return max(vals, key=lambda v: rank(key, v))


def pack_out(db: Session, t: Tenant, p: Pack) -> dict:
    on, _ = _state(t)
    gaps = []
    if p.id in on:
        for k, v in p.settings.items():
            if rank(k, getattr(t, k)) < rank(k, v):
                gaps.append(f"{k} was changed back to {getattr(t, k)}; this pack needs {v}.")
        if t.mode != "enforce":
            gaps.append("ScopeGuard is in monitor mode: it reports attacks but does not block them.")
        gaps += p.gaps(db, t)
    status = "off" if p.id not in on else "partial" if gaps else "active"
    changes = {k: {"from": getattr(t, k), "to": _wanted(k, getattr(t, k), [p.id])} for k in p.settings}
    return {"id": p.id, "name": p.name, "stops": p.stops, "status": status, "gaps": gaps, "settings": p.settings,
            "would_change": {} if p.id in on else {k: c for k, c in changes.items() if c["from"] != c["to"]},
            "enabled_by": (on.get(p.id) or {}).get("by")}


def pack_list(db: Session, t: Tenant) -> list[dict]:
    return [pack_out(db, t, p) for p in PACKS.values()]


def enable(db: Session, t: Tenant, pack_id: str, by: str) -> dict:
    from .engine import record_admin
    p = PACKS[pack_id]
    on, before = _state(t)
    changed = {}
    for k in p.settings:
        cur = getattr(t, k)
        before.setdefault(k, cur)
        new = _wanted(k, cur, [pack_id])
        if new != cur:
            setattr(t, k, new)
            changed[k] = {"from": cur, "to": new}
    on[pack_id] = {"by": by, "at": utcnow().isoformat()}
    t.packs = {"on": on, "before": before}
    db.commit()
    record_admin(db, t, by, "pack/enable", {"pack": pack_id, "changed": changed})
    return {**pack_out(db, t, p), "changed": changed}


def disable(db: Session, t: Tenant, pack_id: str, by: str) -> dict:
    from .engine import record_admin
    p = PACKS[pack_id]
    on, before = _state(t)
    changed = {}
    if pack_id in on:
        others = [i for i in on if i != pack_id]
        for k in p.settings:
            cur, base = getattr(t, k), before.get(k)
            if cur == _wanted(k, base, list(on)):  # still what the packs set: nobody changed it by hand
                new = _wanted(k, base, others)
                if new != cur:
                    setattr(t, k, new)
                    changed[k] = {"from": cur, "to": new}
            if not any(k in PACKS[i].settings for i in others if i in PACKS):
                before.pop(k, None)
        on.pop(pack_id)
        t.packs = {"on": on, "before": before}
        db.commit()
        record_admin(db, t, by, "pack/disable", {"pack": pack_id, "changed": changed})
    return {**pack_out(db, t, p), "changed": changed}
