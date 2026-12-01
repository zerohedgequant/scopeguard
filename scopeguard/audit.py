"""Tamper-evident audit log: a per-tenant hash chain.

    hash_n = SHA256(hash_(n-1) + canonical_json(entry_n))

Each entry's hash depends on every entry before it. Change one field of entry 5
(say, "deny" -> "allow") and entry 5's hash no longer matches; fix that hash and
entry 6's prev_hash no longer matches, and so on to the end. To hide an edit an
attacker must rewrite every later entry AND every copy of the latest hash that
was published elsewhere (the checkpoint from GET /v1/audit/head). That second
part is what makes the chain worth having: keep the checkpoint where the person
who can edit the database cannot (an email to the compliance officer, a
separate bucket, a board pack).

"Tamper-evident", not "tamper-proof": the chain cannot stop a DB admin from
editing rows. It guarantees the edit is detected.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Event, utcnow

GENESIS = "0" * 64

# Appends must be serialized per tenant, or two concurrent writers would both
# link to the same prev_hash and fork the chain. In one process a lock does it;
# across processes the UNIQUE(tenant_id, seq) constraint makes the loser fail
# loudly instead of forking silently. On Postgres use SELECT ... FOR UPDATE.
_lock = threading.Lock()

HASHED_FIELDS = (
    "tenant_id", "seq", "ts", "kind", "source", "agent_id", "task_id", "actor",
    "action", "tool", "resource_uri", "resource_sensitivity", "resource_groups",
    "destination", "bytes", "decision", "reasons", "snippet_redacted",
    "server_name", "server_version", "detail",
)


def canonical_json(obj) -> str:
    """Same dict -> same bytes, always: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def entry_payload(e: Event) -> dict:
    return {f: getattr(e, f) for f in HASHED_FIELDS}


def compute_hash(prev_hash: str, payload: dict) -> str:
    return hashlib.sha256((prev_hash + canonical_json(payload)).encode()).hexdigest()


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def append(db: Session, tenant_id: str, **fields) -> Event:
    with _lock:
        last = db.execute(
            select(Event).where(Event.tenant_id == tenant_id).order_by(Event.seq.desc()).limit(1)
        ).scalar_one_or_none()
        prev = last.hash if last else GENESIS
        seq = (last.seq + 1) if last else 1
        e = Event(tenant_id=tenant_id, seq=seq, ts=fields.pop("ts", None) or iso(utcnow()), **fields)
        # Fill defaults explicitly so the hashed payload equals what is stored.
        for f, default in (("kind", "access"), ("source", "mcp_gateway"), ("bytes", 0),
                           ("reasons", []), ("resource_groups", []), ("detail", {})):
            if getattr(e, f) is None:
                setattr(e, f, default)
        e.prev_hash = prev
        e.hash = compute_hash(prev, entry_payload(e))
        db.add(e)
        db.commit()
        return e


def verify(db: Session, tenant_id: str) -> dict:
    """Recompute the whole chain. Report the first broken link, if any."""
    prev, n, expected_seq = GENESIS, 0, 1
    for e in db.execute(
        select(Event).where(Event.tenant_id == tenant_id).order_by(Event.seq)
    ).scalars():
        n += 1
        if e.seq != expected_seq:
            return {"ok": False, "entries": n, "broken_at_seq": e.seq, "problem": "gap or reorder in sequence"}
        if e.prev_hash != prev:
            return {"ok": False, "entries": n, "broken_at_seq": e.seq, "problem": "prev_hash does not link to previous entry"}
        if compute_hash(prev, entry_payload(e)) != e.hash:
            return {"ok": False, "entries": n, "broken_at_seq": e.seq, "problem": "entry content does not match its hash"}
        prev, expected_seq = e.hash, expected_seq + 1
    return {"ok": True, "entries": n, "head": prev}


def head(db: Session, tenant_id: str) -> dict:
    last = db.execute(
        select(Event).where(Event.tenant_id == tenant_id).order_by(Event.seq.desc()).limit(1)
    ).scalar_one_or_none()
    return {"seq": last.seq if last else 0, "hash": last.hash if last else GENESIS, "ts": last.ts if last else None}
