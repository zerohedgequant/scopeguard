"""SCIM 2.0 provisioning endpoint for Okta and Microsoft Entra ID.

The identity provider pushes people and groups to ScopeGuard, so:

  * owner groups for walls come from the directory instead of being typed in
    (an agent owned by someone in Entra group "ib-deals" sits behind the
    ib-deals walls automatically);
  * a leaver's agents stop: when HR offboards someone, the IdP sets
    active=false (or deletes the user) and every agent they own is
    quarantined in the same request, with an audit entry.

Setup in the IdP: SCIM base URL  https://<scopeguard>/scim/v2 , auth = bearer
token = a ScopeGuard key with role "scim" (POST /v1/keys {"role": "scim"}).

Implements the subset Okta and Entra actually call (RFC 7644): Users and Groups
with list + `eq` filter, get, create, replace, patch, delete.
"""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import engine as eng
from .api import admin_tenant
from .db import Agent, DirGroup, Person, Tenant, utcnow
from .gateway import get_db

router = APIRouter(prefix="/scim/v2")
USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCHOP = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
FILTER_RE = re.compile(r'^\s*(\w+)\s+eq\s+"([^"]*)"\s*$', re.I)


def scim_json(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, media_type="application/scim+json")


def _err(status: int, detail: str):
    raise HTTPException(status, detail)


def _bool(v) -> bool:
    # Entra sends "False"/"True" strings in PATCH values.
    return v if isinstance(v, bool) else str(v).strip().lower() == "true"


# ---------------------------------------------------------------- users
def user_out(p: Person) -> dict:
    return {"schemas": [USER], "id": p.id, "externalId": p.external_id, "userName": p.user_name,
            "displayName": p.display_name, "active": p.active,
            "emails": [{"value": p.user_name, "primary": True}], "meta": {"resourceType": "User"}}


def _set_active(db: Session, t: Tenant, p: Person, active: bool) -> None:
    was = p.active
    p.active, p.updated_at = active, utcnow()
    db.commit()
    if was and not active:
        offboard(db, t, p)


def offboard(db: Session, t: Tenant, p: Person) -> list[str]:
    """Leaver: quarantine every agent this person owns."""
    agents = db.execute(select(Agent).where(Agent.tenant_id == t.id,
                                            func.lower(Agent.owner_email) == p.user_name.lower(),
                                            Agent.status != "quarantined")).scalars().all()
    for a in agents:
        a.status = "quarantined"
    db.commit()
    eng.record_admin(db, t, "scim", "identity/leaver",
                     {"user": p.user_name, "agents_quarantined": [a.id for a in agents]})
    return [a.id for a in agents]


def _user_from_body(p: Person, body: dict) -> None:
    p.user_name = body.get("userName") or p.user_name
    p.external_id = body.get("externalId", p.external_id)
    name = body.get("name") or {}
    p.display_name = body.get("displayName") or " ".join(
        x for x in (name.get("givenName"), name.get("familyName")) if x) or p.display_name


@router.get("/Users")
def list_users(request: Request, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    q = select(Person).where(Person.tenant_id == t.id)
    f = request.query_params.get("filter")
    if f:
        m = FILTER_RE.match(f)
        if not m:
            _err(400, "only 'attr eq \"value\"' filters are supported")
        attr, val = m.group(1).lower(), m.group(2)
        col = {"username": Person.user_name, "externalid": Person.external_id}.get(attr)
        if col is None:
            _err(400, f"cannot filter on {attr}")
        q = q.where(func.lower(col) == val.lower())
    rows = db.execute(q).scalars().all()
    return scim_json({"schemas": [LIST], "totalResults": len(rows), "startIndex": 1, "itemsPerPage": len(rows),
                      "Resources": [user_out(p) for p in rows]})


@router.post("/Users")
async def create_user(request: Request, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    body = await request.json()
    if not body.get("userName"):
        _err(400, "userName is required")
    exists = db.execute(select(Person).where(Person.tenant_id == t.id,
                                             func.lower(Person.user_name) == body["userName"].lower())).first()
    if exists:
        return scim_json({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "409",
                          "scimType": "uniqueness", "detail": "userName exists"}, 409)
    p = Person(tenant_id=t.id, user_name=body["userName"], active=_bool(body.get("active", True)))
    _user_from_body(p, body)
    db.add(p)
    db.commit()
    eng.record_admin(db, t, "scim", "identity/user_create", {"user": p.user_name})
    return scim_json(user_out(p), 201)


def _person(db: Session, t: Tenant, uid: str) -> Person:
    p = db.get(Person, uid)
    if p is None or p.tenant_id != t.id:
        _err(404, "User not found")
    return p


@router.get("/Users/{uid}")
def get_user(uid: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return scim_json(user_out(_person(db, t, uid)))


@router.put("/Users/{uid}")
async def replace_user(uid: str, request: Request, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    p, body = _person(db, t, uid), await request.json()
    _user_from_body(p, body)
    _set_active(db, t, p, _bool(body.get("active", True)))
    return scim_json(user_out(p))


@router.patch("/Users/{uid}")
async def patch_user(uid: str, request: Request, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    p, body = _person(db, t, uid), await request.json()
    for op in body.get("Operations", []):
        path, val = (op.get("path") or "").lower(), op.get("value")
        if op.get("op", "").lower() not in ("replace", "add"):
            continue
        if path == "active":
            _set_active(db, t, p, _bool(val))
        elif not path and isinstance(val, dict):
            if "active" in val:
                _set_active(db, t, p, _bool(val["active"]))
            _user_from_body(p, {k: v for k, v in val.items() if k != "active"})
        elif path in ("username", "displayname", "externalid"):
            _user_from_body(p, {{"username": "userName", "displayname": "displayName",
                                 "externalid": "externalId"}[path]: val})
    db.commit()
    return scim_json(user_out(p))


@router.delete("/Users/{uid}")
def delete_user(uid: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    p = _person(db, t, uid)
    if p.active:
        offboard(db, t, p)
    for g in db.execute(select(DirGroup).where(DirGroup.tenant_id == t.id)).scalars():
        if p.id in (g.members or []):
            g.members = [m for m in g.members if m != p.id]
    db.delete(p)
    db.commit()
    return Response(status_code=204)


# ---------------------------------------------------------------- groups
def group_out(g: DirGroup) -> dict:
    return {"schemas": [GROUP], "id": g.id, "externalId": g.external_id, "displayName": g.display_name,
            "members": [{"value": m} for m in g.members or []], "meta": {"resourceType": "Group"}}


def _group(db: Session, t: Tenant, gid: str) -> DirGroup:
    g = db.get(DirGroup, gid)
    if g is None or g.tenant_id != t.id:
        _err(404, "Group not found")
    return g


def _members(vals) -> list[str]:
    return [v["value"] for v in (vals or []) if isinstance(v, dict) and v.get("value")]


def _audit_members(db, t, g, before):
    after = set(g.members or [])
    if after != before:
        eng.record_admin(db, t, "scim", "identity/group_members",
                         {"group": g.display_name, "added": sorted(after - before), "removed": sorted(before - after)})


@router.get("/Groups")
def list_groups(request: Request, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    q = select(DirGroup).where(DirGroup.tenant_id == t.id)
    f = request.query_params.get("filter")
    if f:
        m = FILTER_RE.match(f)
        if not m or m.group(1).lower() not in ("displayname", "externalid"):
            _err(400, "only displayName/externalId eq filters are supported")
        col = DirGroup.display_name if m.group(1).lower() == "displayname" else DirGroup.external_id
        q = q.where(col == m.group(2))
    rows = db.execute(q).scalars().all()
    return scim_json({"schemas": [LIST], "totalResults": len(rows), "startIndex": 1, "itemsPerPage": len(rows),
                      "Resources": [group_out(g) for g in rows]})


@router.post("/Groups")
async def create_group(request: Request, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    body = await request.json()
    if not body.get("displayName"):
        _err(400, "displayName is required")
    g = DirGroup(tenant_id=t.id, display_name=body["displayName"], external_id=body.get("externalId"),
                 members=_members(body.get("members")))
    db.add(g)
    db.commit()
    _audit_members(db, t, g, set())
    return scim_json(group_out(g), 201)


@router.get("/Groups/{gid}")
def get_group(gid: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return scim_json(group_out(_group(db, t, gid)))


@router.put("/Groups/{gid}")
async def replace_group(gid: str, request: Request, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    g, body = _group(db, t, gid), await request.json()
    before = set(g.members or [])
    g.display_name = body.get("displayName", g.display_name)
    g.members = _members(body.get("members"))
    db.commit()
    _audit_members(db, t, g, before)
    return scim_json(group_out(g))


MEMBER_FILTER = re.compile(r'members\[value eq "([^"]+)"\]', re.I)


@router.patch("/Groups/{gid}")
async def patch_group(gid: str, request: Request, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    g, body = _group(db, t, gid), await request.json()
    before = set(g.members or [])
    members = list(g.members or [])
    for op in body.get("Operations", []):
        kind, path, val = op.get("op", "").lower(), op.get("path") or "", op.get("value")
        if path.lower() == "members" and kind == "add":
            members += [m for m in _members(val) if m not in members]
        elif path.lower() == "members" and kind == "replace":
            members = _members(val)
        elif path.lower() == "members" and kind == "remove":
            drop = set(_members(val)) if val else set(members)
            members = [m for m in members if m not in drop]
        elif kind == "remove" and MEMBER_FILTER.match(path):
            uid = MEMBER_FILTER.match(path).group(1)
            members = [m for m in members if m != uid]
        elif kind == "replace" and (path.lower() == "displayname" or (not path and isinstance(val, dict))):
            g.display_name = val if isinstance(val, str) else val.get("displayName", g.display_name)
    g.members = members
    db.commit()
    _audit_members(db, t, g, before)
    return scim_json(group_out(g))


@router.delete("/Groups/{gid}")
def delete_group(gid: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    g = _group(db, t, gid)
    eng.record_admin(db, t, "scim", "identity/group_delete", {"group": g.display_name})
    db.delete(g)
    db.commit()
    return Response(status_code=204)
