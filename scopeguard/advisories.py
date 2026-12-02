"""MCP advisory matcher and server trust registry.

Two questions about every MCP server an agent connects to (we learn its name and
version from the `initialize` handshake, see gateway.record_assets):

  1. Is this version known to be vulnerable?   -> advisories in OSV format
  2. Is this server one we have vetted at all? -> the trust registry

OSV (https://ossf.github.io/osv-schema/) is the format GitHub, PyPI and npm
advisories already use, so a feed can come from any of them or be written by hand.
The part we read:

    {"id": "GHSA-...", "summary": "...", "aliases": ["CVE-..."],
     "affected": [{"package": {"ecosystem": "npm", "name": "lender-loans-mcp"},
                   "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.4.3"}]}],
                   "versions": ["1.4.2"],
                   "database_specific": {"server_names": ["lender-loans-mcp"]}}],
     "database_specific": {"severity": "HIGH"}}

A package on npm is often named differently from the serverInfo.name the server
reports, so `database_specific.server_names` lists the names to match as well.
"""
from __future__ import annotations

from dataclasses import dataclass

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Advisory, Asset, Tenant, TrustedServer

SEVERITIES = {"low": "low", "moderate": "medium", "medium": "medium", "high": "high", "critical": "critical"}


def _version(v: str) -> Version | None:
    try:
        return Version(str(v).lstrip("vV"))
    except InvalidVersion:
        return None


def in_ranges(version: str, ranges: list[dict], versions: list[str]) -> bool:
    """OSV matching: a version is affected if it is listed explicitly, or if it falls in
    any range, where a range is a sorted list of events: introduced X ... fixed Y
    (or last_affected Y). "introduced": "0" means from the first version.

    Example: events [introduced 0, fixed 1.4.3, introduced 2.0.0, fixed 2.0.1]
    affects 1.0.0 and 1.4.2 and 2.0.0, but not 1.4.3 or 2.0.1.
    """
    if version in versions:
        return True
    v = _version(version)
    if v is None:
        return False  # unparseable version: only an explicit listing can match it
    for r in ranges:
        if r.get("type", "SEMVER") not in ("SEMVER", "ECOSYSTEM"):
            continue
        affected = False
        for ev in r.get("events", []):
            if "introduced" in ev:
                start = ev["introduced"]
                if start == "0" or (_version(start) is not None and v >= _version(start)):
                    affected = True
            elif "fixed" in ev and _version(ev["fixed"]) is not None and v >= _version(ev["fixed"]):
                affected = False
            elif "last_affected" in ev and _version(ev["last_affected"]) is not None \
                    and v > _version(ev["last_affected"]):
                affected = False
        if affected:
            return True
    return False


def fixed_in(ranges: list[dict]) -> str | None:
    fixes = [_version(ev["fixed"]) for r in ranges for ev in r.get("events", []) if "fixed" in ev]
    fixes = [f for f in fixes if f is not None]
    return str(max(fixes)) if fixes else None


def _severity(osv: dict) -> str:
    raw = ((osv.get("database_specific") or {}).get("severity") or "").lower()
    if raw in SEVERITIES:
        return SEVERITIES[raw]
    for s in osv.get("severity") or []:  # CVSS vector only: fall back to its base score if given
        score = s.get("score", "")
        try:
            n = float(score)
        except (TypeError, ValueError):
            continue
        return "critical" if n >= 9 else "high" if n >= 7 else "medium" if n >= 4 else "low"
    return "high"


def import_osv(db: Session, tenant: Tenant, records: list[dict]) -> list[Advisory]:
    """Upsert advisories. One row per (advisory, affected package)."""
    out = []
    for osv in records:
        if not isinstance(osv, dict) or not osv.get("id") or not osv.get("affected"):
            raise ValueError("each advisory needs 'id' and 'affected' (OSV format)")
        for aff in osv["affected"]:
            pkg = ((aff.get("package") or {}).get("name") or "").lower()
            if not pkg:
                raise ValueError(f"{osv['id']}: affected entry without package.name")
            names = [n.lower() for n in (aff.get("database_specific") or {}).get("server_names", [])]
            row = db.execute(select(Advisory).where(Advisory.tenant_id == tenant.id,
                                                    Advisory.advisory_id == osv["id"],
                                                    Advisory.package == pkg)).scalar_one_or_none()
            if row is None:
                row = Advisory(tenant_id=tenant.id, advisory_id=osv["id"], package=pkg)
                db.add(row)
            row.aliases = sorted(set(names) | {pkg})
            row.ranges = aff.get("ranges") or []
            row.versions = [str(v) for v in aff.get("versions") or []]
            row.severity = _severity(osv)
            row.summary = (osv.get("summary") or osv.get("details") or "")[:1000]
            row.references = [r.get("url") for r in osv.get("references") or [] if r.get("url")]
            out.append(row)
    db.commit()
    return out


@dataclass
class Exposure:
    advisory_id: str
    server: str
    version: str
    severity: str
    summary: str
    fixed_in: str | None

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def advisories_for(db: Session, tenant_id: str, name: str, version: str) -> list[Exposure]:
    n = name.lower()
    hits = []
    for a in db.execute(select(Advisory).where(Advisory.tenant_id == tenant_id)).scalars():
        if n in (a.aliases or [a.package]) and in_ranges(version, a.ranges or [], a.versions or []):
            hits.append(Exposure(a.advisory_id, name, version, a.severity, a.summary, fixed_in(a.ranges or [])))
    return hits


def exposures(db: Session, tenant_id: str) -> list[dict]:
    """Every MCP server ScopeGuard has seen that a known advisory covers."""
    out = []
    for asset in db.execute(select(Asset).where(Asset.tenant_id == tenant_id, Asset.kind == "mcp_server")).scalars():
        for e in advisories_for(db, tenant_id, asset.name, asset.version):
            out.append({**e.to_dict(), "agent_id": asset.agent_id, "first_seen": asset.first_seen.isoformat(),
                        "last_seen": asset.last_seen.isoformat()})
    return out


# ---------------------------------------------------------------- trust registry
def load_registry(db: Session, tenant: Tenant, doc: dict) -> list[TrustedServer]:
    """Replace the tenant's registry with `doc`:
        {"registry": "name", "servers": [{"name", "publisher", "versions": ">=1.4,<2", "source"}]}
    """
    servers = doc.get("servers")
    if not isinstance(servers, list):
        raise ValueError("registry needs a 'servers' list")
    rows = []
    for s in servers:
        if not s.get("name"):
            raise ValueError("every registry entry needs a name")
        spec = str(s.get("versions") or "")
        try:
            SpecifierSet(spec)
        except InvalidSpecifier:
            raise ValueError(f"{s['name']}: versions {spec!r} is not a version specifier like '>=1.4,<2'") from None
        rows.append(TrustedServer(tenant_id=tenant.id, name=str(s["name"]), publisher=str(s.get("publisher", "")),
                                  versions=spec, source=str(s.get("source", doc.get("registry", "")))))
    for old in db.execute(select(TrustedServer).where(TrustedServer.tenant_id == tenant.id)).scalars():
        db.delete(old)
    db.add_all(rows)
    db.commit()
    return rows


def trust_status(db: Session, tenant_id: str, name: str, version: str) -> str:
    """'no_registry' (nothing loaded: check is off), 'trusted', 'unknown_server' or 'unvetted_version'."""
    rows = db.execute(select(TrustedServer).where(TrustedServer.tenant_id == tenant_id)).scalars().all()
    if not rows:
        return "no_registry"
    same = [r for r in rows if r.name.lower() == name.lower()]
    if not same:
        return "unknown_server"
    v = _version(version)
    for r in same:
        if not r.versions or (v is not None and v in SpecifierSet(r.versions)):
            return "trusted"
    return "unvetted_version"
