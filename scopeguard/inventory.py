"""Software check: does anything you build or run contain a publicly known flaw?

You upload the file that lists an application's parts (a lock file or an SBOM).
ScopeGuard downloads the whole public flaw database (OSV) and looks your parts
up here, so nobody outside learns what you run. The other way round, asking a
website about each part, would hand it a map of your weak spots.

    package-lock.json, requirements.txt, poetry.lock, uv.lock    JavaScript and Python
    CycloneDX JSON (bom.json)                                    also Java (Maven) and .NET (NuGet)
"""
from __future__ import annotations

import json
import logging
import re
import tempfile
import threading
import tomllib
import zipfile
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import unquote

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .advisories import _version, in_ranges
from .command_guard import every_version, norm_package
from .company import CheckError, Found, rank, store
from .db import FeedState, SoftwareItem, Tenant, Threat, ThreatPackage, utcnow
from .threatwatch import OSV_BASE, store_osv

log = logging.getLogger("scopeguard.inventory")
MAX_ITEMS = 20_000
MAX_ZIP = 800_000_000
# npm and PyPI are also followed hour by hour in threatwatch.py, so their big files are fetched less often.
REFRESH = {"npm": timedelta(days=7), "PyPI": timedelta(days=7), "Maven": timedelta(days=1), "NuGet": timedelta(days=1)}
_lock = threading.Lock()


@dataclass(frozen=True)
class Part:
    ecosystem: str
    name: str
    version: str
    dev: bool = False


# ---------------------------------------------------------------- reading the files
def parse(filename: str, raw: bytes) -> tuple[list[Part], list[str]]:
    """(parts, notes). Notes name what the file does not let us check."""
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise CheckError("the file is not text") from None
    base = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    try:
        if base.endswith(".json"):
            doc = json.loads(text)
            if not isinstance(doc, dict):
                raise CheckError("this JSON file is not a package-lock.json or a CycloneDX SBOM")
            if doc.get("bomFormat") == "CycloneDX":
                parts, notes = _cyclonedx(doc)
            elif "packages" in doc or "dependencies" in doc and "lockfileVersion" in doc:
                parts, notes = _npm_lock(doc)
            else:
                raise CheckError("this JSON file is not a package-lock.json or a CycloneDX SBOM "
                                 "(package.json does not say which versions are installed)")
        elif base.endswith(".lock"):
            parts, notes = _toml_lock(tomllib.loads(text))
        elif base.endswith(".txt"):
            parts, notes = _requirements(text)
        else:
            raise CheckError("send package-lock.json, requirements.txt, poetry.lock, uv.lock or a CycloneDX JSON file")
    except (json.JSONDecodeError, tomllib.TOMLDecodeError, RecursionError) as exc:
        raise CheckError(f"could not read {base}: {exc}"[:300]) from None
    best: dict[tuple, Part] = {}
    for p in parts:
        k = (p.ecosystem, p.name, p.version)
        if k not in best or best[k].dev and not p.dev:  # used in production anywhere means production
            best[k] = p
    if not best:
        raise CheckError("no package with an exact version was found in the file" + (f" ({notes[0]})" if notes else ""))
    if len(best) > MAX_ITEMS:
        raise CheckError(f"more than {MAX_ITEMS} packages in one file; split it")
    return sorted(best.values(), key=lambda p: (p.ecosystem, p.name, p.version)), notes


def _npm_lock(doc: dict) -> tuple[list[Part], list[str]]:
    out: list[Part] = []
    if isinstance(doc.get("packages"), dict):  # lockfile version 2 and 3
        for path, p in doc["packages"].items():
            if "node_modules/" not in path or not isinstance(p, dict) or p.get("link") or not p.get("version"):
                continue
            # "name" is set when the folder name is an alias of the real package.
            name = p.get("name") or path.rsplit("node_modules/", 1)[1]
            out.append(Part("npm", norm_package("npm", str(name)), str(p["version"]), bool(p.get("dev"))))
        return out, []

    todo = [doc.get("dependencies") or {}]
    while todo:
        for name, p in todo.pop().items():
            if not isinstance(p, dict):
                continue
            v = str(p.get("version") or "")
            if v.startswith("npm:"):  # alias: "npm:real-name@1.2.3"
                name, _, v = v[4:].rpartition("@")
            if re.match(r"^\d", v):
                out.append(Part("npm", norm_package("npm", str(name)), v, bool(p.get("dev"))))
            if isinstance(p.get("dependencies"), dict):
                todo.append(p["dependencies"])
    return out, []


def _toml_lock(doc: dict) -> tuple[list[Part], list[str]]:
    out = []
    for p in doc.get("package") or []:
        if not isinstance(p, dict) or not p.get("name") or not p.get("version"):
            continue
        src = p.get("source") or {}
        if isinstance(src, dict) and (src.get("type") in ("directory", "file") or "editable" in src or "virtual" in src):
            continue  # your own code, not a published package
        dev = p.get("category") == "dev" or (p.get("groups") or ["main"]) == ["dev"]
        out.append(Part("PyPI", norm_package("PyPI", str(p["name"])), str(p["version"]), dev))
    return out, []


REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,200})\s*(?:\[[^\]]{0,200}\])?\s*(.{0,300})$")


def _requirements(text: str) -> tuple[list[Part], list[str]]:
    out, loose, includes = [], [], 0
    for line in text.replace("\\\n", " ").splitlines():
        line = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].split(";")[0].split(" --hash")[0].strip()
        if line.startswith(("-r", "-c", "--requirement", "--constraint")):
            includes += 1
            continue
        if not line or line.startswith("-"):
            continue
        m = REQ.match(line)
        if not m:
            continue
        pin = re.fullmatch(r"={2,3}\s*([^\s,*]+)", m[2].strip())
        if pin:
            out.append(Part("PyPI", norm_package("PyPI", m[1]), pin[1]))
        else:
            loose.append(m[1])
    notes = []
    if loose:
        notes.append(f"{len(loose)} package(s) have no exact version, so they were not checked: "
                     f"{', '.join(loose[:10])}{'...' if len(loose) > 10 else ''}")
    if includes:
        notes.append(f"The file includes {includes} other file(s); send those too.")
    return out, notes


PURL_TYPES = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "nuget": "NuGet"}


def purl(s: str) -> Part | None:
    """pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"""
    m = re.match(r"^pkg:([a-z]+)/([^?#]{1,500})", s)
    if not m or m[1] not in PURL_TYPES:
        return None
    path, _, version = m[2].rpartition("@")
    if not path or not version:
        return None
    path, version = unquote(path), unquote(version)
    eco = PURL_TYPES[m[1]]
    if eco == "Maven":
        group, _, art = path.rpartition("/")
        name = f"{group.replace('/', '.')}:{art}"
    else:
        name = path
    return Part(eco, norm_package(eco, name), version)


def _cyclonedx(doc: dict) -> tuple[list[Part], list[str]]:
    out, other = [], {}
    todo = [doc.get("components") or []]
    while todo:
        for c in todo.pop():
            if not isinstance(c, dict):
                continue
            if isinstance(c.get("components"), list):
                todo.append(c["components"])
            p = purl(str(c.get("purl") or ""))
            if p:
                out.append(Part(p.ecosystem, p.name, p.version, c.get("scope") == "excluded"))
            elif c.get("type") != "file":
                m = re.match(r"^pkg:([a-z]+)/", str(c.get("purl") or ""))
                kind = m[1] if m else "no package address"
                other[kind] = other.get(kind, 0) + 1
    notes = []
    if other:
        notes.append("Not checked, because ScopeGuard has no flaw data for them: " +
                     ", ".join(f"{n} {k}" for k, n in sorted(other.items())))
    return out, notes


# ---------------------------------------------------------------- the flaw database
def names_in_use(db: Session) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for eco, name in db.execute(select(SoftwareItem.ecosystem, SoftwareItem.name).distinct()):
        out.setdefault(eco, set()).add(name)
    return out


def due(db: Session) -> list[str]:
    """Ecosystems whose full database has to be fetched: never, too long ago, or before a package was added."""
    out = []
    for eco in names_in_use(db):
        st = db.get(FeedState, f"osv-full:{eco}")
        newest = db.execute(select(SoftwareItem.created_at).where(SoftwareItem.ecosystem == eco)
                            .order_by(SoftwareItem.created_at.desc()).limit(1)).scalar()
        if st is None or st.last_ok is None or utcnow() - st.last_ok > REFRESH[eco] or newest > st.last_ok:
            out.append(eco)
    return out


def refresh(db: Session, http: httpx.Client | None = None, ecosystems: list[str] | None = None) -> dict:
    """Download the full database of each ecosystem in use and keep the records about packages in use."""
    if not _lock.acquire(blocking=False):
        return {"skipped": "already running"}
    own = http is None
    http = http or httpx.Client(timeout=60, follow_redirects=True, headers={"User-Agent": "threat-feed-reader"})
    out = {}
    try:
        for eco in (due(db) if ecosystems is None else ecosystems):
            names = names_in_use(db).get(eco) or set()
            started = utcnow()  # packages added while the download runs count as not covered yet
            st = db.get(FeedState, f"osv-full:{eco}")
            if st is None:
                st = FeedState(name=f"osv-full:{eco}")
                db.add(st)
            st.last_try = started
            db.commit()
            try:
                st.items = _load(db, http, eco, names)
                st.last_ok, st.last_error = started, None
                out[eco] = {"ok": True, "records": st.items}
            except Exception as exc:  # untrusted input and a big download: this ecosystem's problem only
                db.rollback()
                st = db.get(FeedState, f"osv-full:{eco}")
                st.last_error = f"{type(exc).__name__}: {exc}"[:500]
                out[eco] = {"ok": False, "error": st.last_error}
                log.warning("flaw database %s failed: %s", eco, exc)
            db.commit()
        if out:
            for t in db.execute(select(Tenant)).scalars().all():
                check_tenant(db, t)
        return out
    finally:
        if own:
            http.close()
        _lock.release()


def _load(db: Session, http: httpx.Client, eco: str, names: set[str]) -> int:
    with tempfile.TemporaryFile() as f:
        size = 0
        with http.stream("GET", f"{OSV_BASE}/{eco}/all.zip") as r:
            if r.status_code != 200:
                raise CheckError(f"the OSV database for {eco} answered {r.status_code}")
            for chunk in r.iter_bytes():
                size += len(chunk)
                if size > MAX_ZIP:
                    raise CheckError(f"the OSV database for {eco} is larger than expected")
                f.write(chunk)
        f.seek(0)
        keep, n = [], 0
        with zipfile.ZipFile(f) as z:
            for info in z.infolist():
                if info.file_size > 20_000_000 or not info.filename.endswith(".json"):
                    continue
                o = json.loads(z.read(info))
                if any((a.get("package") or {}).get("ecosystem") == eco
                       and norm_package(eco, str((a.get("package") or {}).get("name") or "")) in names
                       for a in o.get("affected") or []):
                    keep.append(o)
                    if len(keep) >= 500:
                        n, keep = n + store_osv(db, keep), []
        return n + store_osv(db, keep)


# ---------------------------------------------------------------- comparing
def upload(db: Session, tenant: Tenant, filename: str, raw: bytes) -> dict:
    parts, notes = parse(filename, raw)
    scan = f"software:{filename}"
    # A package keeps its first date, so sending the same file from every build does not make the
    # database look too old and trigger a 200 MB download each time.
    since: dict[tuple, object] = {}
    for eco, name, at in db.execute(select(SoftwareItem.ecosystem, SoftwareItem.name, SoftwareItem.created_at)):
        since[eco, name] = min(at, since.get((eco, name), at))
    db.execute(delete(SoftwareItem).where(SoftwareItem.tenant_id == tenant.id, SoftwareItem.scan == scan))
    now = utcnow()
    db.add_all([SoftwareItem(tenant_id=tenant.id, scan=scan, ecosystem=p.ecosystem, name=p.name, version=p.version,
                             dev=p.dev, created_at=since.get((p.ecosystem, p.name), now)) for p in parts])
    db.commit()
    return check_scan(db, tenant, scan, notes)


def check_tenant(db: Session, tenant: Tenant) -> None:
    from .db import ScanRun
    for scan in db.execute(select(SoftwareItem.scan).where(SoftwareItem.tenant_id == tenant.id).distinct()).scalars().all():
        run = db.execute(select(ScanRun).where(ScanRun.tenant_id == tenant.id, ScanRun.scan == scan)).scalar_one_or_none()
        notes = [n for n in (run.notes if run else []) if not n.startswith(PENDING)]
        check_scan(db, tenant, scan, [n for n in notes if not n.startswith(UNCLEAR)])


PENDING = "Waiting for the full flaw database"
UNCLEAR = "Versions that could not be compared"


def affected(eco: str, version: str, row: ThreatPackage) -> bool | None:
    """True, False, or None when the record cannot be compared with this version."""
    if row.malicious and every_version(row.ranges or []):
        return True
    if in_ranges(version, row.ranges or [], row.versions or []):
        return True
    if row.versions and eco in ("Maven", "NuGet", "PyPI"):
        return False  # OSV lists every affected release by name here, so a missing one is not affected
    usable = [r for r in row.ranges or [] if r.get("type", "SEMVER") in ("SEMVER", "ECOSYSTEM")]
    marks = [e.get(k) for r in usable for e in r.get("events") or [] for k in ("introduced", "fixed", "last_affected")
             if e.get(k) and e.get(k) != "0"]
    if usable and (_version(version) is None or any(_version(str(m)) is None for m in marks)):
        return None
    return False


def fix_for(version: str, ranges: list[dict]) -> str | None:
    """The first release after `version` that is no longer affected."""
    v = _version(version)
    if v is None:
        return None
    best = None
    for r in ranges:
        if r.get("type", "SEMVER") not in ("SEMVER", "ECOSYSTEM") or not in_ranges(version, [r], []):
            continue
        for e in r.get("events") or []:
            f = _version(str(e["fixed"])) if "fixed" in e else None
            if f is not None and f > v and (best is None or f < best[0]):
                best = (f, str(e["fixed"]))
    return best[1] if best else None


def check_scan(db: Session, tenant: Tenant, scan: str, notes: list[str]) -> dict:
    items = db.execute(select(SoftwareItem).where(SoftwareItem.tenant_id == tenant.id,
                                                  SoftwareItem.scan == scan)).scalars().all()
    rows: dict[tuple, list[ThreatPackage]] = {}
    names = sorted({i.name for i in items})
    for i in range(0, len(names), 500):
        for r in db.execute(select(ThreatPackage).where(ThreatPackage.name.in_(names[i:i + 500]))).scalars():
            rows.setdefault((r.ecosystem, r.name), []).append(r)
    pending = set()
    for i in items:
        st = db.get(FeedState, f"osv-full:{i.ecosystem}")
        if st is None or st.last_ok is None or i.created_at > st.last_ok:
            pending.add(i.ecosystem)
    where = scan.partition(":")[2]
    found, unclear = [], []
    for i in items:
        hits, skip = [], False
        for r in rows.get((i.ecosystem, i.name), []):
            a = affected(i.ecosystem, i.version, r)
            if a:
                hits.append(r)
            skip = skip or a is None
        if skip:
            unclear.append(f"{i.name} {i.version}")
        if hits:
            found.append(_finding(db, i, hits, where))
    notes = list(notes)
    if pending:
        notes.append(f"{PENDING} for {', '.join(sorted(pending))}. Until it has loaded, only flaws reported in the "
                     "last weeks are checked.")
    if unclear:
        notes.append(f"{UNCLEAR} with some reports: {', '.join(unclear[:10])}"
                     f"{f' and {len(unclear) - 10} more' if len(unclear) > 10 else ''}. Check these by hand.")
    by: dict[str, int] = {}
    for i in items:
        by[i.ecosystem] = by.get(i.ecosystem, 0) + 1
    # While the database is still loading, a finding that is missing now was not fixed.
    return store(db, tenant, "software", scan, found, {"packages": len(items), "by_ecosystem": by}, notes,
                 unsure=tuple(f"{e}:" for e in pending), ok=not pending)


def _finding(db: Session, i: SoftwareItem, hits: list[ThreatPackage], where: str) -> Found:
    threats = {r.threat_key: db.get(Threat, r.threat_key) for r in hits}
    malware = [r for r in hits if r.malicious]
    # The same flaw is often filed twice (GHSA and PYSEC); its CVE number shows that.
    # GitHub's record (GHSA) carries a reviewed severity; PYSEC often has none and is stored as "high".
    flaws: dict[str, str] = {}
    for r in sorted(hits, key=lambda r: (not r.threat_key.startswith("GHSA-"), r.threat_key)):
        t = threats[r.threat_key]
        flaws.setdefault((t.cves or [r.threat_key])[0] if t else r.threat_key, r.threat_key)
    told = [t for k in flaws.values() if (t := threats[k])]
    cves = sorted(k for k in flaws if k.startswith("CVE-"))
    exploited = [c for c in cves if (k := db.get(Threat, c)) is not None and k.source == "kev"]
    worst = max((t.severity for t in told), key=rank, default="high")
    fixes = [fix_for(i.version, r.ranges or []) for r in hits]
    subject = f"{i.name} {i.version}"
    ev = {"file": where, "ecosystem": i.ecosystem, "reports": sorted(flaws),
          "links": [f"https://osv.dev/vulnerability/{k}" for k in sorted(flaws.values())][:10], "build_only": i.dev}
    if malware:
        return Found(f"{i.ecosystem}:{i.name}@{i.version}", "This package is reported malware", subject, "critical",
                     "It was published to steal from whoever installs it.",
                     "Remove it, treat every computer that installed it as compromised, and change the passwords and "
                     "keys that computer could reach.", ev)
    good = [f for f in fixes if f]
    target = max(good, key=lambda f: _version(f)) if good else None
    if target:
        fix = f"Upgrade {i.name} to {target} or later" + (
            "." if len(good) == len(fixes) else ". Some of the reports name no fixed release: read them.")
    else:
        fix = "No fixed release is named. Read the report; if you cannot avoid the flaw, replace the package."
    ev["fixed_in"] = target
    if exploited:
        ev["exploited_now"] = exploited
        worst = "critical"
        why = f"Attackers are using {', '.join(exploited[:3])} right now (CISA's list of exploited flaws)."
    else:
        t = max(told, key=lambda t: rank(t.severity), default=None)
        why = f"Worst report: {t.title}." if t else "It has a public security report."
    if i.dev:
        why += " It is used only for building or testing, so your customers do not reach it."
        worst = {"critical": "high", "high": "medium"}.get(worst, worst)
    n = len(flaws)
    return Found(f"{i.ecosystem}:{i.name}@{i.version}", f"{n} known flaw{'s' if n > 1 else ''} in a package you use",
                 subject, worst, why, fix, ev)
