"""Threat Watch: follow attacks reported around the world, and say what each one means for this customer.

    public feeds  ->  threats (shared)  ->  match against what the tenant runs  ->  alert + response

Feeds (all free, no account, plain downloads):
  kev   CISA's catalog of vulnerabilities confirmed as used in real attacks
  osv   packages reported as malware, and vulnerable releases, on npm and PyPI (Google's OSV export)
  news  security news headlines over RSS: earlier than the catalogs, but thinner evidence
A few recent incidents, read and mapped by hand, ship in threat_catalog.py.

Privacy: feeds are downloaded whole and compared here. What the customer runs is never sent out;
asking a public API "is package X bad?" would tell the outside world the customer uses X.

Feed text is untrusted. It is length-limited, links must be http(s), RSS with a DOCTYPE is refused
(entity-expansion attacks), and no feed can loosen a rule: a match alerts, or restricts more.
"""
from __future__ import annotations

import hashlib
import html
import json
import logging
import os
import re
import threading
import xml.etree.ElementTree as ET
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .command_guard import every_version, norm_package
from .db import (Agent, Asset, FeedState, StackItem, Tenant, Threat, ThreatMatch, ThreatPackage, VirtualPatch, utcnow)
from .threat_catalog import CURATED, TECHNIQUES, VERDICTS, sort_headline, verdict_of

log = logging.getLogger("scopeguard.threatwatch")

KEV_URLS = ("https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = ("npm", "PyPI")  # followed hour by hour
STORED = ECOSYSTEMS + ("Maven", "NuGet")  # also kept for the software check (inventory.py)
NEWS_FEEDS = {"BleepingComputer": "https://www.bleepingcomputer.com/feed/",
              "The Hacker News": "https://feeds.feedburner.com/TheHackersNews"}

MAX_BYTES = 40_000_000
KEV_DAYS = 365  # how far back the feed shows the catalog
MATCH_DAYS = 90  # products are matched against attacks reported in this window
OSV_BACKFILL_DAYS = 30
OSV_MAX_PER_RUN = 4000
DIGEST_OVER = 3  # more new matches than this for one product become a single alert
MIN_SYNC_GAP = timedelta(minutes=5)
RESPONSES = ("alert", "shield", "contain")
MATCH_STATUSES = ("open", "resolved", "not_affected")
_sync_lock = threading.Lock()
_match_lock = threading.Lock()  # the feed thread and an API call may match the same tenant at once


class FeedError(Exception):
    pass


# ---------------------------------------------------------------- small helpers
def clean(s, limit: int) -> str:
    """One line of plain text. Control characters and markup out, length capped."""
    t = re.sub(r"<[^<>]{0,2000}>", " ", html.unescape(str(s or "")[:limit * 4 + 2000]))
    t = " ".join("".join(c if c.isprintable() else " " for c in t).split())
    return t if len(t) <= limit else t[:limit - 1].rstrip() + "…"


def safe_url(u) -> str:
    u = str(u or "").strip()
    return u if re.match(r"^https?://[^\s\"'<>]{3,1000}$", u) else ""


def parse_time(s) -> datetime | None:
    if not s:
        return None
    try:
        # Python's parser takes at most 6 fractional digits; OSV writes 9.
        d = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", str(s).strip()).replace("Z", "+00:00"))
    except ValueError:
        try:
            d = parsedate_to_datetime(str(s))
        except (TypeError, ValueError):
            return None
    return d.astimezone(timezone.utc).replace(tzinfo=None) if d.tzinfo else d


def enabled_feeds() -> list[str]:
    raw = os.environ.get("SCOPEGUARD_THREAT_FEEDS", "kev,osv,news")
    return [f for f in ("kev", "osv", "news") if f in {x.strip().lower() for x in raw.split(",")}]


def _get(http: httpx.Client, url: str, headers: dict | None = None) -> tuple[int, bytes, dict]:
    try:
        with http.stream("GET", url, headers=headers or {}) as r:
            if r.status_code in (304, 404):
                return r.status_code, b"", dict(r.headers)
            if r.status_code != 200:
                raise FeedError(f"{url} answered {r.status_code}")
            buf = bytearray()
            for chunk in r.iter_bytes():
                buf += chunk
                if len(buf) > MAX_BYTES:
                    raise FeedError(f"{url} is larger than {MAX_BYTES // 1_000_000} MB")
            return 200, bytes(buf), dict(r.headers)
    except httpx.HTTPError as exc:
        raise FeedError(f"{url}: {type(exc).__name__}: {exc}"[:300]) from None


def _upsert(db: Session, key: str, **fields) -> Threat:
    t = db.get(Threat, key)
    if t is None:
        t = Threat(key=key, **fields)
        db.add(t)
    else:
        for k, v in fields.items():
            setattr(t, k, v)
    return t


# ---------------------------------------------------------------- parsing and storing
def store_curated(db: Session) -> int:
    for c in CURATED:
        when = datetime.fromisoformat(c["date"])
        _upsert(db, c["key"], source="curated", publisher=c["publisher"], title=c["title"], summary=c["summary"],
                url=c["url"], published_at=when, severity=c["severity"], techniques=c["techniques"],
                verdict=c.get("verdict"), answer=c.get("answer"), cves=c.get("cves", []),
                products=c.get("products", []), listed=True)
        db.execute(delete(ThreatPackage).where(ThreatPackage.threat_key == c["key"]))
        for p in c.get("packages", []):
            db.add(ThreatPackage(threat_key=c["key"], ecosystem=p["ecosystem"], versions=p["versions"], ranges=[],
                                 name=norm_package(p["ecosystem"], p["name"]), malicious=p["malicious"]))
    db.commit()
    return len(CURATED)


def store_kev(db: Session, doc: dict, now: datetime | None = None) -> int:
    rows = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(rows, list) or not rows:
        raise FeedError("the KEV file has no vulnerabilities list")
    oldest = (now or utcnow()) - timedelta(days=KEV_DAYS)
    n = 0
    for v in rows:
        when, cve = parse_time(v.get("dateAdded")), str(v.get("cveID") or "")
        if when is None or not re.match(r"^CVE-\d{4}-\d{4,}$", cve):
            continue
        ransom = str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
        link = next((u for u in (safe_url(x) for x in str(v.get("notes") or "").split(" ; ")) if u), "")
        _upsert(db, cve, source="kev", publisher="CISA", title=clean(v.get("vulnerabilityName"), 200) or cve,
                summary=clean(v.get("shortDescription"), 500), url=link or f"https://nvd.nist.gov/vuln/detail/{cve}",
                published_at=when, severity="critical" if ransom else "high",
                techniques=["exploited_vulnerability"] + (["ransomware"] if ransom else []), cves=[cve],
                products=[{"vendor": clean(v.get("vendorProject"), 100), "product": clean(v.get("product"), 200)}],
                ransomware=ransom, due_date=clean(v.get("dueDate"), 10) or None,
                # Old entries stay out of the feed, but attackers still use Log4Shell: the software check needs them.
                listed=when >= oldest)
        n += when >= oldest
    db.commit()
    return n


AI_TOOLING = re.compile(r"(?i)(?:^|[^a-z])(?:mcp|claude|anthropic|openai|chatgpt|langchain|llm|agents?|copilot|gemini)"
                        r"(?:$|[^a-z])")


def store_osv(db: Session, records: list[dict]) -> int:
    from .advisories import _severity
    n = 0
    for o in records:
        key = str(o.get("id") or "") if isinstance(o, dict) else ""
        if not re.match(r"^[A-Za-z0-9-]{4,60}$", key):
            continue
        db.execute(delete(ThreatPackage).where(ThreatPackage.threat_key == key))
        if o.get("withdrawn"):  # a report taken back must stop blocking installs
            t = db.get(Threat, key)
            if t is not None:
                t.listed = False
                for m in db.execute(select(ThreatMatch).where(ThreatMatch.threat_key == key,
                                                              ThreatMatch.status == "open")).scalars():
                    m.status, m.reason = "withdrawn", "the public report was withdrawn"
            continue
        bad = key.startswith("MAL-")
        names = []
        for a in o.get("affected") or []:
            pkg = a.get("package") or {}
            eco = str(pkg.get("ecosystem") or "").split(":")[0]
            if eco not in STORED or not pkg.get("name"):
                continue
            name = norm_package(eco, str(pkg["name"]))
            names.append(name)
            db.add(ThreatPackage(threat_key=key, ecosystem=eco, name=name, malicious=bad,
                                 ranges=a.get("ranges") or [], versions=[str(x) for x in a.get("versions") or []]))
        if not names:
            continue
        aliases = [str(x) for x in o.get("aliases") or []]
        title = clean(o.get("summary"), 200) or f"{'Malware' if bad else 'Vulnerability'} in {names[0]}"
        _upsert(db, key, source="osv", publisher="OSV", title=title, summary=clean(o.get("details"), 500),
                url=f"https://osv.dev/vulnerability/{key}", published_at=parse_time(o.get("published")) or utcnow(),
                severity="critical" if bad else _severity(o),
                techniques=["malicious_package" if bad else "exploited_vulnerability"],
                cves=[a for a in aliases if a.startswith("CVE-")],
                # The feed lists malware aimed at AI tooling; hundreds of others are stored for blocking only.
                listed=bad and any(AI_TOOLING.search(x) for x in names))
        n += 1
        if n % 500 == 0:
            db.commit()
    db.commit()
    return n


def parse_rss(raw: bytes) -> list[dict]:
    head = raw[:5000].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in raw.upper():
        raise FeedError("RSS with a DOCTYPE or entities is refused")
    try:
        root = ET.fromstring(raw)  # nosec B314: DTDs and entities are refused above
    except ET.ParseError as exc:
        raise FeedError(f"not valid RSS: {exc}") from None
    out = []
    for item in root.iter("item"):
        title, link = clean(item.findtext("title"), 200), safe_url(item.findtext("link"))
        when = parse_time(item.findtext("pubDate"))
        if title and link and when:
            out.append({"title": title, "url": link, "when": when,
                        "summary": clean(item.findtext("description"), 300)})
    return out[:200]


def store_news(db: Session, publisher: str, items: list[dict], now: datetime | None = None) -> int:
    now, n = now or utcnow(), 0
    for i in items:
        kinds = sort_headline(i["title"])
        if not kinds:  # product launches, opinion, webinars: not an attack report
            continue
        key = "news-" + hashlib.sha256(i["url"].encode()).hexdigest()[:16]
        _upsert(db, key, source="news", publisher=publisher, title=i["title"], summary=i["summary"], url=i["url"],
                published_at=min(i["when"], now), severity="medium", techniques=kinds, listed=True,
                cves=sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", i["title"] + " " + i["summary"]))))
        n += 1
    db.commit()
    return n


# ---------------------------------------------------------------- downloading
def _state(db: Session, name: str) -> FeedState:
    st = db.get(FeedState, name)
    if st is None:
        st = FeedState(name=name, items=0)
        db.add(st)
    return st


def fetch_kev(db: Session, http: httpx.Client, st: FeedState) -> int:
    err = None
    for i, url in enumerate(KEV_URLS):
        try:
            code, raw, head = _get(http, url, {"If-None-Match": st.etag} if st.etag and i == 0 else None)
            if code == 304:
                return 0
            if code == 404:
                raise FeedError(f"{url} answered 404")
            n = store_kev(db, json.loads(raw))
            st.etag = head.get("etag") if i == 0 else None
            return n
        except (FeedError, ValueError) as exc:
            db.rollback()
            err = exc
    raise FeedError(str(err))


def _osv_changes(http: httpx.Client, eco: str, since: str) -> list[tuple[str, str]]:
    """(modified, id) newer than `since`, oldest first. The index is newest first, so reading stops early."""
    out = []
    try:
        with http.stream("GET", f"{OSV_BASE}/{eco}/modified_id.csv") as r:
            if r.status_code != 200:
                raise FeedError(f"OSV index for {eco} answered {r.status_code}")
            for line in r.iter_lines():
                when, _, vid = line.strip().partition(",")
                if when <= since:
                    break
                if re.match(r"^[A-Za-z0-9-]{4,60}$", vid):
                    out.append((when, vid))
                if len(out) > 100_000:
                    raise FeedError(f"OSV index for {eco} is not in the expected order")
    except httpx.HTTPError as exc:
        raise FeedError(f"OSV index for {eco}: {type(exc).__name__}: {exc}"[:300]) from None
    return out[::-1]


def fetch_osv(db: Session, http: httpx.Client, st: FeedState, eco: str) -> int:
    since = st.cursor or (utcnow() - timedelta(days=OSV_BACKFILL_DAYS)).isoformat() + "Z"
    todo = _osv_changes(http, eco, since)[:OSV_MAX_PER_RUN]
    n = 0

    def one(vid: str):
        code, raw, _ = _get(http, f"{OSV_BASE}/{eco}/{vid}.json")
        return json.loads(raw) if code == 200 else None  # 404: removed since the index was written

    with ThreadPoolExecutor(max_workers=16) as pool:
        for i in range(0, len(todo), 200):
            batch = todo[i:i + 200]
            # A failure raises here, before the cursor moves, so the batch is retried next time.
            records = [r for r in pool.map(one, [v for _, v in batch]) if r]
            n += store_osv(db, records)
            st.cursor = batch[-1][0]
            db.commit()
    return n


def fetch_news(db: Session, http: httpx.Client, st: FeedState, publisher: str, url: str) -> int:
    code, raw, _ = _get(http, url)
    if code != 200:
        raise FeedError(f"{url} answered {code}")
    items = parse_rss(raw)
    if not items:
        raise FeedError(f"{url} has no readable items")
    return store_news(db, publisher, items)


def sync(db: Session, http: httpx.Client | None = None, force: bool = False) -> dict:
    """Download every enabled feed, then match every tenant. One failing feed never stops the others."""
    if not _sync_lock.acquire(blocking=False):
        return {"skipped": "a check is already running"}
    own = http is None
    try:
        last = db.execute(select(FeedState.last_try).order_by(FeedState.last_try.desc()).limit(1)).scalar()
        if not force and last and utcnow() - last < MIN_SYNC_GAP:
            return {"skipped": "the feeds were checked less than 5 minutes ago"}
        http = http or httpx.Client(timeout=30, follow_redirects=True, headers={"User-Agent": "threat-feed-reader"})
        jobs: list[tuple[str, object]] = []
        feeds = enabled_feeds()
        if "kev" in feeds:
            jobs.append(("kev", lambda st: fetch_kev(db, http, st)))
        if "osv" in feeds:
            jobs += [(f"osv:{e}", lambda st, e=e: fetch_osv(db, http, st, e)) for e in ECOSYSTEMS]
        if "news" in feeds:
            jobs += [(f"news:{p}", lambda st, p=p, u=u: fetch_news(db, http, st, p, u)) for p, u in NEWS_FEEDS.items()]
        out = {}
        for name, job in jobs:
            st = _state(db, name)
            st.last_try = utcnow()
            db.commit()
            try:
                st.items = job(st)
                st.last_ok, st.last_error = utcnow(), None
                out[name] = {"ok": True, "items": st.items}
            except Exception as exc:  # untrusted input: any surprise is this feed's problem only
                db.rollback()
                st = _state(db, name)
                st.last_try, st.last_error = utcnow(), str(exc)[:500]
                out[name] = {"ok": False, "error": st.last_error}
                log.warning("threat feed %s failed: %s", name, exc)
            db.commit()
        matched = match_all(db)
        return {"feeds": out, "new_matches": matched}
    finally:
        if own and http is not None:
            http.close()
        _sync_lock.release()


def import_file(db: Session, path: str) -> int:
    """Load a feed file by hand, for a network with no internet: the KEV JSON, one OSV record, a list of
    them, or an OSV export zip (its malware entries only)."""
    if zipfile.is_zipfile(path):
        n = 0
        with zipfile.ZipFile(path) as z:
            batch: list[dict] = []
            for info in z.infolist():
                if info.filename.startswith("MAL-") and info.file_size < 5_000_000:
                    batch.append(json.loads(z.read(info)))
                    if len(batch) >= 500:
                        n, batch = n + store_osv(db, batch), []
            n += store_osv(db, batch)
        return n
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if isinstance(doc, dict) and "vulnerabilities" in doc:
        return store_kev(db, doc)
    return store_osv(db, doc if isinstance(doc, list) else [doc])


# ---------------------------------------------------------------- matching
# Words too common to identify a product on their own ("server" is in half the catalog).
GENERIC = {"server", "servers", "software", "client", "cloud", "platform", "enterprise", "manager", "management",
           "gateway", "service", "services", "system", "systems", "suite", "core", "web", "app", "application",
           "network", "security", "multiple", "products", "product", "the", "and", "for", "of", "console", "api",
           "database", "firewall", "center", "edition", "community", "plugin", "agent", "data", "desktop", "mobile"}


def _words(s: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", str(s).lower())


def _contains(hay: list[str], needle: list[str]) -> bool:
    """needle appears in hay as consecutive whole words: 'sap' is not in 'sapling'."""
    n = len(needle)
    return bool(n) and any(hay[i:i + n] == needle for i in range(len(hay) - n + 1))


def is_generic(product: str) -> bool:
    return all(x in GENERIC or (len(x) < 3 and not re.search(r"\d", x)) for x in _words(product))


def product_error(product: str, vendor: str = "") -> str | None:
    if is_generic(product) and not _words(vendor):
        return f"{product!r} is too general to match on its own; add the vendor, or the product's full name"
    return None


def product_hit(item: StackItem, threat: Threat) -> str | None:
    """'product' when the source names this product (it does not say which versions, so neither do we),
    'possible' for weaker evidence, None for no match."""
    want, vendor = _words(item.product), _words(item.vendor)
    if not want:
        return None
    generic = is_generic(item.product)  # "Core": only as the exact product name of the right vendor
    best = None
    for p in threat.products or []:
        have, by = _words(p.get("product", "")), _words(p.get("vendor", ""))
        vendor_ok = bool(vendor) and (_contains(by, vendor) or _contains(have, vendor))
        if vendor_ok and (have == want if generic else _contains(have, want)):
            return "product"
        if generic:
            continue
        if not vendor and _contains(have, want):
            best = "possible"  # the product name alone is weaker evidence ("Workspace", "Portal")
        elif (vendor_ok or not vendor) and _contains(by + have, want):
            best = "possible"  # listed as "Drupal", reported as vendor Drupal, product Core
        elif vendor_ok and have == ["multiple", "products"]:
            best = "possible"
    if best is None and not generic and threat.source == "news" and _contains(_words(threat.title), want):
        best = "possible"
    return best


def seen_in_catalog(db: Session, item: StackItem) -> bool:
    """Has any stored report ever named this product? If not, the spelling may differ from the catalog's."""
    return any(product_hit(item, t) for t in db.execute(select(Threat).where(Threat.source != "osv")).scalars())


def _assets(db: Session, tenant_id: str) -> list[Asset]:
    since = utcnow() - timedelta(days=30)
    return list(db.execute(select(Asset).where(Asset.tenant_id == tenant_id, Asset.kind == "mcp_server",
                                               Asset.last_seen >= since)).scalars())


def _package_hits(db: Session, item: StackItem,
                  assets: list[Asset]) -> list[tuple[ThreatPackage, str, str, Asset | None]]:
    """(record, version, confidence, connected server) for one watched package."""
    from .advisories import in_ranges
    running = [a for a in assets if item.server_name and a.name.lower() == item.server_name.lower()]
    versions: list[tuple[str, Asset | None]] = [(a.version, a) for a in running] or [(item.version, None)]
    out = []
    rows = db.execute(select(ThreatPackage).where(ThreatPackage.name == norm_package(item.ecosystem, item.package),
                                                  ThreatPackage.ecosystem == item.ecosystem)).scalars().all()
    for r in rows:
        for v, asset in versions:
            if (r.malicious and every_version(r.ranges or [])) or (v and in_ranges(v, r.ranges or [],
                                                                                    r.versions or [])):
                out.append((r, v, "confirmed", asset))
            elif not v:
                out.append((r, v, "possible", asset))  # no version on file: say so instead of guessing
    return out


def match_all(db: Session) -> int:
    n = 0
    for tid in db.execute(select(Tenant.id)).scalars().all():
        try:
            n += len(match_tenant(db, db.get(Tenant, tid)))
        except Exception:  # one tenant's odd data must not hide an attack from the others
            db.rollback()
            log.exception("threat matching failed for %s", tid)
    return n


def match_tenant(db: Session, tenant: Tenant) -> list[ThreatMatch]:
    """Find new matches, respond, alert. Returns only what was not known before."""
    with _match_lock:
        return _match_tenant(db, tenant)


def _match_tenant(db: Session, tenant: Tenant) -> list[ThreatMatch]:
    known = {(m.threat_key, m.subject) for m in db.execute(
        select(ThreatMatch).where(ThreatMatch.tenant_id == tenant.id)).scalars()}
    items = db.execute(select(StackItem).where(StackItem.tenant_id == tenant.id)).scalars().all()
    if not items:
        return []
    assets = _assets(db, tenant.id)
    recent = db.execute(select(Threat).where(Threat.published_at >= utcnow() - timedelta(days=MATCH_DAYS),
                                             Threat.source != "osv", Threat.listed.is_(True))
                        .order_by(Threat.published_at.desc())).scalars().all()
    new: list[ThreatMatch] = []
    for item in items:
        fresh: list[tuple[ThreatMatch, Threat]] = []

        def add(threat: Threat, subject: str, confidence: str, asset: Asset | None = None):
            if (threat.key, subject) in known:
                return
            known.add((threat.key, subject))
            # Weak evidence never pages as loudly as a real hit.
            sev = "medium" if confidence == "possible" else threat.severity
            m = ThreatMatch(tenant_id=tenant.id, threat_key=threat.key, stack_id=item.id, subject=subject,
                            confidence=confidence, severity=sev, response={})
            db.add(m)
            db.commit()
            m.response = respond(db, tenant, threat, asset) if confidence == "confirmed" and asset else {}
            db.commit()
            fresh.append((m, threat))

        if item.package:
            for r, v, conf, asset in _package_hits(db, item, assets):
                t = db.get(Threat, r.threat_key)
                if t is not None:
                    add(t, f"{item.package} {v}".strip(), conf, asset)
        if item.product:
            subject = f"{item.vendor} {item.product}".strip()
            for t in recent:
                conf = product_hit(item, t)
                if conf:
                    add(t, subject, conf)
        _announce(db, tenant, item, fresh)
        new += [m for m, _ in fresh]
    return new


SURE = {"confirmed": "The version you run is affected.",
        "product": "You run this product; the report does not list versions, so check yours.",
        "possible": "This is a name match only: check whether it applies to you."}


def match_todo(t: Threat) -> str:
    """The advice once it has hit something the customer runs, which is not the advice for avoiding it."""
    if "malicious_package" in (t.techniques or []):
        return ("Stop using that release, treat every computer that ran it as compromised, and change the secrets it "
                "could reach.")
    if "exploited_vulnerability" in (t.techniques or []):
        return "Install the vendor's fix, then look for signs of a break-in from before the fix."
    return TECHNIQUES[t.techniques[0]].todo if t.techniques and t.techniques[0] in TECHNIQUES else "Read the report."


def _announce(db: Session, tenant: Tenant, item: StackItem, fresh: list[tuple[ThreatMatch, Threat]]) -> None:
    """One alert per new match; many at once (a product just added) become one digest."""
    from .engine import record
    if not fresh:
        return
    who = f" Owner: {item.owner}." if item.owner else ""
    groups = [fresh] if len(fresh) > DIGEST_OVER else [[f] for f in fresh]
    for g in groups:
        m, t = g[0]
        if len(g) > 1:
            worst = max((x.severity for x, _ in g), key=lambda s: ("low", "medium", "high", "critical").index(s))
            msg = (f"{len(g)} reported attacks or flaws touch {m.subject}. Newest: {t.title} ({t.key}). "
                   f"Go through them in Threat Watch.{who}")
        else:
            worst = m.severity
            due = f" Fix deadline for US agencies: {t.due_date}." if t.due_date else ""
            msg = (f"{m.subject}: {t.title} ({t.key}). {SURE[m.confidence]}{due} {_did(m.response)}"
                   f"What to do: {match_todo(t)}{who} {t.url}")
        # Slack reads <...> as markup, so a feed title must not be able to write a link of its own.
        msg = msg.replace("<", "‹").replace(">", "›")
        uri = f"threat://{t.key}/{item.id}"
        record(db, tenant, None, None, action="threat_match", uri=uri, decision="flag", reasons=["threat_match"],
               res=None, confidence=1.0, severity=worst, source="threat_watch",
               detail={"message": msg, "threats": [x.threat_key for x, _ in g][:100], "subject": m.subject,
                       "responses": [x.response for x, _ in g if x.response][:20]})


def _did(resp: dict) -> str:
    out = ""
    if resp.get("shield"):
        out += ("ScopeGuard is blocking calls to this server version. " if resp.get("shield_state") == "active" else
                "A shield is ready in shadow mode; activate it to block this server version. ")
    if resp.get("quarantined"):
        out += f"{len(resp['quarantined'])} agent(s) using it were quarantined. "
    return out


# ---------------------------------------------------------------- the response
def respond(db: Session, tenant: Tenant, threat: Threat, asset: Asset) -> dict:
    """A confirmed hit on an MCP server that is connected right now.

    alert    tell people, change nothing
    shield   also prepare a virtual patch for exactly this server version, in shadow (blocks nothing)
    contain  switch the shield on for 7 days; if the package is malware, quarantine the agents using it
    The patch names the running version, so upgrading the server ends its effect without any clean-up.
    """
    from . import vpatch
    from .advisories import _version
    from .engine import record_admin
    mode = tenant.threat_response or "shield"
    if mode == "alert":
        return {}
    malware = "malicious_package" in (threat.techniques or [])
    out: dict = {}
    if _version(asset.version) is not None:
        match = vpatch.validate({"server": asset.name, "server_versions": f"=={asset.version.lstrip('vV')}",
                                 "tool": "*"}, "deny")
        p = db.execute(select(VirtualPatch).where(VirtualPatch.tenant_id == tenant.id,
                                                  VirtualPatch.advisory_id == threat.key,
                                                  VirtualPatch.state != "retired")).scalars().first()
        if p is None:
            p = VirtualPatch(tenant_id=tenant.id, name=f"Threat Watch shield {threat.key}", description=threat.title,
                             advisory_id=threat.key, source="advisory", match=match, effect="deny",
                             created_by="threat-watch")
            db.add(p)
            db.commit()
            state = "active" if mode == "contain" else "shadow"
            vpatch.set_state(db, p, state, 7 if state == "active" else vpatch.MAX_TTL_DAYS, force=True)
            record_admin(db, tenant, "threat-watch", "patch/create", vpatch.patch_out(p))
        out.update(shield=p.id, shield_state=p.state)
    if mode == "contain" and malware:
        hit = []
        for ag in db.execute(select(Agent).where(Agent.tenant_id == tenant.id, Agent.status == "active")).scalars():
            s = vpatch.server_of(db, ag)
            if s and s["name"].lower() == asset.name.lower() and s["version"] == asset.version:
                hit.append(ag)
        for ag in hit:
            ag.status = "quarantined"
            db.commit()
            record_admin(db, tenant, "threat-watch", "agent/quarantine",
                         {"reason": f"{asset.name} {asset.version} is reported malware ({threat.key})"},
                         agent_id=ag.id)
        out["quarantined"] = [a.id for a in hit]
    return out


# ---------------------------------------------------------------- views
def threat_out(t: Threat) -> dict:
    from .audit import iso
    techs = [TECHNIQUES[k] for k in t.techniques or [] if k in TECHNIQUES]
    main = techs[0] if techs else TECHNIQUES["undisclosed"]
    return {"key": t.key, "source": t.source, "publisher": t.publisher, "title": t.title, "summary": t.summary,
            "url": t.url, "published_at": iso(t.published_at), "severity": t.severity,
            "techniques": [{"id": k, "name": TECHNIQUES[k].name} for k in t.techniques or [] if k in TECHNIQUES],
            "verdict": verdict_of(t.techniques, t.verdict), "scopeguard": t.answer or main.answer, "todo": main.todo,
            "packs": list(main.packs), "cves": t.cves or [], "products": t.products or [], "ransomware": t.ransomware,
            "due_date": t.due_date,
            "sorted_by": {"news": "headline", "curated": "person"}.get(t.source, "source data")}


def match_out(m: ThreatMatch, t: Threat | None) -> dict:
    from .audit import iso
    return {"id": m.id, "subject": m.subject, "confidence": m.confidence, "severity": m.severity, "status": m.status,
            "response": m.response or {}, "created_at": iso(m.created_at), "decided_by": m.decided_by,
            "reason": m.reason, "sure": SURE.get(m.confidence, ""), "todo": match_todo(t) if t else "",
            "threat": threat_out(t) if t else {"key": m.threat_key}}


def list_threats(db: Session, days: int = 30, verdict: str | None = None, source: str | None = None,
                 limit: int = 100) -> list[dict]:
    q = select(Threat).where(Threat.listed.is_(True), Threat.published_at >= utcnow() - timedelta(days=days))
    if source:
        q = q.where(Threat.source == source)
    rows = [threat_out(t) for t in db.execute(q.order_by(Threat.published_at.desc(), Threat.key)).scalars()]
    return [r for r in rows if verdict is None or r["verdict"] == verdict][:limit]


def list_matches(db: Session, tenant: Tenant, status: str | None = None) -> list[dict]:
    q = select(ThreatMatch).where(ThreatMatch.tenant_id == tenant.id)
    if status:
        q = q.where(ThreatMatch.status == status)
    rows = db.execute(q.order_by(ThreatMatch.created_at.desc())).scalars().all()
    return [match_out(m, db.get(Threat, m.threat_key)) for m in rows]


def feed_health(db: Session) -> list[dict]:
    from .audit import iso
    minutes = float(os.environ.get("SCOPEGUARD_THREAT_MINUTES", "60"))
    stale_after = timedelta(minutes=max(minutes * 3, 180))
    out = []
    for s in db.execute(select(FeedState).order_by(FeedState.name)).scalars():
        ok = s.last_ok is not None and utcnow() - s.last_ok < stale_after
        out.append({"name": s.name, "status": "ok" if ok and not s.last_error else "failing" if s.last_error else
                    "stale", "last_ok": iso(s.last_ok) if s.last_ok else None,
                    "last_try": iso(s.last_try) if s.last_try else None, "error": s.last_error})
    return out


def overview(db: Session, tenant: Tenant, days: int = 30) -> dict:
    from .packs import pack_list
    rows = list_threats(db, days, limit=100_000)
    blocked = db.query(ThreatPackage.name).filter(ThreatPackage.malicious.is_(True)).distinct().count()
    return {"days": days, "threats": len(rows),
            "by_verdict": {v: sum(r["verdict"] == v for r in rows) for v in VERDICTS},
            "open_matches": len(list_matches(db, tenant, "open")), "malicious_packages_known": blocked,
            "feeds_enabled": enabled_feeds(), "feeds": feed_health(db),
            "watching": db.query(StackItem).filter(StackItem.tenant_id == tenant.id).count(),
            "threat_response": tenant.threat_response or "shield", "packs": pack_list(db, tenant)}


def brief(db: Session, tenant: Tenant, days: int = 7) -> str:
    """A one-page brief in Markdown: for the customer's CISO, or to send to a prospect."""
    def esc(s) -> str:
        return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", str(s))
    o = overview(db, tenant, days)
    v = o["by_verdict"]
    lines = [f"# Threat brief: {esc(tenant.name)}", "",
             f"{utcnow():%d %B %Y}, covering the last {days} days.", "", "## What touches you", ""]
    ms = list_matches(db, tenant, "open")
    if ms:
        by: dict[str, list[dict]] = {}
        for m in sorted(ms, key=lambda x: x["threat"].get("published_at", ""), reverse=True):
            by.setdefault(m["subject"], []).append(m)
        for subject, group in list(by.items())[:30]:
            m, n = group[0], len(group)
            head = f"{n} reports, newest: " if n > 1 else ""
            lines.append(f"- **{esc(subject)}**: {head}{esc(m['threat'].get('title', m['threat']['key']))}. "
                         f"{esc(m['sure'])} {esc(m['todo'])}")
        if len(by) > 30:
            lines.append(f"- and {len(by) - 30} more products")
    elif not o["watching"]:
        lines.append("Nothing can be matched yet: no products are listed. Add them under `POST /v1/stack`.")
    else:
        lines.append(f"No open matches for the {o['watching']} products and packages you listed.")
    failing = [f["name"] for f in o["feeds"] if f["status"] != "ok"]
    if failing or not o["feeds"]:
        lines += ["", f"**Incomplete:** these feeds did not load: {', '.join(map(esc, failing)) or 'all of them'}."]
    lines += ["", "## Reported worldwide", "",
              f"{o['threats']} reports. ScopeGuard blocks {v['blocks']}, limits the damage of {v['limits']}, gives "
              f"early warning on {v['watches']}, and does not cover {v['outside']}. For {v['unknown']} the method "
              "is not stated, so no claim is made.", "", "| Date | Attack | ScopeGuard | What to do |", "|---|---|---|---|"]
    rows = list_threats(db, days, limit=100_000)
    order = {"curated": 0, "kev": 1, "osv": 2, "news": 3}
    for t in sorted(rows, key=lambda r: order[r["source"]])[:25]:
        url = t["url"].replace("(", "%28").replace(")", "%29")
        name = f"[{esc(t['title'])}]({url})" if url else esc(t["title"])
        lines.append(f"| {t['published_at'][:10]} | {name} | {t['verdict']} | {esc(t['todo'])} |")
    return "\n".join(lines) + "\n"
