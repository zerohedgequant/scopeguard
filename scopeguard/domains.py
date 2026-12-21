"""Domain check: can a stranger send email as you, and is your website's lock in order?

Everything here is what any visitor sees: public DNS records, the website's
certificate, and the headers of its home page. Nothing is probed or attacked,
so it is safe to run against a live site.

Think of email as paper post. Anyone can write "Acme Finance" on the back of an
envelope. SPF is the published list of post offices you use. DKIM is your wax
seal. DMARC is the instruction to the receiver: "no list, no seal: throw it away".
Without DMARC at quarantine or reject, the list and the seal are only advice.
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urljoin, urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from .company import CheckError, Found, store
from .db import ScanRun, Tenant, utcnow

DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
RECHECK = timedelta(hours=20)
TIMEOUT = 8


class LookupFailed(Exception):
    """DNS did not answer. This is not the same as 'the record does not exist'."""


def clean_domain(s: str) -> str:
    d = s.strip().lower().rstrip(".")
    d = re.sub(r"^https?://", "", d).split("/")[0].split("@")[-1].removeprefix("www.")
    try:
        d = d.encode("idna").decode()
    except UnicodeError:
        raise CheckError(f"{s[:100]!r} is not a domain name") from None
    if not DOMAIN.match(d):
        raise CheckError(f"{s[:100]!r} is not a domain name")
    return d


def lookup(name: str, kind: str, must_exist: bool = False) -> list[str]:
    """Records of one kind, or [] when there are none. Raises LookupFailed when DNS did not answer, and
    CheckError when the name itself does not exist and must_exist is set."""
    import dns.exception
    import dns.resolver
    r = dns.resolver.Resolver()
    r.lifetime = TIMEOUT
    try:
        ans = r.resolve(name, kind)
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        if must_exist:
            raise CheckError(f"{name} does not exist. Check the spelling, or whether the domain has run out") from None
        return []
    except (dns.exception.DNSException, OSError) as exc:
        raise LookupFailed(f"{kind} {name}: {type(exc).__name__}") from None
    if kind == "TXT":  # one record may be split into several strings that belong together
        return [b"".join(x.strings).decode("utf-8", "replace") for x in ans]
    return [x.to_text() for x in ans]


# ---------------------------------------------------------------- email
def spf_records(name: str) -> list[str]:
    return [t for t in lookup(name, "TXT") if re.match(r"(?i)^v=spf1(\s|$)", t)]


def count_spf_lookups(record: str) -> int:
    """Receivers stop after 10 DNS lookups and then ignore the whole record (RFC 7208 section 4.6.4).
    A service that is included twice counts twice. Counting stops at 20: more makes no difference."""
    n = 0

    def walk(rec: str, above: tuple[str, ...]) -> None:
        nonlocal n
        for term in rec.split()[1:]:
            t = term.lstrip("+-~?").lower()
            if n >= 20:
                return
            m = re.match(r"^(?:include:|redirect=)(.+)$", t)
            if m:
                n += 1
                if m[1] not in above and "%" not in m[1]:
                    for r in spf_records(m[1])[:1]:
                        walk(r, above + (m[1],))
            elif re.match(r"^(a|mx|ptr)([:/]|$)|^exists:", t):
                n += 1
    walk(record, ())
    return n


def tags(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        k, eq, v = part.partition("=")
        if eq:
            out.setdefault(k.strip().lower(), v.strip())
    return out


def find_dmarc(domain: str) -> tuple[str, dict[str, str]] | None:
    """The record of the domain itself, else of the nearest parent (which then applies its sp= policy)."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        recs = [t for t in lookup(f"_dmarc.{name}", "TXT") if re.match(r"(?i)^v=DMARC1\s*(;|$)", t)]
        if len(recs) == 1:
            return name, tags(recs[0])
        if len(recs) > 1:
            return name, {}  # receivers ignore the policy when there are two records
    return None


def check_email(domain: str) -> tuple[list[Found], dict]:
    out: list[Found] = []
    mx = [m for m in lookup(domain, "MX") if m.split()[-1] != "."]
    spf = spf_records(domain)
    facts = {"receives_email": bool(mx), "spf": spf[0][:300] if spf else None}

    def add(key, title, sev, why, fix, **ev):
        out.append(Found(f"mail:{key}", title, domain, sev, why, fix, ev))

    if not spf:
        fix = ("Publish a TXT record that lists the services you send mail through, ending in -all."
               if mx else 'This domain receives no mail. If it sends none either, publish the TXT record "v=spf1 -all".')
        add("spf-missing", "No list of who may send your email (SPF)", "medium",
            "Receivers cannot tell your mail servers from a stranger's.", fix)
    elif len(spf) > 1:
        add("spf-double", "Two SPF records, so receivers ignore both", "medium",
            "The standard allows exactly one. With two, the check fails for everyone.", "Merge them into one record.",
            records=spf[:5])
    else:
        last = [t.lower() for t in spf[0].split() if re.match(r"(?i)^[+?~-]?all$", t)]
        if last and last[0] in ("+all", "all"):
            add("spf-open", "SPF allows the whole internet to send as you", "high",
                f'The record ends in "{last[0]}", which approves every server.', 'End the record with "-all" instead.',
                record=spf[0][:500])
        elif last and last[0] == "?all" or not last and "redirect=" not in spf[0].lower():
            add("spf-neutral", "SPF does not say what to do with strangers", "medium",
                "Mail from servers that are not on your list gets no bad mark.", 'End the record with "-all" or "~all".',
                record=spf[0][:500])
        n = count_spf_lookups(spf[0])
        facts["spf_lookups"] = n
        if n > 10:
            add("spf-lookups", f"SPF needs {'20 or more' if n >= 20 else n} lookups; receivers stop at 10", "medium",
                "Past ten, the check fails, so your real mail can land in spam and fakes are not caught.",
                "Remove services you no longer use from the record.", record=spf[0][:500])

    dm = find_dmarc(domain)
    if dm is None:
        facts["dmarc"] = None
        add("dmarc-missing", "Anyone can send email that looks like yours", "high",
            "There is no DMARC record, so a fake invoice or a fake 'from the CEO' mail with your exact address is "
            "usually delivered.",
            f'Publish a TXT record at _dmarc.{domain}: "v=DMARC1; p=none; rua=mailto:<your mailbox>". Read the reports '
            "for two to four weeks, fix your real senders, then change p to quarantine and later reject.")
        return out, facts
    at, t = dm
    p = (t.get("p") or "").lower()
    policy = (t.get("sp", "") if at != domain else "").lower() or p
    facts["dmarc"] = {"at": at, "policy": policy or None, "reports": "rua" in t}
    if policy not in ("quarantine", "reject"):
        broken = policy != "none"
        add("dmarc-weak", "DMARC is broken, so it is ignored" if broken else "Fake email in your name is only watched, "
            "not stopped", "high" if broken else "medium",
            "Receivers find no valid policy." if broken else
            "The policy is p=none: receivers report fakes but still deliver them.",
            "Publish one record with a valid p= value." if broken else
            "Once the reports show that all your real senders pass, change p to quarantine, then reject.", found_at=at)
    elif t.get("pct", "100").isdigit() and int(t.get("pct", "100")) < 100:
        add("dmarc-part", f"DMARC covers only {t['pct']}% of fake email", "low",
            "The rest is delivered as if there were no rule.", "Remove the pct part of the record.", found_at=at)
    if "rua" not in t and policy:
        add("dmarc-noreports", "Nobody receives the DMARC reports", "low",
            "You would not see that someone is imitating you, or that a real sender is failing.",
            "Add rua=mailto:<your mailbox> to the record.", found_at=at)
    return out, facts


# ---------------------------------------------------------------- website
def public_addresses(host: str) -> list[str]:
    """Only addresses on the public internet. Otherwise 'check my domain' could be used to poke at
    machines inside the network ScopeGuard runs in."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        if exc.errno in (getattr(socket, "EAI_NONAME", None), getattr(socket, "EAI_NODATA", None)):
            return []
        raise LookupFailed(f"address of {host}: {exc}") from None
    ips = list(dict.fromkeys(i[4][0] for i in infos))
    bad = [ip for ip in ips if not ipaddress.ip_address(ip.split("%")[0]).is_global]
    if bad:
        raise CheckError(f"{host} points to {bad[0]}, which is not on the public internet, so it was not contacted")
    return ips


def tls_get(host: str, ip: str, port: int = 443, cafile: str | None = None, path: str = "/") -> dict:
    """One HTTPS request. Connects to the address that was already vetted, so a DNS answer that
    changes in between cannot redirect it."""
    ctx = ssl.create_default_context(cafile=cafile)
    out: dict = {"trusted": True}
    try:
        return {**out, **_exchange(ctx, host, ip, port, path)}
    except ssl.SSLCertVerificationError as exc:
        out.update(trusted=False, problem=exc.verify_message or "not trusted")
        # Nothing secret is sent, so it is safe to look at the page behind a certificate we do not trust.
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        return {**out, **_exchange(ctx, host, ip, port, path)}


def _exchange(ctx: ssl.SSLContext, host: str, ip: str, port: int, path: str) -> dict:
    with socket.create_connection((ip, port), timeout=TIMEOUT) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
        cert = s.getpeercert() or {}
        out: dict = {"tls": s.version()}
        if cert.get("notAfter"):
            out["expires"] = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]),
                                                    timezone.utc).replace(tzinfo=None)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: website-check\r\nAccept: text/html\r\n"
                  "Connection: close\r\n\r\n".encode())
        try:
            r = http.client.HTTPResponse(s)
            r.begin()
            out.update(status=r.status, headers={k.lower(): v for k, v in r.getheaders()})
            r.close()
        except (http.client.HTTPException, OSError) as exc:
            out["http_error"] = f"{type(exc).__name__}"
        return out


def http_redirects(host: str, ip: str) -> bool | None:
    """Does plain http:// send visitors on to https://? None when port 80 is closed, which is fine."""
    try:
        with socket.create_connection((ip, 80), timeout=TIMEOUT) as raw:
            raw.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: website-check\r\nConnection: close\r\n\r\n".encode())
            r = http.client.HTTPResponse(raw)
            r.begin()
            return r.status in (301, 302, 303, 307, 308) and (r.getheader("Location") or "").lower().startswith("https://")
    except (OSError, http.client.HTTPException):
        return None


def check_web(domain: str) -> tuple[list[Found], dict]:
    out: list[Found] = []
    host = domain
    ips = public_addresses(host)
    if not ips:
        host = f"www.{domain}"
        ips = public_addresses(host)
    if not ips:
        return out, {"website": None}
    ip = ips[0]

    def add(key, title, sev, why, fix, **ev):
        out.append(Found(f"web:{key}", title, host, sev, why, fix, ev))

    try:
        r = tls_get(host, ip)
    except (OSError, ssl.SSLError) as exc:
        if http_redirects(host, ip) is None:
            return out, {"website": host, "answers": False}  # no website here, for example a mail-only domain
        add("no-https", "The website has no working encryption", "high",
            "Anything visitors type, passwords included, can be read on the way.",
            "Set up HTTPS. Let's Encrypt certificates are free.", error=type(exc).__name__)
        return out, {"website": host, "answers": True}
    facts = {"website": host, "answers": True, "tls": r.get("tls")}
    if not r["trusted"]:
        add("cert-bad", "Browsers do not trust the website's certificate", "high",
            f"Visitors see a warning page ({r['problem']}). People who learn to click past it will also click past "
            "a real attack.", "Install a valid certificate and switch on automatic renewal.", problem=r["problem"])
    elif r.get("expires"):
        days = (r["expires"] - utcnow()).days
        facts["certificate_days_left"] = days
        if days < 14:  # automatic renewal normally happens about 30 days before the end
            add("cert-soon", f"The certificate runs out in {days} days", "high" if days < 7 else "medium",
                "When it does, every visitor gets a warning page.", "Renew it now and switch on automatic renewal.")
    if http_redirects(host, ip) is False:
        add("no-redirect", "The unencrypted address does not send visitors to the encrypted one", "medium",
            "Someone who types the address without https:// stays on a connection that others can read.",
            "Redirect every http:// address to https://.")
    # Judge the page visitors end up on, not a redirect on the way there.
    path = "/"
    for _ in range(4):
        loc = (r.get("headers") or {}).get("location", "")
        if r.get("status") not in (301, 302, 303, 307, 308) or not loc:
            break
        to = urlsplit(urljoin(f"https://{host}{path}", loc))
        nxt = (to.hostname or "").rstrip(".")
        if to.scheme != "https" or not nxt or to.port not in (None, 443):
            break
        if nxt != domain and not nxt.endswith("." + domain):
            return out, {**facts, "redirects_to": nxt}
        path = quote(to.path or "/", safe="/%:@!$&'()*+,;=~-._") + (f"?{quote(to.query, safe='/%:@!$&()*+,;=~-._?')}" if to.query else "")
        if nxt != host:
            ips = public_addresses(nxt)
            if not ips:
                break
            ip = ips[0]
        try:
            r = tls_get(nxt, ip, path=path)
        except (OSError, ssl.SSLError):
            break
        host = facts["website"] = nxt
    h = r.get("headers")
    if h is None or not 200 <= r.get("status", 0) < 300:
        return out, facts  # an error page or a login redirect says little about the site
    if "strict-transport-security" not in h:
        add("hsts", "Browsers are not told to always use encryption", "low",
            "On hostile wifi, a first visit can be switched to an unencrypted copy of your site.",
            "Send the header Strict-Transport-Security: max-age=31536000.")
    csp = h.get("content-security-policy", "")
    if "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
        add("framing", "Other websites can show yours inside a frame", "low",
            "An attacker can lay invisible buttons over your page and make people click them.",
            "Send the header Content-Security-Policy: frame-ancestors 'self'.")
    return out, facts


# ---------------------------------------------------------------- running it
def check(db: Session, tenant: Tenant, domain: str) -> dict:
    found, facts, notes, unsure = [], {}, [], []
    try:
        lookup(domain, "SOA", must_exist=True)
    except (LookupFailed, CheckError) as exc:
        return store(db, tenant, "domains", f"domain:{domain}", [], {}, [f"Not checked: {exc}."], ("mail:", "web:"), ok=False)
    for prefix, fn in (("mail:", check_email), ("web:", check_web)):
        try:
            f, x = fn(domain)
            found += f
            facts.update(x)
        except (LookupFailed, CheckError) as exc:
            unsure.append(prefix)
            notes.append(f"{'Email' if prefix == 'mail:' else 'Website'} not checked: {exc}")
    if "mail:" not in unsure:
        notes.append("DKIM signing cannot be checked from outside; the DMARC reports show whether it works.")
    return store(db, tenant, "domains", f"domain:{domain}", found, facts, notes, tuple(unsure), ok=not unsure)


def recheck_due(db: Session) -> int:
    """Certificates run out and records get edited, so every domain is looked at again once a day."""
    n = 0
    for run in db.execute(select(ScanRun).where(ScanRun.area == "domains",
                                                ScanRun.last_try < utcnow() - RECHECK)).scalars().all():
        t = db.get(Tenant, run.tenant_id)
        if t is not None:
            check(db, t, run.scan.partition(":")[2])
            n += 1
    return n
