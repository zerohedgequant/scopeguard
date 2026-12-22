"""Find break-in attempts in sign-in logs and web server logs.

You send a log; ScopeGuard reads it, keeps the conclusions and throws the log
away. The question is never "was there a failed login?" (there always is) but
"does the pattern look like a person or like a machine, and did it get in?".

  password guessing   one account, many wrong passwords in a few minutes
  password spraying   one address, one or two tries on many accounts, so no account locks
  MFA fatigue         the attacker has the password and keeps sending the phone prompt until
                      someone taps "yes" to make it stop
  got in              any of the above, followed by a success from the same address

Example: 40 wrong passwords for ravi@ from 203.0.113.9 within 5 minutes, then a
correct one from the same address. Forty is a machine, and the last line means it won.
"""
from __future__ import annotations

import csv
import io
import json
import re
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import ip_address
from urllib.parse import unquote_plus

from sqlalchemy.orm import Session

from .company import CheckError, Found, store
from .db import Tenant, utcnow
from .people import norm
from .threatwatch import clean, parse_time

MAX_EVENTS = 500_000
GUESS_TRIES, GUESS_WINDOW = 10, timedelta(minutes=10)
SPRAY_USERS, SPRAY_WINDOW = 8, timedelta(minutes=60)
MFA_TRIES, MFA_WINDOW = 5, timedelta(minutes=30)
AFTER = timedelta(minutes=60)  # a success this soon after an attack belongs to it
OFFICE_USERS = 5  # an address where this many people sign in normally is an office or a VPN exit
TRAVEL_WINDOW = timedelta(hours=2)
WEB_LOGIN_TRIES, WEB_LOGIN_WINDOW = 30, timedelta(minutes=10)

# Entra ID error codes. Many "failures" are normal steps (50074 asks for the second factor, 50140 asks
# "stay signed in?"), so only codes that mean a wrong password or a refused prompt count.
ENTRA_BAD_PASSWORD = {"50126", "50053", "50034", "50056", "50064"}
ENTRA_MFA_REFUSED = {"500121"}
OLD_PROTOCOLS = {"imap4", "pop3", "authenticated smtp", "other clients", "exchange activesync", "mapi", "mapi over http",
                 "exchange web services", "exchange online powershell", "autodiscover", "offline address book",
                 "outlook anywhere (rpc over http)", "imap", "pop", "smtp"}


@dataclass(slots=True)
class SignIn:
    at: datetime
    user: str
    ip: str
    result: str  # ok | bad_password | mfa_refused | other | warning:<what the provider said>
    country: str = ""
    client: str = ""


def _text(raw: bytes) -> str:
    try:
        return raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig", "replace")
    except UnicodeDecodeError:
        raise CheckError("the file is not text") from None


# ---------------------------------------------------------------- reading sign-in logs
SSH_HEAD = re.compile(r"^(?:([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)|(\d{4}-\d\d-\d\dT[0-9:.]{8,18}(?:Z|[+-]\d\d:?\d\d)?)) "
                      r"\S{1,255} sshd(?:-session)?\[\d+\]: ")
# The user name is chosen by the attacker and may itself contain " from 1.2.3.4". The address sshd wrote
# is always the last one on the line, so match greedily and pin the end.
SSH_EVENT = re.compile(r"(Failed|Accepted) (\S{1,60}) for (invalid user )?(.{0,300}) from (\S{3,45}) port \d+(?: ssh2.{0,200})?\]?$")
SSH_REPEAT = re.compile(r"^message repeated (\d{1,6}) times: \[ ")


def parse_ssh(text: str) -> tuple[list[SignIn], int]:
    out, skipped, now = [], 0, utcnow()
    for line in text.splitlines():
        h = SSH_HEAD.match(line)
        if not h:
            continue  # other programs write to the same file
        rest, times = line[h.end():h.end() + 1000], 1
        r = SSH_REPEAT.match(rest)
        if r:
            times, rest = min(int(r[1]), 1000), rest[r.end():]
        m = SSH_EVENT.search(rest)
        if not m or not _ip(m[5]):
            continue
        if h[1]:  # classic syslog has no year
            try:
                at = datetime.strptime(f"{now.year} {h[1]}", "%Y %b %d %H:%M:%S")
            except ValueError:
                skipped += 1
                continue
            if at > now + timedelta(days=1):
                at = at.replace(year=now.year - 1)
        else:
            at = parse_time(h[2])
            if at is None:
                skipped += 1
                continue
        e = SignIn(at, clean(m[4], 100) or "(empty)", m[5], "ok" if m[1] == "Accepted" else "bad_password", "",
                   f"ssh {m[2]}")
        out += [e] * times
        if len(out) > MAX_EVENTS:
            raise CheckError(f"more than {MAX_EVENTS} sign-ins in one file; split it")
    return out, skipped


def _ip(s: str) -> str | None:
    try:
        return str(ip_address(s.strip().split("%")[0]))
    except ValueError:
        return None


def _result(r: dict) -> str:
    code = r.get("errorcode")
    if code is None:
        code = r.get("signinerrorcode")
    code = str(code).strip() if code is not None else ""
    if code in ENTRA_BAD_PASSWORD:
        return "bad_password"
    if code in ENTRA_MFA_REFUSED:
        return "mfa_refused"
    word = str(next((r[k] for k in ("result", "status", "outcome", "success") if r.get(k) not in (None, "")), "")).strip().lower()
    if word in ("success", "ok", "true", "succeeded", "allow", "allowed", "accepted", "pass") or code == "0":
        return "ok"
    if code and code != "None":
        return "other"  # some other Entra code: a normal step or a policy decision
    if word in ("failure", "failed", "fail", "false", "denied", "error", "bad_password", "invalid"):
        return "bad_password"
    return "mfa_refused" if word == "mfa_refused" else "other"


def _row(r: dict) -> SignIn | None:
    r = {norm(k): v for k, v in r.items() if k is not None}
    loc = r.get("location")
    if isinstance(r.get("status"), dict):  # Graph: {"errorCode": 50126, "failureReason": ...}
        r["errorcode"] = r["status"].get("errorCode")
        r["status"] = None
    country = str(r.get("country") or r.get("countryorregion") or "")
    if isinstance(loc, dict):
        country = str(loc.get("countryOrRegion") or "")
    elif loc and not country:
        country = str(loc).rsplit(",", 1)[-1]  # portal CSV: "Mumbai, Maharashtra, IN"
    when = next((r[k] for k in ("createddatetime", "dateutc", "time", "timestamp", "date", "datetime") if r.get(k)), None)
    user = next((r[k] for k in ("userprincipalname", "username", "email", "user", "account") if r.get(k)), None)
    ip = _ip(str(r.get("ipaddress") or r.get("ip") or r.get("sourceip") or ""))
    at = parse_time(str(when)) if when else None
    if at is None or not user or ip is None:
        return None
    client = str(r.get("clientappused") or r.get("clientapp") or r.get("client") or r.get("protocol") or "")
    return SignIn(at, clean(str(user), 200).lower(), ip, _result(r), clean(country, 40).upper(), clean(client, 60))


GOOGLE = {"login_success": "ok", "login_failure": "bad_password"}
# Google decides these itself and knows more than the log shows, so one is enough.
GOOGLE_WARNINGS = {
    "suspicious_login": "a suspicious sign-in was blocked",
    "suspicious_login_less_secure_app": "a suspicious sign-in from an old app was blocked",
    "suspicious_programmatic_login": "a suspicious sign-in by a program was blocked",
    "user_signed_out_due_to_suspicious_session_cookie": "signed out because of a suspicious session",
    "account_disabled_password_leak": "account closed because someone else knows the password",
    "account_disabled_hijacked": "account closed because it looks taken over",
    "account_disabled_spamming": "account closed for sending spam",
    "account_disabled_spamming_through_relay": "account closed for sending spam through the relay",
    "gov_attack_warning": "may be a target of a government-backed attack",
    "email_forwarding_out_of_domain": "mail is now forwarded outside the company",
    "2sv_disable": "the second sign-in step was switched off",
}


def _google(doc: dict) -> list[SignIn | None]:
    out: list[SignIn | None] = []
    for a in doc["items"]:
        if not isinstance(a, dict):
            out.append(None)
            continue
        at = parse_time(str((a.get("id") or {}).get("time") or ""))
        actor, ip = (a.get("actor") or {}).get("email"), _ip(str(a.get("ipAddress") or ""))
        for e in a.get("events") or []:
            if not isinstance(e, dict):
                continue
            name, user = e.get("name"), actor
            if name in GOOGLE_WARNINGS:
                # Some warnings name the account in a parameter instead of as the actor.
                user = next((p.get("value") for p in e.get("parameters") or [] if isinstance(p, dict)
                             and p.get("name") == "affected_email_address"), None) or user
                out.append(SignIn(at, clean(str(user), 200).lower(), ip or "", f"warning:{name}") if at and user else None)
            elif name in GOOGLE:
                out.append(SignIn(at, clean(str(user), 200).lower(), ip, GOOGLE[name]) if at and user and ip else None)
    return out


def parse_signins(raw: bytes) -> tuple[list[SignIn], int]:
    text = _text(raw)
    if text.lstrip()[:1] in ("{", "["):
        rows: list = []
        try:
            doc = json.loads(text)
        except RecursionError:
            raise CheckError("could not read the JSON") from None
        except json.JSONDecodeError:  # one JSON object per line, as log shippers write it
            doc = []
            for line in text.splitlines():
                if line.strip():
                    try:
                        doc.append(json.loads(line))
                    except (json.JSONDecodeError, RecursionError):
                        doc.append(None)
        if isinstance(doc, dict) and isinstance(doc.get("items"), list):
            rows = _google(doc)
        else:
            items = doc.get("value") if isinstance(doc, dict) else doc
            if not isinstance(items, list):
                raise CheckError("this JSON holds no list of sign-ins")
            rows = [_row(x) if isinstance(x, dict) else None for x in items]
        out, skipped = [r for r in rows if r], sum(1 for r in rows if r is None)
    elif any(SSH_HEAD.match(x) for x in text[:200_000].splitlines()):
        out, skipped = parse_ssh(text)
    else:
        try:
            rows = [_row(x) for x in csv.DictReader(io.StringIO(text, newline=""))]
        except csv.Error as exc:
            raise CheckError(f"could not read the CSV: {exc}") from None
        out, skipped = [r for r in rows if r], sum(1 for r in rows if r is None)
    if not out:
        raise CheckError("no sign-ins found. Send the Microsoft 365 sign-in log (JSON or CSV), the Google login "
                         "report (JSON), a Linux auth.log, or a CSV with time, user, ip, result")
    if len(out) > MAX_EVENTS:
        raise CheckError(f"more than {MAX_EVENTS} sign-ins in one file; split it")
    return sorted(out, key=lambda e: e.at), skipped


# ---------------------------------------------------------------- finding attacks
def bursts(times: list[datetime], need: int, window: timedelta) -> tuple[datetime, datetime, int] | None:
    """The busiest stretch of at least `need` events inside `window` (times sorted), with its last event."""
    best, i = None, 0
    for j, t in enumerate(times):
        while t - times[i] > window:
            i += 1
        if j - i + 1 >= need and (best is None or j - i + 1 > best[2]):
            best = (times[i], t, j - i + 1)
    return best


def _tried_before(times: list[datetime], at: datetime, need: int, window: timedelta) -> int:
    """How many of `times` fall inside the window before `at`, or 0 when that is fewer than `need`."""
    n = bisect_left(times, at) - bisect_left(times, at - window)
    return n if n >= need else 0


def find_signin_attacks(events: list[SignIn]) -> list[Found]:
    bad_ui: dict[tuple, list] = defaultdict(list)  # (user, ip) -> times
    bad_u: dict[str, list] = defaultdict(list)
    bad_ip: dict[str, list] = defaultdict(list)  # ip -> (time, user)
    mfa: dict[str, list] = defaultdict(list)
    ok_ip: dict[str, set] = defaultdict(set)
    for e in events:
        if e.result == "bad_password":
            bad_ui[e.user, e.ip].append(e.at)
            bad_u[e.user].append(e.at)
            bad_ip[e.ip].append((e.at, e.user))
        elif e.result == "mfa_refused":
            mfa[e.user].append(e.at)
        elif e.result == "ok":
            ok_ip[e.ip].add(e.user)
    out: list[Found] = []

    # Spraying: many different accounts from one address.
    spray: dict[str, tuple[datetime, datetime, set]] = {}
    for ip, tries in bad_ip.items():
        if len({u for _, u in tries}) < SPRAY_USERS or len(ok_ip[ip]) >= OFFICE_USERS:
            continue
        i, count = 0, Counter()
        first = last = None
        for t, u in tries:
            count[u] += 1
            while t - tries[i][0] > SPRAY_WINDOW:
                count[tries[i][1]] -= 1
                if not count[tries[i][1]]:
                    del count[tries[i][1]]
                i += 1
            if len(count) >= SPRAY_USERS:
                first, last = first or tries[i][0], t
        if first:
            spray[ip] = (first, last, {u for _, u in tries})

    # Got in: a success from the attacking address. One finding per account, because each needs action.
    earlier_ok: set[tuple] = set()
    got_in: dict[tuple, tuple] = {}
    for e in events:
        if e.result != "ok":
            continue
        tries = _tried_before(bad_ui.get((e.user, e.ip), []), e.at, GUESS_TRIES, AFTER)
        s = spray.get(e.ip)
        known = (e.user, e.ip) in earlier_ok
        if s and not known and s[0] <= e.at <= s[1] + AFTER:
            got_in[e.user, e.ip] = (e, "critical", f"{e.ip} tried {len(s[2])} different accounts, then signed in as this one.")
        elif tries:
            if known:
                got_in.setdefault((e.user, e.ip), (e, "medium", f"{tries} wrong passwords, then the right one, from an "
                                                   "address this person had used before. Probably a forgotten password."))
            else:
                got_in[e.user, e.ip] = (e, "critical", f"{tries} wrong passwords from {e.ip} within an hour, then the right one.")
        prompts = _tried_before(mfa.get(e.user, []), e.at, MFA_TRIES, MFA_WINDOW)
        if prompts:
            got_in[e.user, "mfa"] = (e, "critical", f"{prompts} refused phone prompts, then an approved one. The attacker "
                                     "already has the password.")
        earlier_ok.add((e.user, e.ip))
    for (user, how), (e, sev, why) in got_in.items():
        out.append(Found(f"got-in:{user}:{how}", "An attacker may have signed in" if sev == "critical" else
                         "Many wrong passwords before a sign-in", user, sev, why,
                         "Ask the person, by phone, whether it was them. If not: sign them out everywhere, change the "
                         "password, remove unknown phones from the second step, and look for new mail forwarding rules."
                         if sev == "critical" else "Ask the person whether it was them.",
                         {"accounts": [user], "address": e.ip, "country": e.country, "signed_in_at": _z(e.at)}, e.at))

    guessed = {u: b for u, ts in bad_u.items() if (b := bursts(ts, GUESS_TRIES, GUESS_WINDOW))}
    if guessed:
        ips = Counter(ip for (u, ip), ts in bad_ui.items() if u in guessed for _ in ts)
        out.append(Found("guessing", "Machines are guessing passwords", f"{len(guessed)} account(s)", "medium",
                         "Many wrong passwords within minutes. Accounts with a weak password and no second step will fall.",
                         "Require the second sign-in step for these accounts. For Linux servers, allow keys only and "
                         "switch password sign-in off.",
                         {"accounts": [u for u, _ in sorted(guessed.items(), key=lambda x: -x[1][2])][:1000],
                          "addresses": [f"{ip} ({n} tries)" for ip, n in ips.most_common(100)]},
                         max(bad_u[u][-1] for u in guessed)))
    if spray:
        out.append(Found("spraying", "One address is trying many accounts", f"{len(spray)} address(es)", "high",
                         "One or two common passwords on every account: slow enough that no account locks.",
                         "Block these addresses, require the second step, and forbid common passwords.",
                         {"addresses": [f"{ip} ({len(s[2])} accounts)" for ip, s in
                                        sorted(spray.items(), key=lambda x: -len(x[1][2]))][:200],
                          "accounts": sorted(set().union(*(s[2] for s in spray.values())))[:1000]},
                         max(bad_ip[ip][-1][0] for ip in spray)))
    tired = {u: b for u, ts in mfa.items() if (b := bursts(ts, MFA_TRIES, MFA_WINDOW)) and (u, "mfa") not in got_in}
    if tired:
        out.append(Found("mfa-fatigue", "Someone is being flooded with sign-in prompts", f"{len(tired)} account(s)", "high",
                         "Prompts only appear after the right password, so the password is already stolen.",
                         "Change these passwords now and switch to prompts that show a number to type in.",
                         {"accounts": sorted(tired)[:1000]}, max(mfa[u][-1] for u in tired)))

    warned = [e for e in events if e.result.startswith("warning:")]
    if warned:
        lines = Counter(f"{e.user}: {GOOGLE_WARNINGS[e.result[8:]]}" for e in warned)
        out.append(Found("provider-warning", "Google itself warned about these accounts",
                         f"{len({e.user for e in warned})} account(s)", "high",
                         "Google sees signs that are not in the log, such as known attacker devices and leaked passwords.",
                         "Ask each person whether it was them. If not, change the password, sign the account out everywhere "
                         "and check its mail forwarding.",
                         {"accounts": sorted({e.user for e in warned})[:1000],
                          "warnings": [f"{k} ({n} times)" if n > 1 else k for k, n in lines.most_common(200)]},
                         max(e.at for e in warned)))

    old = [e for e in events if e.result == "ok" and e.client.lower() in OLD_PROTOCOLS]
    if old:
        out.append(Found("old-protocols", "Sign-ins that skip the second step", f"{len({e.user for e in old})} account(s)",
                         "medium", "Old mail protocols accept a password alone, so the second step never asks.",
                         "Block legacy authentication in your Microsoft 365 or Google settings.",
                         {"accounts": sorted({e.user for e in old})[:1000],
                          "protocols": sorted({e.client for e in old})}, max(e.at for e in old)))

    travel: dict[str, tuple] = {}
    last: dict[str, SignIn] = {}
    for e in events:
        if e.result != "ok" or not e.country:
            continue
        p = last.get(e.user)
        if p and p.country != e.country and e.at - p.at <= TRAVEL_WINDOW:
            travel[e.user] = (p, e)
        last[e.user] = e
    if travel:
        out.append(Found("travel", "One account, two countries, within two hours", f"{len(travel)} account(s)", "medium",
                         "Nobody travels that fast. A VPN or a phone network causes this too, so check before you act.",
                         "Ask each person whether they used a VPN. If not, treat the account as taken over.",
                         {"accounts": sorted(travel), "examples": [
                             f"{u}: {a.country} at {_z(a.at)}, {b.country} at {_z(b.at)}"
                             for u, (a, b) in sorted(travel.items())][:100]}, max(b.at for _, b in travel.values())))
    return out


def _z(t: datetime) -> str:
    return t.strftime("%Y-%m-%d %H:%M UTC")


def check_signins(db: Session, tenant: Tenant, source: str, raw: bytes) -> dict:
    events, skipped = parse_signins(raw)
    notes = []
    if skipped:
        notes.append(f"{skipped} line(s) could not be read and were left out.")
    if not any(e.result == "bad_password" for e in events):
        notes.append("The log holds no failed sign-ins. If you filtered them out, send the full log.")
    facts = {"sign_ins": len(events), "failed": sum(e.result == "bad_password" for e in events),
             "accounts": len({e.user for e in events}), "from": _z(events[0].at), "to": _z(events[-1].at)}
    return store(db, tenant, "signin", f"signin:{source}", find_signin_attacks(events), facts, notes)


# ---------------------------------------------------------------- web server logs
# Quotes inside the request are always escaped, so this reads each character once, however hostile the line.
WEB_LINE = re.compile(r'^(?:\S{1,255} )?(\S{2,45}) \S{1,100} (?:\S{1,200}|"[^"]{0,200}") \[([^\]]{10,40})\] '
                      r'"([A-Z]{3,10}) ((?:[^"\\]|\\.){1,16000})" (\d{3}) (\d{1,15}|-)(.*)$')
SECRET_FILE = re.compile(r"(?i)/(?:\.env(?:\.[a-z]{1,20})?|\.git/(?:config|head)|\.aws/credentials|\.ssh/[a-z_]{1,30}|"
                         r"id_rsa|wp-config\.php\.[a-z0-9]{1,10}|actuator/(?:env|heapdump)|phpinfo\.php|server-status|"
                         r"(?:backup|dump|db|database|www|site)\.(?:zip|sql|sql\.gz|tar\.gz|bak|7z))$")
EXPLOITS = {
    "running commands": re.compile(r"(?i)\$\{jndi:|\$\{(?:lower|upper|env|::-)|[;|`]\s?(?:wget|curl|bash|sh|nc|id|cat)\s|/bin/(?:ba)?sh\b|"
                                   r"cmd\.exe|eval-stdin\.php|allow_url_include|invokefunction|\(\)\s?\{\s?:;"),
    "reading files outside the site": re.compile(r"(?i)\.\.[/\\]\.\.[/\\]|/etc/passwd|win\.ini|php://(?:filter|input)|file:///"),
    "database injection": re.compile(r"(?i)union\s{1,5}(?:all\s{1,5})?select|information_schema|'\s{0,3}or\s{1,3}'?1'?\s{0,3}=\s{0,3}'?1|"
                                     r"\b(?:sleep|benchmark|pg_sleep)\(\d|waitfor\s{1,3}delay|xp_cmdshell"),
}
SHELL_PATH = re.compile(r"(?i)/(?:uploads?|images?|img|files?|media|tmp|temp|cache|css|js|fonts?|assets?|\.well-known)/"
                        r"[^?]{0,300}\.(?:php\d?|phtml|phar|jspx?|aspx?|ashx)$")
SHELL_ARGS = re.compile(r"(?i)(?:^|&)(?:cmd|exec|command|shell|passthru)=")
LOGIN_PATH = re.compile(r"(?i)/(?:wp-login\.php|xmlrpc\.php|log-?in|sign-?in|auth(?:enticate)?|session|token)(?:/|\.[a-z]{2,5})?$")
SCANNERS = re.compile(r"(?i)\b(?:sqlmap|nikto|nuclei|masscan|zgrab|wpscan|dirbuster|gobuster|ffuf|feroxbuster|acunetix|nessus)\b")


@dataclass(slots=True)
class Hit:
    at: datetime
    ip: str
    method: str
    path: str
    status: int
    size: int


def _decode(s: str) -> str:
    """Attackers encode twice to slip past simple filters: %252e%252e%252f is ../"""
    for _ in range(2):
        if "%" not in s and "+" not in s:
            break
        s = unquote_plus(s)
    return s


def check_weblog(db: Session, tenant: Tenant, source: str, raw: bytes) -> dict:
    lines = _text(raw).splitlines()
    if len(lines) > 2 * MAX_EVENTS:
        raise CheckError(f"more than {2 * MAX_EVENTS} lines in one file; split it")
    hits, skipped = 0, 0
    secret: list[Hit] = []
    shells: list[Hit] = []
    exploit: list[tuple[str, Hit]] = []
    scanners: Counter = Counter()
    ips: Counter = Counter()
    ordinary: set[int] = set()  # sizes of the home page
    times: list[datetime] = []
    logins: dict[str, list[Hit]] = defaultdict(list)
    stamps: dict[str, datetime | None] = {}
    for line in lines:
        if not line.strip():
            continue
        m = WEB_LINE.match(line)
        ip = _ip(m[1]) if m else None
        if not m or ip is None:
            skipped += 1
            continue
        if m[2] not in stamps:
            try:
                t = datetime.strptime(m[2], "%d/%b/%Y:%H:%M:%S %z")
                stamps[m[2]] = (t - t.utcoffset()).replace(tzinfo=None)
            except (ValueError, OverflowError):
                stamps[m[2]] = None
        at = stamps[m[2]]
        if at is None:
            skipped += 1
            continue
        hits += 1
        times.append(at)
        ips[ip] += 1
        target = _decode(re.sub(r" HTTP/[\d.]{1,5}$", "", m[4]))
        h = Hit(at, ip, m[3], clean(target, 200), int(m[5]), 0 if m[6] == "-" else int(m[6]))
        path, _, query = target.partition("?")
        tail = m[7]
        if path == "/" and h.status == 200:
            ordinary.add(h.size)
        if (s := SCANNERS.search(tail)):
            scanners[s[0].lower()] += 1
        kind = next((k for k, rx in EXPLOITS.items() if rx.search(target) or "${" in tail and rx.search(tail)), None)
        if kind:
            exploit.append((kind, h))
        elif SECRET_FILE.search(path):
            secret.append(h)
        elif SHELL_PATH.search(path) and h.status == 200 and (h.method == "POST" or SHELL_ARGS.search(query)):
            shells.append(h)
        if h.method == "POST" and LOGIN_PATH.search(path):
            logins[ip].append(h)
    if not hits:
        raise CheckError("no web requests found. Send an Apache or nginx access log in the common or combined format")

    out: list[Found] = []
    if shells:
        out.append(Found("web-shell", "Someone may be controlling your web server", ", ".join(sorted({h.path for h in shells})[:3])[:300],
                         "critical", "A program inside an upload or image folder answered commands. Attackers leave such "
                         "files (web shells) behind to come back later.",
                         "If you did not put these files there: take the server off the internet, keep a copy of its disk, "
                         "and rebuild it from a clean backup.", _web_ev(shells), max(h.at for h in shells)))
    # Many sites answer every unknown address with the same page and status 200. Same size for three
    # different names, or the size of the home page, means that page and not a leaked file.
    ok = [h for h in secret if h.status in (200, 206) and h.size > 0]
    same = {size for size, paths in _paths_by_size(ok).items() if len(paths) >= 3} | ordinary
    leaked = [h for h in ok if h.size not in same]
    if leaked:
        out.append(Found("secret-files", "Your website may be giving out private files", ", ".join(sorted({h.path for h in leaked})[:3])[:300],
                         "critical", "The server answered 200 for files that hold passwords, source code or backups.",
                         "Open these addresses yourself. If you see the file: remove it, then change every password and "
                         "key inside it.", _web_ev(leaked), max(h.at for h in leaked)))
    if exploit:
        answered = [h for _, h in exploit if 200 <= h.status < 300]
        errors = [h for _, h in exploit if h.status >= 500]
        kinds = Counter(k for k, _ in exploit)
        sev = "medium" if answered or errors else "low"
        out.append(Found("exploit-tries", "Attackers are testing your website for holes", f"{len(exploit)} request(s)", sev,
                         (f"{len(answered)} of them got a normal answer and {len(errors)} an error, so check those first. "
                          if answered or errors else "The server refused all of them. ") +
                         "Types: " + ", ".join(f"{k} ({n})" for k, n in kinds.most_common()) + ".",
                         "Update the web server, its framework and its plugins. Look at the requests that were answered.",
                         _web_ev(answered + errors or [h for _, h in exploit]), max(h.at for _, h in exploit)))
    elif not leaked and (secret or scanners):
        n = len(secret) + sum(scanners.values())
        out.append(Found("scanning", "Robots are scanning your website", f"{n} request(s)", "low",
                         "Every website sees this. Nothing private was handed out in this log.",
                         "Nothing urgent. Keep the web server up to date.",
                         {"tools": [f"{k} ({v})" for k, v in scanners.most_common(10)], **(_web_ev(secret) if secret else {})},
                         max((h.at for h in secret), default=max(times))))
    guess, inside = [], []
    for ip, hs in logins.items():
        hs.sort(key=lambda h: h.at)
        bad = [h.at for h in hs if h.status in (400, 401, 403, 422, 429)]
        b = bursts(bad, WEB_LOGIN_TRIES, WEB_LOGIN_WINDOW)
        if b:
            guess.append((ip, b[2]))
            inside += [h for h in hs if h.status in (200, 204, 302, 303) and b[0] <= h.at <= b[1] + AFTER][:5]
    if guess:
        out.append(Found("login-guessing", "Someone may have guessed a website password" if inside else
                         "Machines are guessing passwords on your website", f"{len(guess)} address(es)",
                         "high" if inside else "medium",
                         "After the wrong guesses, the same address got a normal answer from the sign-in page."
                         if inside else "Dozens of refused sign-ins within minutes from one address.",
                         "Find out which account signed in at that time and reset it. Limit sign-in tries per address."
                         if inside else "Limit sign-in tries per address and offer a second sign-in step.",
                         {"addresses": [f"{ip} ({n} tries)" for ip, n in sorted(guess, key=lambda x: -x[1])][:200],
                          **({"requests": _web_ev(inside)["requests"]} if inside else {})},
                         max(logins[ip][-1].at for ip, _ in guess)))
    notes = []
    if skipped:
        notes.append(f"{skipped} line(s) could not be read and were left out.")
    top, n = ips.most_common(1)[0]
    if n > 0.9 * hits and hits >= 100 and not ip_address(top).is_global:
        notes.append(f"Nearly all requests come from {top}, which looks like your own load balancer. Log the "
                     "X-Forwarded-For address, or attacks by single visitors cannot be told apart.")
    facts = {"requests": hits, "addresses": len(ips), "from": _z(min(times)), "to": _z(max(times))}
    return store(db, tenant, "web", f"web:{source}", out, facts, notes)


def _paths_by_size(hits: list[Hit]) -> dict[int, set[str]]:
    out: dict[int, set[str]] = defaultdict(set)
    for h in hits:
        out[h.size].add(h.path.partition("?")[0])
    return out


def _web_ev(hits: list[Hit]) -> dict:
    seen = Counter((h.method, h.path, h.status, h.ip) for h in hits)
    return {"requests": [f"{ip} {m} {p} -> {s}" + (f" ({n} times)" if n > 1 else "")
                         for (m, p, s, ip), n in seen.most_common(200)]}
