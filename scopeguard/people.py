"""Staff accounts and basic safeguards.

Most break-ins do not break anything: someone signs in with a password that was
guessed, reused or phished. So the most useful list in the company is who can
sign in, who holds the master keys, and who has only a password between them and
an attacker.

Accepted files, recognised by their column names:
  Microsoft 365  the "user registration details" report (Graph JSON or CSV)
  Google         Admin console > Users > Download, or the Directory API user list
  anything else  a CSV with email, admin, mfa, active, last_login
"""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .company import CheckError, Found, store
from .db import Person, ScanRun, Tenant, utcnow
from .threatwatch import parse_time

MAX_ACCOUNTS = 100_000
DORMANT_DAYS = 90

ALIASES = {
    "email": ("userprincipalname", "primaryemail", "emailaddress", "email", "username", "user", "mail"),
    "admin": ("isadmin", "admin", "issuperadmin", "superadmin"),
    "delegated": ("isdelegatedadmin",),
    "mfa": ("ismfaregistered", "isenrolledin2sv", "2svenrolled", "mfaregistered", "mfa", "mfaenabled", "2fa",
            "multifactorauthregistered"),
    "active": ("accountenabled", "active", "enabled"),
    "suspended": ("suspended",),
    "status": ("status",),
    "type": ("usertype",),
    "last_login": ("lastlogintime", "lastsignin", "lastlogin", "lastsignindatetime", "lastsuccessfulsignindatetime"),
}


def norm(s: str) -> str:
    """'Email Address [Required]' and 'emailAddress' become the same word."""
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\[[^\]]*\]", "", str(s)).lower())


def truth(v) -> bool | None:
    s = str(v).strip().lower()
    if s in ("true", "yes", "y", "1", "enabled", "enrolled", "registered", "capable", "active"):
        return True
    if s in ("false", "no", "n", "0", "disabled", "not enrolled", "not registered", "suspended", "inactive", "archived"):
        return False
    return None


def rows_of(raw: bytes) -> list[dict]:
    try:
        text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    except UnicodeDecodeError:
        raise CheckError("the file is not text; export it as CSV or JSON, not as an Excel file") from None
    if text.lstrip()[:1] in ("{", "["):
        try:
            doc = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise CheckError(f"could not read the JSON: {exc}"[:200]) from None
        if isinstance(doc, dict):
            doc = next((doc[k] for k in ("value", "users", "items") if isinstance(doc.get(k), list)), None)
        if not isinstance(doc, list):
            raise CheckError("this JSON holds no list of users")
        out = []
        for u in doc:
            if isinstance(u, dict):
                out.append({**u, **(u["signInActivity"] if isinstance(u.get("signInActivity"), dict) else {})})
        return out
    try:
        return list(csv.DictReader(io.StringIO(text, newline="")))
    except csv.Error as exc:
        raise CheckError(f"could not read the CSV: {exc}") from None


def parse_accounts(raw: bytes) -> tuple[list[dict], set[str]]:
    """(accounts, which facts the file holds). A column that is missing is never read as 'no'."""
    accounts, have, seen = [], set(), set()
    for r in rows_of(raw):
        low = {norm(k): v for k, v in r.items() if k is not None}
        if "ipaddress" in low or "signinerrorcode" in low or "createddatetime" in low and "clientappused" in low:
            raise CheckError("this is a sign-in log, not a list of users. Upload it under sign-in attacks")
        got = {}
        for field, names in ALIASES.items():
            for n in names:
                if n in low:
                    got[field] = low[n]
                    break
        email = str(got.get("email") or "").strip().lower()
        if "@" not in email or len(email) > 320 or email in seen:
            continue
        seen.add(email)
        admin = truth(got.get("admin"))
        if "admin" in got or "delegated" in got:
            have.add("admin")
            admin = bool(admin) or bool(truth(got.get("delegated")))
        if {"active", "suspended", "status"} & set(got):
            have.add("active")
        active = truth(got["active"]) if "active" in got else truth(got["status"]) if "status" in got else None
        if "suspended" in got:
            active = truth(got["suspended"]) is not True
        mfa = truth(got["mfa"]) if "mfa" in got else None
        if mfa is not None:
            have.add("mfa")
        last, never = None, False
        if "last_login" in got:
            s = str(got["last_login"] or "").strip()
            last = _when(s)
            # Google writes 1970 for an account that has never been used.
            never = bool(re.match(r"(?i)never", s)) or last is not None and last.year < 1990
            if never:
                last = None
            if last or never:
                have.add("last_login")
        accounts.append({"email": email, "admin": admin, "mfa": mfa, "active": active is not False,
                         "guest": str(got.get("type") or "").strip().lower() == "guest", "last": last,
                         "never": never})
        if len(accounts) > MAX_ACCOUNTS:
            raise CheckError(f"more than {MAX_ACCOUNTS} accounts in one file")
    if not accounts:
        raise CheckError("no accounts found: the file needs a column with email addresses")
    return accounts, have


def _when(s: str) -> datetime | None:
    if not s:
        return None
    t = parse_time(s)
    if t is None:
        for f in ("%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y/%m/%d"):
            try:
                return datetime.strptime(s, f)
            except ValueError:
                continue
    return t


def check_accounts(db: Session, tenant: Tenant, source: str, raw: bytes) -> dict:
    accounts, have = parse_accounts(raw)
    live = [a for a in accounts if a["active"]]
    admins = [a for a in live if a["admin"]]
    out: list[Found] = []
    notes: list[str] = []

    def add(key, title, sev, why, fix, who):
        names = sorted(a["email"] for a in who)
        out.append(Found(key, title, f"{len(names)} account{'s' if len(names) > 1 else ''}", sev, why, fix,
                         {"accounts": names[:5000], "count": len(names)}))

    if "mfa" in have:
        # A guest's second step is registered at the guest's own company, so "no" here proves nothing.
        guests = [a for a in live if a["guest"] and a["mfa"] is False]
        if guests:
            notes.append(f"{len(guests)} guest account(s) have no second step on file here. It may exist at their own "
                         "company, so they are not counted.")
        no_mfa = [a for a in live if a["mfa"] is False and not a["guest"]]
        bad_admins = [a for a in no_mfa if a["admin"]]
        rest = [a for a in no_mfa if not a["admin"]]
        if bad_admins:
            add("admin-no-mfa", "Administrators protected by a password only", "critical",
                "One stolen or guessed password gives control of every mailbox and file.",
                "Switch on the second sign-in step for these accounts today. Use a security key or passkey if you can.",
                bad_admins)
        if rest:
            share = round(100 * len(rest) / len(live))
            add("no-mfa", "Staff accounts protected by a password only", "high",
                f"{share}% of active accounts have no second sign-in step, so one phished password is enough.",
                "Make the second step mandatory for everyone, starting with finance, HR and IT.", rest)
    else:
        notes.append("The file has no column for the second sign-in step (MFA), so that was not checked.")
    if "admin" in have:
        if len(admins) > max(4, len(live) // 20):
            add("many-admins", "More administrators than you need", "medium",
                "Each one is a master key that can be stolen.",
                "Keep two to four administrators and give the others only the rights they use.", admins)
        if len(admins) == 1 and len(live) > 1:
            add("one-admin", "Only one administrator", "low",
                "If that person is locked out or leaves, nobody can fix anything.",
                "Add a second administrator with its own security key, kept in a safe place.", admins)
    else:
        notes.append("The file does not say who is an administrator, so that was not checked.")
    if "active" not in have:
        notes.append("The file does not say which accounts are blocked. Shared mailboxes and blocked accounts may be in "
                     "the list; accept those findings if so.")
    if "last_login" in have:
        limit = utcnow() - timedelta(days=DORMANT_DAYS)
        old = [a for a in live if a["last"] and a["last"] < limit]
        if old:
            add("dormant", f"Accounts nobody has used for {DORMANT_DAYS} days", "medium",
                "Nobody notices when a forgotten account is taken over.", "Block these accounts, then delete them.", old)
    else:
        notes.append("The file does not show the last sign-in, so unused accounts were not checked.")
    # SCIM already tells ScopeGuard who left; an account that still works afterwards is an open door.
    gone = {p.user_name.lower() for p in db.execute(select(Person).where(Person.tenant_id == tenant.id,
                                                                         Person.active.is_(False))).scalars()}
    left = [a for a in live if a["email"] in gone]
    if left:
        add("leavers", "People who left can still sign in", "high",
            "Your staff directory marks them as gone, but this system still lets them in.",
            "Block these accounts now and check what they did since they left.", left)
    facts = {"accounts": len(accounts), "active": len(live), "administrators": len(admins) if "admin" in have else None,
             "with_second_step": sum(1 for a in live if a["mfa"]) if "mfa" in have else None}
    unsure = tuple(k for k, need in (("admin-no-mfa", {"mfa", "admin"}), ("no-mfa", {"mfa"}), ("many-admins", {"admin"}),
                                     ("one-admin", {"admin"}), ("dormant", {"last_login"})) if not need <= have)
    return store(db, tenant, "people", f"people:{source}", out, facts, notes, unsure)


# ---------------------------------------------------------------- basic safeguards
# (id, question, severity if missing, why, fix)
BASICS = [
    ("backup_offline", "Is there a backup copy that nobody can change or delete from the office network?", "critical",
     "Ransomware deletes every backup it can reach before it locks your files.",
     "Keep one copy offline, or in storage that forbids changes for 30 days."),
    ("backup_tested", "Have you restored something from a backup in the last three months?", "high",
     "Many companies learn on the day of the attack that the backup does not work.",
     "Restore one important system to a spare machine and time it."),
    ("endpoint", "Does every laptop and server run endpoint protection that alerts someone?", "high",
     "Without it, nobody sees an attacker working on a machine.",
     "Install one product on every machine. Microsoft Defender for Business is enough for a small company."),
    ("updates", "Do computers, phones and servers install security updates within two weeks?", "high",
     "Attackers use new flaws within days.", "Switch on automatic updates and check once a month which machines lag."),
    ("remote_mfa", "Does all remote access (VPN, remote desktop, cloud consoles) need a second sign-in step?", "critical",
     "Stolen remote-access passwords are one of the commonest ways ransomware gets in.",
     "Require the second step everywhere and close remote desktop to the internet."),
    ("leavers", "Are the accounts of people who leave closed on their last day?", "medium",
     "A forgotten account is an open door.", "Make closing accounts a step in the leaving checklist, with a named owner."),
    ("disk", "Are laptops encrypted?", "medium", "A stolen laptop is otherwise a data breach.",
     "Switch on BitLocker or FileVault and store the recovery keys centrally."),
    ("payments", "Does a change of bank details need a call back to a number you already had?", "high",
     "A fake 'our account changed' email needs no hacking at all, and the money is rarely recovered.",
     "Write the rule down and tell finance that nobody, the CEO included, may skip it."),
    ("incident", "Is there a written plan that says who decides and who to call when you are attacked?", "medium",
     "In India, CERT-In expects a report within six hours of noticing an incident.",
     "Write one page: who decides, who calls the bank, the lawyer, the insurer and CERT-In. Print it."),
    ("training", "Have staff practised spotting a fake email in the last year?", "low",
     "Most attacks begin with a person who meant well.", "Run one short exercise and thank people who report."),
]


# How a missing safeguard is named in the list of findings.
MISSING = {
    "backup_offline": "No backup copy that an attacker cannot reach",
    "backup_tested": "Backups have not been tested",
    "endpoint": "Not every computer has endpoint protection",
    "updates": "Security updates are not installed in time",
    "remote_mfa": "Remote access works with a password alone",
    "leavers": "Accounts of people who left stay open",
    "disk": "Laptops are not encrypted",
    "payments": "Changed bank details are not confirmed by phone",
    "incident": "No written plan for an attack",
    "training": "Staff have not practised spotting fake emails",
}


def basics(db: Session, tenant: Tenant) -> dict:
    run = db.execute(select(ScanRun).where(ScanRun.tenant_id == tenant.id, ScanRun.scan == "basics")).scalar_one_or_none()
    got = (run.facts or {}).get("answers", {}) if run else {}
    return {"questions": [{"id": i, "question": q, "answer": got.get(i, {}).get("answer"), "by": got.get(i, {}).get("by"),
                           "at": got.get(i, {}).get("at")} for i, q, *_ in BASICS],
            "note": "These are your own answers. ScopeGuard cannot verify them."}


def answer_basics(db: Session, tenant: Tenant, answers: dict[str, str], by: str) -> dict:
    known = {b[0] for b in BASICS}
    if set(answers) - known:
        raise CheckError(f"unknown question: {sorted(set(answers) - known)[0]}")
    run = db.execute(select(ScanRun).where(ScanRun.tenant_id == tenant.id, ScanRun.scan == "basics")).scalar_one_or_none()
    got = dict((run.facts or {}).get("answers", {})) if run else {}
    for k, v in answers.items():
        if v not in ("yes", "no", "unknown"):
            raise CheckError("answers are yes, no or unknown")
        got[k] = {"answer": v, "by": by, "at": utcnow().isoformat(timespec="seconds")}
    return _store_basics(db, tenant, got)


def _store_basics(db: Session, tenant: Tenant, got: dict) -> dict:
    out = []
    for i, q, sev, why, fix in BASICS:
        a = got.get(i)
        if a is None or a["answer"] == "yes":
            continue
        no = a["answer"] == "no"
        # "I don't know" is a reason to look, not proof that the safeguard is missing.
        out.append(Found(i, MISSING[i] if no else f"Unclear: {q}", "your answer: no" if no else "your answer: not sure",
                         sev if no else {"critical": "high", "high": "medium"}.get(sev, "low"), why, fix,
                         {"answered_by": a["by"], "answered_at": a["at"]}))
    missing = [i for i, *_ in BASICS if i not in got]
    notes = ["These are your own answers; ScopeGuard cannot verify them."]
    if missing:
        notes.append(f"{len(missing)} of {len(BASICS)} questions have no answer yet.")
    return store(db, tenant, "basics", "basics", out, {"answers": got, "answered": len(got), "questions": len(BASICS)},
                 notes, tuple(missing), ok=not missing)

