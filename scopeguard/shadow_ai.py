"""Shadow AI scan: which AI apps already have OAuth access to company data?

Free lead magnet. A Google Workspace or Microsoft 365 admin exports the
OAuth grants (10 minutes, read-only; see docs/SHADOW_AI_SCAN.md), runs

    python -m scopeguard shadow-scan --google tokens.csv --microsoft m365.json --out report.html

and gets a one-page report: every AI notetaker, chat assistant and automation
agent that employees connected, what it can reach (whole mailbox? all of Drive?),
how many people connected it, and whether an admin consented for everyone.

Nothing leaves the machine it runs on. --anonymize hashes user emails so the
report can be shared with us (or a CA/IS-audit partner) without personal data.

How it decides "AI": a catalog of known AI vendors (high confidence), then
name keywords like "gpt", "copilot", "notetaker" (marked "possible AI").
"""
from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

# ---------------------------------------------------------------- catalogs
# (regex on the app's display name, vendor, category)
KNOWN_AI = [
    (r"chatgpt|openai", "OpenAI", "Chat assistant"),
    (r"\bclaude\b|anthropic", "Anthropic", "Chat assistant"),
    (r"perplexity", "Perplexity", "Chat assistant"),
    (r"\bpoe\b", "Quora Poe", "Chat assistant"),
    (r"otter", "Otter.ai", "Meeting notetaker"),
    (r"fireflies", "Fireflies.ai", "Meeting notetaker"),
    (r"read\.ai|\bread ai\b", "Read AI", "Meeting notetaker"),
    (r"fathom", "Fathom", "Meeting notetaker"),
    (r"tl;?dv", "tl;dv", "Meeting notetaker"),
    (r"tactiq", "Tactiq", "Meeting notetaker"),
    (r"avoma", "Avoma", "Meeting notetaker"),
    (r"\bgong\b", "Gong", "Meeting notetaker"),
    (r"krisp", "Krisp", "Meeting notetaker"),
    (r"grammarly", "Grammarly", "Writing assistant"),
    (r"jasper", "Jasper", "Writing assistant"),
    (r"copy\.ai", "Copy.ai", "Writing assistant"),
    (r"\bwriter\.com|writer ai", "Writer", "Writing assistant"),
    (r"superhuman", "Superhuman", "AI email client"),
    (r"shortwave", "Shortwave", "AI email client"),
    (r"lavender", "Lavender", "AI email client"),
    (r"notion", "Notion (Notion AI)", "Workspace with AI"),
    (r"\bglean\b", "Glean", "Enterprise AI search"),
    (r"zapier", "Zapier", "Automation / agent platform"),
    (r"\bmake\.com\b|integromat", "Make", "Automation / agent platform"),
    (r"\bn8n\b", "n8n", "Automation / agent platform"),
    (r"\bmotion\b|reclaim", "AI scheduling", "AI scheduler"),
    (r"cursor|codeium|windsurf|tabnine", "AI coding tool", "Coding assistant"),
    (r"gemini|duet ai", "Google", "Chat assistant (first-party)"),
    (r"copilot", "Microsoft", "Chat assistant (first-party)"),
]
AI_KEYWORDS = r"\b(ai|gpt|llm|copilot|assistant|agent|bot|notetaker|note taker|transcri\w*|summar\w*)\b"

LEVEL_WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 0.5}
LEVELS = ["low", "medium", "high", "critical"]

# Google OAuth scope suffix -> (what it reaches, level). Matched on the part after /auth/.
GOOGLE_SCOPES = {
    "https://mail.google.com/": ("Full Gmail: read, send, delete", "critical"),
    "gmail.modify": ("Read and change all email", "critical"),
    "gmail.readonly": ("Read all email", "high"),
    "gmail.send": ("Send email as the user", "high"),
    "gmail.compose": ("Draft and send email", "high"),
    "gmail.metadata": ("Email headers (who emails whom)", "medium"),
    "drive": ("Full Google Drive: read, edit, delete", "critical"),
    "drive.readonly": ("Read all Google Drive files", "high"),
    "drive.metadata.readonly": ("List all Drive file names", "medium"),
    "drive.file": ("Only files the app created or was given", "low"),
    "documents": ("Read and edit Google Docs", "high"),
    "documents.readonly": ("Read Google Docs", "high"),
    "spreadsheets": ("Read and edit Google Sheets", "high"),
    "spreadsheets.readonly": ("Read Google Sheets", "high"),
    "calendar": ("Read and edit calendar", "medium"),
    "calendar.readonly": ("Read calendar (meeting titles, attendees)", "medium"),
    "calendar.events": ("Read and edit calendar events", "medium"),
    "contacts": ("Read and edit contacts", "medium"),
    "contacts.readonly": ("Read contacts", "medium"),
    "directory.readonly": ("Read company directory", "medium"),
    "admin.directory.user": ("Manage users (admin)", "critical"),
    "cloud-platform": ("Google Cloud resources", "critical"),
    "chat.messages.readonly": ("Read Google Chat messages", "high"),
    "meetings.space.readonly": ("Google Meet data", "medium"),
}
# Microsoft Graph delegated permission -> (what it reaches, level)
MS_SCOPES = {
    "mail.readwrite": ("Read and change all email", "critical"),
    "mail.read": ("Read all email", "high"),
    "mail.readbasic": ("Email headers", "medium"),
    "mail.send": ("Send email as the user", "high"),
    "files.readwrite.all": ("All OneDrive/SharePoint files: read and edit", "critical"),
    "files.read.all": ("Read all OneDrive/SharePoint files", "critical"),
    "files.readwrite": ("User's own OneDrive: read and edit", "high"),
    "files.read": ("Read user's own OneDrive", "high"),
    "sites.read.all": ("Read all SharePoint sites", "critical"),
    "sites.readwrite.all": ("Edit all SharePoint sites", "critical"),
    "chat.read": ("Read Teams chats", "high"),
    "chat.readwrite": ("Read and send Teams chats", "high"),
    "channelmessage.read.all": ("Read all Teams channel messages", "high"),
    "onlinemeetingtranscript.read.all": ("Read Teams meeting transcripts", "high"),
    "calendars.read": ("Read calendar", "medium"),
    "calendars.readwrite": ("Read and edit calendar", "medium"),
    "contacts.read": ("Read contacts", "medium"),
    "user.read.all": ("Read all users' profiles", "medium"),
    "directory.read.all": ("Read the whole directory", "high"),
    "directory.readwrite.all": ("Change the directory", "critical"),
    "notes.read.all": ("Read all OneNote notebooks", "high"),
    "tasks.readwrite": ("Read and edit tasks", "medium"),
}
LOW_SCOPES = {"openid", "email", "profile", "user.read", "offline_access",
              "userinfo.email", "userinfo.profile"}


# ---------------------------------------------------------------- model
@dataclass
class Grant:
    platform: str  # google | microsoft
    app: str
    app_id: str
    user: str
    scopes: list[str]
    publisher: str | None = None
    tenant_wide: bool = False


@dataclass
class AppFinding:
    platform: str
    app: str
    app_id: str
    vendor: str | None
    category: str
    ai: str  # known | possible
    publisher: str | None = None
    users: set = field(default_factory=set)
    scopes: set = field(default_factory=set)
    reach: dict = field(default_factory=dict)  # description -> level
    tenant_wide: bool = False
    offline: bool = False

    @property
    def level(self) -> str:
        return max(self.reach.values(), key=LEVELS.index) if self.reach else "low"

    @property
    def score(self) -> float:
        n = len(self.users)
        breadth = 3.0 if self.tenant_wide else (1 + min(n, 50) / 10)
        return round(LEVEL_WEIGHT[self.level] * breadth * (1.0 if self.ai == "known" else 0.6), 1)


def classify_app(name: str) -> tuple[str | None, str, str | None]:
    """-> (vendor, category, ai) where ai is 'known', 'possible' or None."""
    low = name.lower()
    for pat, vendor, cat in KNOWN_AI:
        if re.search(pat, low):
            return vendor, cat, "known"
    if re.search(AI_KEYWORDS, low):
        return None, "Possible AI app", "possible"
    return None, "Other app", None


def scope_reach(platform: str, scope: str) -> tuple[str, str] | None:
    s = scope.strip()
    if not s:
        return None
    if platform == "google":
        if s == "https://mail.google.com/":
            return GOOGLE_SCOPES[s]
        key = s.split("/auth/", 1)[-1]
        if key in LOW_SCOPES:
            return None
        return GOOGLE_SCOPES.get(key, (f"Other Google scope: {key}", "medium"))
    key = s.lower()
    if key in LOW_SCOPES:
        return None
    return MS_SCOPES.get(key, (f"Other Microsoft permission: {s}", "medium"))


# ---------------------------------------------------------------- parsers
def _get(d: dict, *names, default=None):
    """Case-insensitive key lookup (PowerShell exports use PascalCase)."""
    lower = {k.lower(): v for k, v in d.items()}
    for n in names:
        if n.lower() in lower and lower[n.lower()] not in (None, ""):
            return lower[n.lower()]
    return default


def _split_scopes(v) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v]
    return [x for x in re.split(r"[\s,]+", str(v or "")) if x]


def parse_google(text: str) -> list[Grant]:
    """Admin SDK tokens.list JSON (a list, or {"items": [...]}), or a GAM 'print tokens' CSV."""
    text = text.strip()
    rows: list[dict]
    if text.startswith("{") or text.startswith("["):
        data = json.loads(text)
        rows = data.get("items", []) if isinstance(data, dict) else data
    else:
        rows = []
        for r in csv.DictReader(io.StringIO(text)):
            scopes = _get(r, "scopes") or " ".join(v for k, v in r.items() if k and k.lower().startswith("scopes.") and v)
            rows.append({**r, "scopes": scopes})
    out = []
    for r in rows:
        name = _get(r, "displayText", "display_text", "app", default="(unnamed app)")
        out.append(Grant("google", str(name), str(_get(r, "clientId", "client_id", default=name)),
                         str(_get(r, "userKey", "user", "primaryEmail", "email", default="unknown")),
                         _split_scopes(_get(r, "scopes", default=[]))))
    return out


def parse_microsoft(text: str) -> list[Grant]:
    """{"servicePrincipals": [...], "oauth2PermissionGrants": [...], "users": [...]} from Graph / PowerShell."""
    data = json.loads(text)
    sps = {str(_get(s, "id")): s for s in _get(data, "servicePrincipals", default=[]) or []}
    users = {str(_get(u, "id")): str(_get(u, "userPrincipalName", "mail", default=_get(u, "id")))
             for u in _get(data, "users", default=[]) or []}
    out = []
    for g in _get(data, "oauth2PermissionGrants", "grants", default=[]) or []:
        sp = sps.get(str(_get(g, "clientId")), {})
        name = _get(sp, "appDisplayName", "displayName", default=_get(g, "clientId", default="(unknown app)"))
        publisher = _get(sp, "publisherName") or _get(_get(sp, "verifiedPublisher", default={}) or {}, "displayName")
        all_users = str(_get(g, "consentType", default="")).lower() == "allprincipals"
        pid = _get(g, "principalId")
        out.append(Grant("microsoft", str(name), str(_get(sp, "appId", default=_get(g, "clientId"))),
                         "ALL USERS (admin consent)" if all_users else users.get(str(pid), str(pid or "unknown")),
                         _split_scopes(_get(g, "scope", default="")), publisher, all_users))
    return out


# ---------------------------------------------------------------- scan
def scan(grants: list[Grant], include_other: bool = False) -> dict:
    apps: dict[tuple, AppFinding] = {}
    all_apps, all_users = set(), set()
    for g in grants:
        all_apps.add((g.platform, g.app_id))
        vendor, cat, ai = classify_app(g.app)
        if ai is None and not include_other:
            continue
        key = (g.platform, g.app_id)
        f = apps.get(key) or AppFinding(g.platform, g.app, g.app_id, vendor, cat, ai or "none", g.publisher)
        apps[key] = f
        f.users.add(g.user)
        all_users.add(g.user)
        f.tenant_wide |= g.tenant_wide
        for s in g.scopes:
            f.scopes.add(s)
            if s.lower() == "offline_access":
                f.offline = True
            r = scope_reach(g.platform, s)
            if r:
                desc, lvl = r
                if LEVELS.index(lvl) >= LEVELS.index(f.reach.get(desc, "low")):
                    f.reach[desc] = lvl
    findings = sorted(apps.values(), key=lambda f: -f.score)
    ai = [f for f in findings if f.ai in ("known", "possible")]
    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "oauth_apps_total": len(all_apps),
            "ai_apps": len([f for f in ai if f.ai == "known"]),
            "possible_ai_apps": len([f for f in ai if f.ai == "possible"]),
            "users_with_ai_apps": len({u for f in ai for u in f.users if not u.startswith("ALL USERS")}),
            "ai_apps_reading_email": len([f for f in ai if any("mail" in d.lower() for d in f.reach)]),
            "ai_apps_with_file_access": len([f for f in ai if any(
                w in d.lower() for d in f.reach for w in ("drive", "onedrive", "sharepoint", "docs", "sheets"))]),
            "tenant_wide_grants": len([f for f in ai if f.tenant_wide]),
            "critical": len([f for f in ai if f.level == "critical"]),
        },
        "findings": [{
            "platform": f.platform, "app": f.app, "app_id": f.app_id, "vendor": f.vendor, "category": f.category,
            "ai": f.ai, "publisher": f.publisher, "level": f.level, "score": f.score,
            "users": sorted(f.users), "user_count": len(f.users), "tenant_wide": f.tenant_wide,
            "persistent_access": f.offline,
            "reach": [{"what": d, "level": lvl} for d, lvl in sorted(f.reach.items(), key=lambda x: -LEVELS.index(x[1]))],
            "scopes": sorted(f.scopes),
        } for f in findings],
    }


def anonymize(result: dict, salt: str) -> dict:
    """Replace user emails with salted hashes so the report holds no personal data."""
    def h(u: str) -> str:
        if u.startswith("ALL USERS"):
            return u
        return "user-" + hashlib.sha256((salt + u.lower()).encode()).hexdigest()[:10]
    out = json.loads(json.dumps(result))
    for f in out["findings"]:
        f["users"] = sorted(h(u) for u in f["users"])
    out["anonymized"] = True
    return out


# ---------------------------------------------------------------- HTML report
def to_html(result: dict, org: str = "Your organisation", cta: str | None = None) -> str:
    e = html.escape
    s = result["summary"]
    color = {"critical": "#c62828", "high": "#e65100", "medium": "#b7791f", "low": "#2e7d32"}
    tiles = [("AI apps connected", s["ai_apps"] + s["possible_ai_apps"]),
             ("People who connected one", s["users_with_ai_apps"]),
             ("AI apps with email access", s["ai_apps_reading_email"]),
             ("AI apps with file access", s["ai_apps_with_file_access"]),
             ("Admin-consented for everyone", s["tenant_wide_grants"])]
    rows = []
    for f in result["findings"]:
        if f["ai"] not in ("known", "possible"):
            continue
        reach = "".join(f'<li><span style="color:{color[r["level"]]};font-weight:600">{e(r["level"])}</span> '
                        f'{e(r["what"])}</li>' for r in f["reach"]) or "<li>Sign-in only</li>"
        who = "Everyone (admin consent)" if f["tenant_wide"] else f'{f["user_count"]} user(s)'
        users = "" if f["tenant_wide"] else \
            ", ".join(e(u) for u in f["users"][:6]) + (" …" if f["user_count"] > 6 else "")
        tag = "" if f["ai"] == "known" else ' <span class="tag">possible AI</span>'
        persist = '<div class="mut">keeps access when the user is offline</div>' if f["persistent_access"] else ""
        rows.append(f'<tr><td><b>{e(f["app"])}</b>{tag}<div class="mut">{e(f["category"])} · '
                    f'{e(f["platform"].title())}</div></td><td><span class="lvl" style="background:{color[f["level"]]}">'
                    f'{e(f["level"])}</span></td><td><ul>{reach}</ul>{persist}</td><td>{who}<div class="mut">{users}</div>'
                    f'</td></tr>')
    cta_html = f'<div class="cta">{e(cta)}</div>' if cta else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Shadow AI scan: {e(org)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{{font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:#1a1d24;max-width:1040px;margin:32px auto;padding:0 20px}}
h1{{font-size:26px;margin:0}}h2{{font-size:18px;margin-top:32px}}.mut{{color:#667085;font-size:13px}}
.tiles{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:20px 0}}
.tile{{border:1px solid #e4e7ec;border-radius:10px;padding:14px}}.tile b{{font-size:28px;display:block}}
table{{width:100%;border-collapse:collapse}}td,th{{text-align:left;padding:10px 8px;border-bottom:1px solid #eaecf0;vertical-align:top}}
th{{font-size:12px;text-transform:uppercase;color:#667085}}ul{{margin:0;padding-left:18px}}
.lvl{{color:#fff;border-radius:99px;padding:2px 9px;font-size:12px;font-weight:600}}.tag{{background:#fff4e5;color:#b7791f;border-radius:4px;padding:1px 6px;font-size:12px}}
.cta{{margin-top:28px;padding:16px;border-radius:10px;background:#f2f6ff;border:1px solid #c7d7fe}}
@media print{{.tiles{{grid-template-columns:repeat(5,1fr)}}}}</style></head><body>
<h1>Shadow AI scan</h1><div class="mut">{e(org)} · generated {e(result["generated_at"])}
{" · user identities anonymised" if result.get("anonymized") else ""} · {s["oauth_apps_total"]} connected apps reviewed</div>
<div class="tiles">{"".join(f'<div class="tile"><b>{v}</b><span class="mut">{e(k)}</span></div>' for k, v in tiles)}</div>
<h2>AI apps with access to company data</h2>
<table><tr><th>App</th><th>Risk</th><th>What it can reach</th><th>Who connected it</th></tr>{"".join(rows) or
'<tr><td colspan=4>No AI apps found in these grants.</td></tr>'}</table>
<h2>Why this matters</h2><ul>
<li><b>Each of these vendors can read company data without any contract you have reviewed.</b> Under India's DPDP Act a
data fiduciary may engage a data processor only under a valid contract, and RBI expects regulated entities to assess and
oversee third parties that handle their data. An employee clicking "Allow" creates neither.</li>
<li><b>Email and file access is the whole business.</b> A notetaker with full mailbox access sees borrower KYC,
sanction letters and board papers, not just meeting notes.</li>
<li><b>Admin-consented apps apply to everyone</b>, including people who have never used them.</li>
<li><b>Access does not end when the work ends.</b> Grants with offline access keep working until someone revokes them.</li></ul>
<h2>Next steps</h2><ol><li>Revoke apps nobody can justify (Google Admin › Security › API controls; Entra ID › Enterprise
apps).</li><li>Block user consent for high-risk scopes; require admin approval.</li><li>For apps you keep: sign a data
processing agreement and route agent access through a purpose-bound gateway such as ScopeGuard, so each access is tied to
a task and logged.</li></ol>{cta_html}
<p class="mut">This scan read OAuth grant metadata only. It did not read any email or file. AI detection uses a vendor
catalog plus name keywords; "possible AI" entries need a human check. Not legal advice.</p></body></html>"""
