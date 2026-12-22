"""CLI.

    python -m scopeguard init-tenant --name "Acme Finance" [--mode monitor]
    python -m scopeguard serve [--host 0.0.0.0 --port 8080]
    python -m scopeguard verify --tenant ten_...
    python -m scopeguard redteam --admin-key ... --agent-id agt_... --agent-key ...
    python -m scopeguard threats sync | import FILE | brief --tenant ten_...
    python -m scopeguard sectors [--demo] [--sector health]
"""
from __future__ import annotations

import argparse
import json

from .db import make_engine, make_sessionmaker


def main() -> None:
    p = argparse.ArgumentParser(prog="scopeguard")
    sub = p.add_subparsers(dest="cmd", required=True)
    it = sub.add_parser("init-tenant", help="create a tenant and print its admin key once")
    it.add_argument("--name", required=True)
    it.add_argument("--mode", default="monitor", choices=["monitor", "enforce"])
    sv = sub.add_parser("serve")
    sv.add_argument("--host", default="0.0.0.0")  # nosec B104
    sv.add_argument("--port", type=int, default=8080)
    vf = sub.add_parser("verify", help="verify a tenant's audit chain directly from the database")
    vf.add_argument("--tenant", required=True)
    sc = sub.add_parser("shadow-scan", help="find AI apps with OAuth access to Google/Microsoft data (runs offline)")
    sc.add_argument("--google", help="Admin SDK tokens JSON or GAM 'print tokens' CSV")
    sc.add_argument("--microsoft", help="JSON with servicePrincipals, oauth2PermissionGrants, users")
    sc.add_argument("--out", default="shadow-ai-report.html")
    sc.add_argument("--json", dest="json_out", help="also write the raw findings as JSON")
    sc.add_argument("--org", default="Your organisation")
    sc.add_argument("--cta", help="closing line for the report, e.g. who to contact")
    sc.add_argument("--anonymize", action="store_true", help="hash user emails before writing the report")
    sc.add_argument("--include-other", action="store_true", help="list non-AI apps too")
    rt = sub.add_parser("redteam", help="attack an agent's contract with dry-run probes and write a report")
    rt.add_argument("--url", default="http://localhost:8080")
    rt.add_argument("--admin-key", required=True)
    rt.add_argument("--agent-id", required=True)
    rt.add_argument("--agent-key", required=True)
    rt.add_argument("--out", default="redteam-report.md")
    rt.add_argument("--json", dest="json_out")
    tw = sub.add_parser("threats", help="threat feeds: check now, load a file (no internet), or write a brief")
    tw.add_argument("what", choices=["sync", "import", "brief"])
    tw.add_argument("file", nargs="?", help="import: KEV JSON, OSV record(s), or an OSV export zip (malware only)")
    tw.add_argument("--tenant", help="brief: which tenant")
    tw.add_argument("--days", type=int, default=7)
    se = sub.add_parser("sectors", help="list sector packs; --demo shows what each one redacts")
    se.add_argument("--demo", action="store_true", help="redact each sector's sample prompt and print before/after")
    se.add_argument("--sector", help="only this sector")
    a = p.parse_args()

    if a.cmd == "sectors":
        sectors_cmd(a)
        return

    if a.cmd == "redteam":
        from .redteam import main as redteam_main
        raise SystemExit(redteam_main(a))

    if a.cmd == "shadow-scan":
        shadow_scan(a)
        return

    if a.cmd == "serve":
        import uvicorn
        uvicorn.run("scopeguard.app:create_app", factory=True, host=a.host, port=a.port)
        return
    Session = make_sessionmaker(make_engine())
    with Session() as db:
        if a.cmd == "init-tenant":
            from .api import create_tenant_record
            print(json.dumps(create_tenant_record(db, a.name, a.mode), indent=2))
        elif a.cmd == "threats":
            threats(db, a)
        elif a.cmd == "verify":
            from .audit import verify
            print(json.dumps(verify(db, a.tenant), indent=2))


def threats(db, a) -> None:
    from . import threatwatch as tw
    from .db import Tenant
    tw.store_curated(db)
    if a.what == "sync":
        out = tw.sync(db, force=True)
        print(json.dumps(out, indent=2))
        if not any(f["ok"] for f in out.get("feeds", {}).values()):
            raise SystemExit("no feed could be loaded")
    elif a.what == "import":
        if not a.file:
            raise SystemExit("give the file to import")
        print(json.dumps({"imported": tw.import_file(db, a.file), "new_matches": tw.match_all(db)}, indent=2))
    else:
        tenant = db.get(Tenant, a.tenant) if a.tenant else None
        if tenant is None:
            raise SystemExit("give an existing tenant with --tenant")
        print(tw.brief(db, tenant, a.days), end="")


def sectors_cmd(a) -> None:
    from .classify import Vault
    from .sectors import SECTORS
    ids = [a.sector] if a.sector else list(SECTORS)
    for sid in ids:
        if sid not in SECTORS:
            raise SystemExit(f"unknown sector {sid!r}; choose from {', '.join(SECTORS)}")
        s = SECTORS[sid]
        print(f"\n== {s.id}: {s.title}\n   for:    {s.who}\n   data:   {s.data}")
        print(f"   detect: {', '.join(sorted({d.kind for d in s.detectors}))}")
        print(f"   packs:  {', '.join(s.packs)}")
        if a.demo:
            v = Vault(sectors=[sid], regions=["in", "us"])
            print(f"   before: {s.sample}\n   model:  {v.tokenize(s.sample)}")


def shadow_scan(a) -> None:
    import secrets
    from pathlib import Path

    from . import shadow_ai as sa
    if not a.google and not a.microsoft:
        raise SystemExit("give --google and/or --microsoft")
    grants = []
    if a.google:
        grants += sa.parse_google(Path(a.google).read_text(encoding="utf-8-sig"))
    if a.microsoft:
        grants += sa.parse_microsoft(Path(a.microsoft).read_text(encoding="utf-8-sig"))
    result = sa.scan(grants, include_other=a.include_other)
    if a.anonymize:
        result = sa.anonymize(result, secrets.token_hex(8))
    Path(a.out).write_text(sa.to_html(result, a.org, a.cta), encoding="utf-8")
    if a.json_out:
        Path(a.json_out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    s = result["summary"]
    print(f"{s['ai_apps']} AI apps (+{s['possible_ai_apps']} possible) across {s['users_with_ai_apps']} users; "
          f"{s['critical']} critical. Report: {a.out}")


if __name__ == "__main__":
    main()
