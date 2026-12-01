"""CLI.

    python -m scopeguard init-tenant --name "Acme Finance" [--mode monitor]
    python -m scopeguard serve [--host 0.0.0.0 --port 8080]
    python -m scopeguard verify --tenant ten_...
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
    sv.add_argument("--host", default="0.0.0.0")
    sv.add_argument("--port", type=int, default=8080)
    vf = sub.add_parser("verify", help="verify a tenant's audit chain directly from the database")
    vf.add_argument("--tenant", required=True)
    a = p.parse_args()

    if a.cmd == "serve":
        import uvicorn
        uvicorn.run("scopeguard.app:create_app", factory=True, host=a.host, port=a.port)
        return
    Session = make_sessionmaker(make_engine())
    with Session() as db:
        if a.cmd == "init-tenant":
            from .api import create_tenant_record
            print(json.dumps(create_tenant_record(db, a.name, a.mode), indent=2))
        elif a.cmd == "verify":
            from .audit import verify
            print(json.dumps(verify(db, a.tenant), indent=2))


if __name__ == "__main__":
    main()
