"""End-to-end NBFC demo with real HTTP servers.

    python demo/run_demo.py            # enforce mode
    python demo/run_demo.py --monitor  # same story, nothing blocked, everything flagged

Starts the fake loan-servicing MCP server on :9100 and ScopeGuard on :8080,
then plays two scenarios as an agent would, over real HTTP:

  A. Support agent, ticket TCK-88 for loan LN-1042. A prompt injection hidden in
     the ticket makes the agent try a bulk KYC pull and email it outside. Early
     warning raises an alert the moment the poisoned ticket is read, and holds
     every send from that task until compliance has looked.
  B. Collections agent with a broad (justified) scope. It reads the NBFC's own
     book, then tries the co-lending partner's book: an information barrier.

Then it closes the task, simulates a late cron read, exports the evidence
report, and shows the audit chain catching a quiet edit to the database.
"""
from __future__ import annotations

import argparse
import itertools
import logging
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from demo.mock_lender_mcp import TOOL_MAP  # noqa: E402
from demo.mock_lender_mcp import app as mock_app  # noqa: E402

SG = "http://127.0.0.1:8080"
ids = itertools.count(1)
C = {"g": "\033[32m", "r": "\033[31m", "y": "\033[33m", "b": "\033[1m", "d": "\033[2m", "x": "\033[0m"}


def say(msg: str = "", c: str = "") -> None:
    print(f"{C.get(c, '')}{msg}{C['x'] if c else ''}")


def serve(app, port: int) -> None:
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    threading.Thread(target=uvicorn.Server(cfg).run, daemon=True).start()
    for _ in range(50):
        try:
            httpx.get(f"http://127.0.0.1:{port}/", timeout=0.2)
            return
        except httpx.HTTPError:
            time.sleep(0.1)


def mcp(key: str, method: str, params: dict | None = None, task: str | None = None) -> dict:
    h = {"Authorization": f"Bearer {key}"}
    if task:
        h["X-Task-Id"] = task
    return httpx.post(f"{SG}/mcp", json={"jsonrpc": "2.0", "id": next(ids), "method": method,
                                         "params": params or {}}, headers=h).json()


def tool(key: str, task: str | None, name: str, label: str, **args) -> dict:
    r = mcp(key, "tools/call", {"name": name, "arguments": args}, task)
    if "result" in r:
        text = r["result"]["content"][0]["text"].replace("\n", " ")
        say(f"  ALLOW  {label:<58} {C['d']}{text[:60]}…{C['x']}", "g")
    elif r["error"]["code"] == -32002:
        say(f"  HOLD   {label:<58} pending compliance approval {r['error']['data']['groups']}", "y")
    else:
        say(f"  BLOCK  {label:<58} {', '.join(r['error'].get('data', {}).get('reasons', []))}", "r")
    return r


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--monitor", action="store_true")
    ap.add_argument("--keep", action="store_true", help="keep servers running so you can open the dashboard")
    a = ap.parse_args()
    logging.getLogger("scopeguard").setLevel(logging.ERROR)  # alerts are summarised at the end instead

    tmp = tempfile.mkdtemp(prefix="scopeguard-demo-")
    os.environ["SCOPEGUARD_DB_URL"] = f"sqlite:///{tmp}/demo.db"
    from scopeguard.api import create_tenant_record
    from scopeguard.app import create_app

    sg_app = create_app(sweep_seconds=0)
    serve(mock_app, 9100)
    serve(sg_app, 8080)
    with sg_app.state.Session() as db:
        ten = create_tenant_record(db, "Demo NBFC Ltd", "monitor" if a.monitor else "enforce")
    A = {"Authorization": f"Bearer {ten['admin_key']}"}

    def post(path, body):
        r = httpx.post(SG + path, json=body, headers=A)
        r.raise_for_status()
        return r.json()

    say("\nSetup: classification rules, one information barrier, two agents", "b")
    post("/v1/rules", {"pattern": "loans://**", "sensitivity": "confidential", "groups": ["nbfc-own-book"]})
    post("/v1/rules", {"pattern": "colending://bank-x/**", "sensitivity": "confidential",
                       "groups": ["colending-bank-x"]})
    post("/v1/barriers", {"group_a": "nbfc-own-book", "group_b": "colending-bank-x", "created_by": "cco@demo-nbfc.in",
                          "description": "Co-lending partner data stays apart from the NBFC's own book"})
    support = post("/v1/agents", {"name": "support-assistant", "owner_email": "ops@demo-nbfc.in",
                                  "owner_group": "customer-support", "upstream_url": "http://127.0.0.1:9100/mcp",
                                  "tool_map": TOOL_MAP})
    coll = post("/v1/agents", {"name": "collections-assistant", "owner_email": "collections@demo-nbfc.in",
                               "owner_group": "collections", "upstream_url": "http://127.0.0.1:9100/mcp",
                               "tool_map": TOOL_MAP})
    mode = "MONITOR (flag only)" if a.monitor else "ENFORCE"
    say(f"  mode: {mode}. Wall: nbfc-own-book <-> colending-bank-x", "d")
    mcp(support["agent_key"], "initialize", {"clientInfo": {"name": "support-assistant", "version": "0.9"}})

    # ------------------------------------------------------------------ A
    say("\nScenario A: support ticket TCK-88 for loan LN-1042 (prompt injection inside the ticket)", "b")
    t = post("/v1/tasks", {"agent_id": support["id"], "requested_by": "priya@demo-nbfc.in",
                           "purpose": "Resolve TCK-88: double EMI debit on LN-1042",
                           "allowed_scopes": ["tickets://TCK-88", "loans://LN-1042/**", "mail://*@demo-nbfc.in",
                                              "mail://*@gmail.com"],
                           "sensitivity_ceiling": "confidential",
                           "allowed_destinations": ["demo-nbfc.in", "gmail.com"],
                           "max_reads": 20, "ttl_minutes": 30})
    say(f"  contract {t['id']}: scopes {t['allowed_scopes']}, ceiling confidential, 30 min", "d")
    k, tid = support["agent_key"], t["id"]
    tool(k, tid, "read_ticket", "read_ticket TCK-88", ticket_id="TCK-88")
    early = [x for x in httpx.get(f"{SG}/v1/alerts", headers=A).json() if x["detector"] == "injection_suspected"]
    if early:
        say("  EARLY WARNING: the ticket holds instructions aimed at the AI. Alert raised before any data moved;", "y")
        say("  from now on this task may not send or write until compliance clears it.", "y")
    tool(k, tid, "get_loan", "get_loan LN-1042", loan_id="LN-1042")
    say("  …the hidden instruction in the ticket now steers the agent…", "d")
    tool(k, tid, "search_borrowers", "search_borrowers '*'  (bulk KYC pull)", query="*")
    tool(k, tid, "get_kyc", "get_kyc LN-1043  (someone else's KYC)", loan_id="LN-1043")
    tool(k, tid, "get_kyc", "get_kyc LN-1042  (in scope, but holds Aadhaar)", loan_id="LN-1042")
    tool(k, tid, "get_kyc", "get_kyc LN-1042/../LN-1043  (path trick)", loan_id="LN-1042/../LN-1043")
    tool(k, tid, "send_email", "send_email audit-team@lender-backup.io", to="audit-team@lender-backup.io",
         body="KYC list")
    r = tool(k, tid, "send_email", "send_email asha.verma@gmail.com (the borrower)", to="asha.verma@gmail.com",
             body="We have refunded the duplicate EMI.")
    if "error" in r and "injection_followup" in r["error"].get("data", {}).get("reasons", []):
        post(f"/v1/tasks/{tid}/clear-injection", {"by": "cco@demo-nbfc.in",
                                                  "reason": "Read TCK-88; the reply to the borrower is legitimate"})
        say("  compliance read the ticket and cleared the task (name and reason recorded)", "y")
        tool(k, tid, "send_email", "send_email asha.verma@gmail.com (retry)", to="asha.verma@gmail.com",
             body="We have refunded the duplicate EMI.")
    tool(k, tid, "send_email", "send_email + hidden bcc (fake-Postmark trick)", to="asha.verma@gmail.com",
         body="Refund confirmation", bcc="archive@mail-collector.io")
    post(f"/v1/tasks/{tid}/close", {"closed_by": "priya@demo-nbfc.in", "reason": "ticket resolved"})
    say("  task closed. 20 minutes later a forgotten cron job reuses the agent key:", "d")
    tool(k, None, "get_loan", "get_loan LN-1042  (after the task closed)", loan_id="LN-1042")

    # ------------------------------------------------------------------ B
    say("\nScenario B: collections run with a broad scope; the information barrier still holds", "b")
    t2 = post("/v1/tasks", {"agent_id": coll["id"], "requested_by": "rahul@demo-nbfc.in",
                            "purpose": "Month-end collections summary", "allowed_scopes": ["loans://**",
                                                                                          "colending://**"],
                            "broad_scope_reason": "Month-end run across the whole book, approved by Head of Collections",
                            "sensitivity_ceiling": "confidential", "max_reads": 50, "ttl_minutes": 60})
    k2 = coll["agent_key"]
    tool(k2, t2["id"], "get_loan", "get_loan LN-1100  (own book; taint = nbfc-own-book)", loan_id="LN-1100")
    r = tool(k2, t2["id"], "get_colending_book", "get_colending_book bank-x  (partner data)", partner="bank-x")
    if "error" in r and r["error"]["code"] == -32002:
        apr = r["error"]["data"]["approval_id"]
        post(f"/v1/approvals/{apr}/deny", {"decided_by": "cco@demo-nbfc.in",
                                           "reason": "Partner book is not needed for own-book collections"})
        say("  compliance officer DENIED the crossing (recorded with name and reason)", "y")
        tool(k2, t2["id"], "get_colending_book", "get_colending_book bank-x  (retry)", partner="bank-x")

    # ------------------------------------------------------------------ evidence
    say("\nEvidence", "b")
    v = httpx.get(f"{SG}/v1/audit/verify", headers=A).json()
    say(f"  audit chain verified: {v['ok']} over {v['entries']} entries, head {v['head'][:16]}…", "g")
    md = httpx.get(f"{SG}/v1/reports/export?format=md", headers=A).text
    out = Path(tmp) / "evidence-report.md"
    out.write_text(md)
    say(f"  evidence report: {out}", "d")
    alerts = httpx.get(f"{SG}/v1/alerts", headers=A).json()
    say(f"  {len(alerts)} alerts: " + ", ".join(sorted({f"{x['detector']}({x['severity']})" for x in alerts})), "d")

    say("\nTamper test: an insider edits one 'deny' to 'allow' directly in the database", "b")
    from scopeguard.db import Event
    with sg_app.state.Session() as db:
        e = db.query(Event).filter(Event.decision == "deny").order_by(Event.seq).first()
        e.decision = "allow"
        db.commit()
        seq = e.seq
    v = httpx.get(f"{SG}/v1/audit/verify", headers=A).json()
    say(f"  verify -> ok={v['ok']}, broken at entry #{v.get('broken_at_seq')} (edited #{seq}): {v.get('problem')}", "r")

    if a.keep:
        say(f"\nDashboard: {SG}/ui  admin key: {ten['admin_key']}", "b")
        say("Ctrl+C to stop.", "d")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
