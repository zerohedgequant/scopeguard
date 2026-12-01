# ScopeGuard

**Purpose-bound access control and tamper-evident audit for AI agents.**

IAM checks whether an agent *can* read something. ScopeGuard checks whether it *should*, for this task, right now, and keeps a record you can prove to an auditor.

ScopeGuard sits between AI agents and their MCP tool servers as a self-hosted gateway. Every tool call is checked against a **Task Contract** (purpose, allowed scopes, sensitivity ceiling, allowed destinations, read budget, expiry) and against your **information barriers**. Each decision goes into a per-tenant **hash-chained audit log**.

Built for RBI-regulated lenders (NBFCs, HFCs, fintech lenders) and DPDP duties. It runs inside your own network, and no data leaves it.

![dashboard](docs/dashboard.png)

## What the MVP does

| Capability | How |
|---|---|
| MCP gateway | JSON-RPC proxy (Streamable HTTP, JSON or SSE upstream). Guards `tools/call` and `resources/read` and passes everything else through. |
| Task Contracts | Scopes as segment-aware globs (`loans://LN-1042/**`), a ceiling, destinations, `max_reads` and a TTL. Whole-system scopes need a written reason. |
| Classification | Path rules, plus content detectors with checksums: Aadhaar (Verhoeff), card (Luhn), PAN, IFSC, UPI, email, phone and secrets. Only redacted snippets and hashes are stored. |
| Response inspection | If a tool's *answer* holds data above the ceiling, ScopeGuard withholds it, even when the request was in scope. |
| Information barriers | Owner-vs-resource and in-task taint mixing. Compliance can approve or deny a crossing, with a reason and an expiry. |
| Post-task access | Closed or expired tasks still block, and a sweeper closes expired ones. You can import SaaS/core-banking logs as detect-only evidence. |
| Audit | A SHA-256 hash chain per tenant. `GET /v1/audit/verify` names the first broken entry, and `GET /v1/audit/head` gives a checkpoint to publish. |
| Evidence | `GET /v1/reports/export?format=md|csv|json` returns chain status, walls, approvals, contracts, alerts and decisions. |
| Alerts | Risk score = severity × sensitivity × binding confidence, deduped over 15 min, optionally sent to a Slack webhook. |
| Modes | `monitor` (flag only, for the pilot) or `enforce` (block). |
| Inventory | Server and client name and version from the MCP `initialize` handshake, which later feeds patch-lag work. |

Not in the MVP (see the blueprint): AI virtual patching, patch-lag defense, Presidio NER, LLM triage, SSO, Postgres RLS.

## Run the demo (2 minutes)

```bash
pip install -e ".[dev]"
python demo/run_demo.py          # enforce mode
python demo/run_demo.py --monitor
python demo/run_demo.py --keep   # then open http://127.0.0.1:8080/ui with the printed admin key
```

It plays out an NBFC support ticket in which a prompt injection tries a bulk KYC pull and an email to an outside address. It then runs a collections job that runs into the co-lending wall, does a post-task cron read, exports evidence and runs a tamper test.

## Self-host

```bash
docker compose up -d
docker compose exec scopeguard python -m scopeguard init-tenant --name "My NBFC"   # prints admin key once
```

1. Set `SCOPEGUARD_UPSTREAM_ALLOWLIST` to the hosts of your MCP tool servers.
2. `POST /v1/rules`: classification rules, for example `loans://**/kyc` set to restricted.
3. `POST /v1/barriers`: walls, for example `nbfc-own-book` and `colending-bank-x`.
4. `POST /v1/agents` with `upstream_url` and a `tool_map`. This returns an agent key, shown once.
5. Point the agent's MCP client at `http://scopeguard:8080/mcp` with `Authorization: Bearer <agent key>`.
6. `POST /v1/tasks` for each job. The agent sends `X-Task-Id`.

### Tool map

A tool map tells the gateway which resource each tool touches:

```json
{
  "get_kyc":    {"action": "read", "uri": "loans://{loan_id}/kyc"},
  "send_email": {"action": "send", "uri": "mail://{to}", "destination_arg": "to"}
}
```

Argument values are percent-encoded before they go into the template, so `loan_id="LN-1042/../LN-9"` cannot leave the scope.

### Non-MCP agents: Python SDK

```python
import scopeguard.sdk as sg
admin, agent = sg.Admin(URL, admin_key), sg.Agent(URL, agent_key)
with admin.task(agent_id, purpose="TCK-88", scopes=["loans://LN-1042/**"],
                requested_by="ops@nbfc.in", ceiling="confidential") as task:
    @agent.guard(action="read", uri="loans://{loan_id}/record", task=task)
    def read_loan(loan_id): ...
```

## Layout

```
scopeguard/
  policy.py     pure decision engine (no I/O), so it is easy to test
  classify.py   detectors, checksums, redaction, segment-aware globs
  audit.py      hash chain: append, verify, head
  engine.py     glue: keys, resource resolution, task binding, recording
  gateway.py    MCP proxy, SSRF guard, response inspection, inventory
  api.py        control-plane REST API
  alerts.py     scoring, dedupe, Slack
  sweeper.py    expiry and stale approvals
  report.py     evidence report
  sdk.py        Python SDK
  ui.py         dashboard (single HTML page)
demo/           fake NBFC MCP server and narrated demo
tests/          36 tests: policy, classifier, chain tampering, gateway end to end, tenant isolation
docs/           DECISIONS.md, LEARN.md (concepts and exercises)
```

## Honest limits

- It blocks only what passes through the gateway or SDK. Anything else is detect-only, from imported logs.
- Classification has false positives and negatives. Path rules are the main control, and content detection is a second net.
- The hash chain makes edits *evident*, not impossible. Publish `/v1/audit/head` somewhere the DB admin can't edit.
- Not legal advice. Map these controls to RBI and DPDP duties with the customer's compliance team.
