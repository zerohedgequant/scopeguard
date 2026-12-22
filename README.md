# ScopeGuard

**Purpose-bound access control and tamper-evident audit for AI agents.**

IAM checks whether an agent *can* read something. ScopeGuard checks whether it *should*, for this task, right now, and keeps a record you can prove to an auditor.

ScopeGuard sits between AI agents and their MCP tool servers as a self-hosted gateway. Every tool call is checked against a **Task Contract** (purpose, allowed scopes, sensitivity ceiling, allowed destinations, read budget, expiry) and against your **information barriers**. Each decision goes into a per-tenant **hash-chained audit log**.

Built for any company whose AI agents touch customer data. Sector packs add the identifiers, starter rules, walls and regulation mappings for lending, healthcare, insurance, e-commerce and retail, telecom, HR and payroll, and SaaS (see [docs/SECTORS.md](docs/SECTORS.md)), with DPDP and CERT-In as the base for everyone in India. Country packs cover the US, UK, EU, Singapore and the UAE (see [docs/REGIONS.md](docs/REGIONS.md)). It runs inside your own network, and none of your data leaves it. (It downloads public threat feeds; set `SCOPEGUARD_THREAT_FEEDS=off` to stop that.)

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
| Inventory | Server and client name and version from the MCP `initialize` handshake, matched against advisories and the trust registry. |

| **LLM proxy** | An OpenAI/Anthropic-compatible endpoint. Aadhaar, PAN, account numbers, card, phone and email become `<PAN_1>`-style placeholders before the prompt leaves, and the reply gets the real values back (streaming too). Provider keys stay on ScopeGuard. |
| **Shadow AI scan** | An offline scan of Google Workspace / Microsoft 365 OAuth grants. It lists every AI app that can reach company data, how far it reaches, and who connected it. |

| Sector packs | `POST /v1/sectors/{lending|health|insurance|retail|telecom|hr|saas}/apply` turns on that sector's detectors (ABHA, diagnosis codes, policy and claim numbers, CVV, GSTIN, IMEI, ICCID, UAN, salaries, API keys …), adds starter rules and walls, and `?framework=sector` builds the evidence pack for the tenant's sectors. `python -m scopeguard sectors --demo` shows what each one redacts. |
| Name redaction | Personal names are tokenized in LLM prompts, using context rules (Borrower:, Patient:, Policyholder:, Ship to:, Smt., Dear …) plus Presidio NER when it is installed (`pip install ".[ner]"`). |
| Role keys | `POST /v1/keys` issues admin, compliance, analyst and auditor keys. The full permission table is at the top of `api.py`, and every admin action records which key made it. |
| Slack approvals | Wall-crossing requests post Approve and Deny buttons. `POST /slack/actions` verifies Slack's signature and rejects replays. |
| Country PII packs | `PATCH /v1/tenant {"pii_regions": ["in", "eu", "uk"]}` turns on national-ID detectors per market: SSN and ABA routing (US), NINO and NHS number (UK), DNI/NIE, NIR, codice fiscale, BSN (EU), NRIC (Singapore), Emirates ID (UAE). IBAN (mod 97), cards and `+country` phones are always on. Each ID is checked with its own check digit where it has one. |
| Regulation packs | `GET /v1/reports/compliance?framework=rbi-itgov|rbi-outsourcing|dpdp|cert-in|irdai-cyber|abdm-hdmp|pci-dss|telecom-cyber|sebi-cscrf|gdpr|eu-ai-act|soc2|hipaa|mas-airm|iso42001|sector|all&format=md` maps ScopeGuard evidence to each framework's control themes and gives each one a status: evidenced, partial or gap. |
| Identity sync | SCIM 2.0 for Okta and Entra ID at `/scim/v2`. Directory groups drive walls, and a leaver's agents are quarantined automatically. See [docs/IDENTITY.md](docs/IDENTITY.md). |
| Kubernetes | A hardened Helm chart in `deploy/helm/scopeguard`. See [docs/DEPLOY.md](docs/DEPLOY.md). |
| Restricted list / MNPI | `POST /v1/restricted-list` takes tickers, companies, deal codes and people. A hit in content (not just the path) puts that content behind walls. Once a task has read MNPI, it can't send outside `internal_domains` or call a `trading` tool. Deal codes in LLM prompts are blocked. |
| Action approvals | Mark a tool `"approval": true` or `{"arg": "amount", "gt": 100000}` in the tool map. That exact call then waits for a named approver (API, dashboard or Slack). An approval covers one use only, and it applies even in monitor mode. |
| Permission-aware RAG | `POST /v1/rag/filter` (SDK: `agent.filter_chunks`) drops retrieved chunks the task may not see (scope, ceiling, walls, restricted names) before they reach the model. |
| Upgrades | Additive schema changes are applied automatically at startup, so existing data is kept. |

## LLM proxy (for firms that don't use MCP)

Change only the base URL and use a ScopeGuard agent key as the API key:

```python
from openai import OpenAI
client = OpenAI(base_url="http://scopeguard:8080/llm/openai/v1", api_key="sg_agent_...")

import anthropic
client = anthropic.Anthropic(base_url="http://scopeguard:8080/llm/anthropic", api_key="sg_agent_...")
```

On the server, set `SCOPEGUARD_OPENAI_API_KEY` and/or `SCOPEGUARD_ANTHROPIC_API_KEY`. For Gemini, Azure OpenAI or a local vLLM, point `SCOPEGUARD_OPENAI_BASE_URL` at its OpenAI-compatible endpoint. `PATCH /v1/tenant {"llm_mode": ...}` picks one of three modes:

- `tokenize` (default): redact, then restore values in the reply.
- `mask`: the reply stays masked.
- `off`: pass through, but count what would have been redacted.

```bash
python demo/llm_proxy_demo.py   # shows: what the app sent / what the model saw / what came back / the audit entry
```

## Shadow AI scan (free lead magnet)

```bash
python -m scopeguard shadow-scan --google google_tokens.csv --microsoft m365.json --org "Acme Finance" --out report.html
```

Export steps and how to read the report: [docs/SHADOW_AI_SCAN.md](docs/SHADOW_AI_SCAN.md).

## Red-team your agent (assume breach)

```bash
python -m scopeguard redteam --admin-key sg_admin_... --agent-id agt_... --agent-key sg_agent_... --out redteam-report.md
```

It reads the agent's tool map and tries what a hijacked agent would: another borrower's record, `../` in an argument, a cloud-metadata URL, a bulk `*` query, mail to an outside or look-alike domain, a blown read budget, a closed task, an undeclared tool, an unapproved high-value payment. Every probe is a **dry run**: judged and written to the audit log, never forwarded to the tool, never paged. The exit code is non-zero if anything is missed, so it can run in CI. Sample: [demo/sample_exports/redteam-report.md](demo/sample_exports/redteam-report.md).

## MCP advisories and trust registry

```bash
curl -X POST  $SG/v1/advisories     -H "Authorization: Bearer $ADMIN" -d @demo/feeds/osv-demo.json
curl -X PUT   $SG/v1/trust-registry -H "Authorization: Bearer $ADMIN" -d @demo/feeds/trust-registry-demo.json
curl          $SG/v1/exposures      -H "Authorization: Bearer $ADMIN"
```

Advisories use the OSV format (GitHub, npm and PyPI feeds import as-is). On every MCP `initialize`, the server's name and version are checked against both: a covered version raises a `vulnerable_component` alert, an unknown or unvetted server raises `unverified_server`. To refuse unverified servers outright, set `block_unverified_servers` in enforce mode. Both demo feeds are synthetic.

## Virtual patches (patch-lag shielding)

An advisory says the MCP server you run is vulnerable, and the vendor fix will take weeks to get through change control. A virtual patch blocks the exploit path at the gateway meanwhile.

```bash
curl -X POST $SG/v1/patches/from-advisory -d '{"advisory_id": "SGA-DEMO-2026-0001", "tool": "search_borrowers"}'  # draft
curl -X POST $SG/v1/patches/vp_.../replay                                  # what would it have blocked in the last 30 days?
curl -X POST $SG/v1/patches/vp_.../state  -d '{"state": "shadow"}'         # log matches, block nothing
curl -X POST $SG/v1/patches/vp_.../state  -d '{"state": "active", "ttl_days": 7}'
curl         $SG/v1/patch-lag                                              # exposed vs shielded, days open
```

- Patches are **restrict-only**: they can deny or flag a call, never allow one.
- Every patch must be narrow (a server, a tool or a URI glob), and regexes are checked for catastrophic backtracking.
- A patch moves draft → shadow → active. Activation needs a replay in the last 24 hours, and an active patch always expires (30 days at most).
- A **tripwire** fires when a patch blocks more than `max_blocks_per_hour`. It either pages a human (`on_trip: alert`) or steps the patch back to shadow (`rollback`).
- With `use_model: true` and `SCOPEGUARD_DRAFT_MODEL` set, a Claude model proposes a narrower rule from the advisory text (`pip install ".[drafter]"`). Its answer goes through the same validator, lands as a draft with `on_trip: rollback`, and a person still replays and activates it.

## Early warning (attacks seen in 2025-2026)

ScopeGuard watches for an attack while it is being set up, not only when data is about to leave. Every check comes from a real incident; [docs/THREATS.md](docs/THREATS.md) maps each one (GitHub MCP, Supabase, fake Postmark, Sentry agentjacking, AWS MadPot, the NBFC disbursement frauds) to the control that answers it.

- **Poisoned content.** Every tool response is scanned for text written to steer an AI ("note to AI assistant", "ignore previous instructions", `curl | sh`, invisible Unicode). A hit raises an alert at once and marks the task: it may not send or write again until compliance clears it (`POST /v1/tasks/{id}/clear-injection`). `injection_guard: withhold` goes further and withholds the poisoned response in enforce mode.
- **Tool rug pull and poisoning.** Every tool in `tools/list` is fingerprinted. A new tool, a changed description or schema, or instructions hidden in a description alert once and wait in `GET /v1/tool-baselines?status=pending`. With `block_tool_drift` (enforce), held tools are hidden and refused until approved.
- **Hidden recipients.** cc, bcc, webhook and similar arguments of a send must pass the same allowlist as `to`.
- **Probing bursts.** Many probing denials from one agent in 5 minutes raise one critical alert, and can quarantine it (`burst_quarantine`).
- **Secrets in responses.** API keys and private keys in what a tool returns raise an alert, even when the ceiling lets them through.

## Threat Watch (live attack feed)

ScopeGuard checks public feeds every hour for new attacks: CISA's list of exploited flaws, packages reported as malware on npm and PyPI, and security news. Each report gets a plain verdict (blocks it, limits damage, early warning, not covered), and you are alerted when one touches something you listed. Agents are refused installs of reported malware, and six **protection packs** switch on the matching settings in one step. What you run is never sent out. See [docs/THREAT_WATCH.md](docs/THREAT_WATCH.md).

```bash
curl -X POST $SG/v1/stack -d '[{"vendor": "VMware", "product": "vCenter Server", "owner": "infra@lender.in"}]'
curl $SG/v1/threat-matches?status=open
curl $SG/v1/threat-watch/brief?days=7
```

## Company check and security analyst (the whole company, not only AI agents)

Six checks on ordinary systems and people, in one list of findings that says what is wrong, why it matters and how to fix it:

| Area | You give | It finds |
|---|---|---|
| Staff accounts | Microsoft 365 or Google user export | admins with only a password, unused accounts, people who left |
| Email and website | your domain names | fake email in your name (SPF, DMARC), certificate problems; re-checked daily |
| Software you build | lock file or SBOM | known flaws and malware, the release that fixes them, whether attackers use them now |
| Basic safeguards | ten answers | missing backups, updates, endpoint protection, payment checks |
| Sign-in attacks | sign-in log | password guessing and spraying, MFA fatigue, attackers who got in |
| Website attacks | access log | leaked files, web shells, exploit attempts, password guessing |

The **analyst** connects the findings and proposes a plan. By default it uses fixed rules and nothing leaves the server. With `analyst_mode: model` a Claude model investigates with read-only lookups. A person approves every step. See [docs/COMPANY_CHECK.md](docs/COMPANY_CHECK.md), including what it does not cover.

## Run the demo (2 minutes)

```bash
pip install -e ".[dev]"
python demo/run_demo.py          # enforce mode
python demo/run_demo.py --monitor
python demo/run_demo.py --keep   # then open http://127.0.0.1:8080/ui with the printed admin key
```

It plays out an NBFC support ticket in which a prompt injection tries a bulk KYC pull and an email to an outside address. It then runs a collections job that runs into the co-lending wall, does a post-task cron read, exports evidence and runs a tamper test.

## Self-host

Quick local trial (SQLite, plain HTTP, built from source):

```bash
docker compose up -d
docker compose exec scopeguard python -m scopeguard init-tenant --name "My NBFC"   # prints admin key once
```

Production: signed release images and the Helm chart are published to GHCR on every `v*` tag ([docs/RELEASING.md](docs/RELEASING.md)). Single VM with Postgres, TLS and backups: [docs/OPERATIONS.md](docs/OPERATIONS.md). Kubernetes: [docs/DEPLOY.md](docs/DEPLOY.md). Company launch checklist (domain, email, GitHub settings, costs): [docs/LAUNCH.md](docs/LAUNCH.md). Vulnerability reports: [SECURITY.md](SECURITY.md).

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

## Go-to-market kit

Outreach emails, a partner pitch, contract starter drafts (lawyer review needed), a security-assurance roadmap, the Slack app manifest and a landing page are in [docs/gtm/](docs/gtm/README.md).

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
  redteam.py    assume-breach probe suite (dry runs) and its report
  advisories.py OSV advisory matching, exposures, MCP server trust registry
  vpatch.py     virtual patches: validation, lifecycle, replay, tripwire, patch-lag
  early_warning.py  prompt-injection scan, tool rug-pull fingerprints, hidden recipients, probing bursts
  sweeper.py    expiry and stale approvals
  report.py     evidence report
  llm_proxy.py  OpenAI/Anthropic-compatible proxy with PII tokenization
  shadow_ai.py  OAuth-grant scanner and HTML report
  sdk.py        Python SDK
  ui.py         dashboard (single HTML page)
demo/           fake NBFC MCP server, fake model provider, sample OAuth exports, narrated demos
tests/          51 tests: policy, classifier, chain tampering, gateway, LLM proxy (incl. streaming), shadow scan, tenant isolation
docs/           DECISIONS.md, LEARN.md (concepts and exercises), RELEASING, OPERATIONS, LAUNCH
deploy/         helm/ (Kubernetes), compose/ (production single VM), slack/
scripts/        check_version.py (release guard)
```

## Honest limits

- It blocks only what passes through the gateway or SDK. Anything else is detect-only, from imported logs.
- Classification has false positives and negatives. Path rules are the main control, and content detection is a second net.
- The prompt-injection scanner is rules, not a model: a new phrasing can slip past it. It is an early warning; the Task Contract is what still holds when it misses.
- The hash chain makes edits *evident*, not impossible. Publish `/v1/audit/head` somewhere the DB admin can't edit.
- Not legal advice. Map these controls to DPDP, CERT-In and sector duties with the customer's compliance team.
