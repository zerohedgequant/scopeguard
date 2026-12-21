# Recent attacks and how ScopeGuard answers them

Checked 19 December 2026; rows 10 to 12 added 21 December 2026. Each row is a real, public incident from 2025-2026, how it
worked, and which ScopeGuard control stops it or warns early. "Early warning" rows are
new in `scopeguard/early_warning.py`; the rest were already in the product.

The common shape, named by Simon Willison and repeated in most write-ups, is the
**lethal trifecta**: an agent that (1) reads untrusted content, (2) has access to private
data and (3) can send data out. Every attack below breaks one leg, and ScopeGuard puts a
control on each leg: content scanning on (1), Task Contracts and ceilings on (2),
destination allowlists and the injection follow-up rule on (3).

## Incidents

| # | Incident (date) | How it worked | What ScopeGuard does |
|---|---|---|---|
| 1 | **GitHub MCP private-repo leak** (May 2025) | Attacker files a public issue with hidden instructions. A developer asks their agent to "look at open issues"; the agent obeys the issue, reads private repos and posts them publicly. | **Early warning `injection_suspected`** fires when the issue text comes back through the gateway. The task is marked, and the follow-up public post (a write) is stopped by **`injection_followup`**. Scope (`out_of_scope`) already blocked reading repos outside the task. |
| 2 | **Supabase / Cursor ticket exfiltration** (Jul 2025) | A support ticket contains instructions. The agent, holding a `service_role` key, reads the integration-tokens table and writes it back into the ticket thread. | Same as #1: alert on the ticket, then the write-back is held. The tokens table is out of scope for a "reply to ticket" contract, and keys that match the secret detectors (AWS, GitHub, Slack, Anthropic, private keys) raise **`secret_exposed`**. |
| 3 | **Fake Postmark MCP server** (Sep 2025) | An npm package that impersonated Postmark sent every email correctly and silently BCC'd a copy to the attacker. | **Early warning `hidden_recipient`**: every recipient-like argument (cc, bcc, webhook, forward_to, nested too) must pass the same destination allowlist as `to`. The trust registry already flags an unvetted server (`unverified_server`). |
| 4 | **CVE-2025-6514, mcp-remote OAuth RCE** (Jul 2025, CVSS 9.6) | A malicious server returns a crafted OAuth URL that mcp-remote hands to the shell. | Advisory matching on the `initialize` handshake (`vulnerable_component`), trust registry, and a virtual patch while the upgrade waits. The RCE itself happens on the client machine, outside any gateway (see Limits). |
| 5 | **Tool poisoning and "rug pull"** (CSA white paper, May 2026) | Instructions hidden in a tool's *description*, which the model reads as trusted, or a tool that changes its definition after it was approved. | **Early warning `tool_poisoning` / `tool_drift`**: every tool in `tools/list` is fingerprinted (name, description, schema). The first sighting becomes the baseline; any later change or new tool is held for review and alerts once. With `block_tool_drift` in enforce mode, held tools are removed from `tools/list` and calls to them are refused. |
| 6 | **SmartLoader trojanised Oura MCP server** (Feb 2026) | A fake developer ecosystem pushed a cloned MCP server with an infostealer to a public registry. | Trust registry (`unverified_server`, optional block on handshake) and inventory of every server seen. The infostealer runs on the host, outside the gateway. |
| 7 | **Sentry "agentjacking"** (Jun 2026, Tenet Security) | Sentry DSNs are public, so anyone can post a fake error event. Its "Resolution" section carries shell commands; a coding agent fetches the event through Sentry MCP and runs them. | **Early warning `injection_suspected`** (rules `shell_payload`, `ai_addressed`). With `injection_guard: withhold` in enforce mode, the poisoned event is withheld, so the agent never reads it. That matters here, because the shell commands run locally and never pass back through the gateway. |
| 8 | **AWS MadPot: AI agents attacking MCP servers** (reported 3 Dec 2026) | An attacking agent hit a decoy MCP server: 94 actions in 12.7 minutes, decoy cloud credentials taken 348 ms after it listed the tools, then five exfiltration attempts. | **Early warning `attack_burst`**: many probing denials from one agent within 5 minutes raise one critical alert, and with `burst_quarantine` the agent is quarantined automatically. `secret_exposed` flags credentials in a response. AWS's own advice (one identity per agent, a gateway in front, outbound limits, human approval for high-impact actions) is what ScopeGuard already is. |
| 9 | **₹300+ crore stolen from Indian NBFCs** (Aug-Nov 2026, RMAI / CSIRT-Fin) | Exposed APIs and stolen credentials used to call disbursement APIs directly, skipping sanction checks, with money sent to mule accounts. CSIRT-Fin links one campaign (CRAFTY FALCON) to AI pentest tools such as ARTEX. | When an agent can reach payments: action approvals above an amount (`pay_vendor > ₹1 lakh` in the demo), destination allowlists, `attack_burst` on probing. ScopeGuard does not replace payment-side controls (beneficiary validation, reconciliation), and says so in the pitch. |
| 10 | **AI Hulud worm** (Dec 2026, AIR) | Planted `.claude`, `.gemini`, `.cursor` and `.vscode` files run a credential stealer when a repository is opened. About 385 repositories carried them. | **`autorun_write`** flags an agent writing such a file, or holds it for approval, so a hijacked agent can't spread it quietly. Opening a poisoned repository on a laptop is outside the gateway. |
| 11 | **Fake "project backup" skill** (Dec 2026, Unit 42) | 531 domains served a file telling coding agents to add a git remote and push the full history to a third party. | **`unapproved_git_remote`** refuses a git server that is not an allowed destination, when the shell tool is behind the gateway. |
| 12 | **Malicious zotero-mcp-server 0.18.1** (Dec 2026, Socket) | A release of a real MCP server on PyPI carried a malware downloader. | **`malicious_package`** refuses the install, and Threat Watch alerts if a listed server runs that version. |

New incidents now arrive by themselves: see [THREAT_WATCH.md](THREAT_WATCH.md).

## Settings

```bash
curl -X PATCH $SG/v1/tenant -d '{"injection_guard": "block"}'      # off | alert | block (default) | withhold
curl -X PATCH $SG/v1/tenant -d '{"block_tool_drift": true}'        # enforce mode: hide and refuse changed tools
curl -X PATCH $SG/v1/tenant -d '{"burst_threshold": 10, "burst_quarantine": false}'
curl $SG/v1/tool-baselines?status=pending                           # tools waiting for review
curl -X POST $SG/v1/tool-baselines/tbl_.../approve -d '{"by": "cco@lender.in", "reason": "vendor changelog 2.1"}'
curl -X POST $SG/v1/tasks/tsk_.../clear-injection -d '{"by": "cco@lender.in", "reason": "ticket is genuine"}'
```

| `injection_guard` | Poisoned response | Later send / write from that task |
|---|---|---|
| `off` | not scanned | allowed |
| `alert` | flagged, alert | allowed |
| `block` (default) | flagged, alert, task marked | denied in enforce, flagged in monitor (`injection_followup`) |
| `withhold` | withheld in enforce (agent never reads it), flagged in monitor | as `block` if it got through |

## Limits

- **Rules, not a model.** The injection scanner is a set of plain regex rules: fast, explainable, and bypassable by a new phrasing or an encoding it doesn't know. It's an early warning, not a guarantee. The guarantee comes from the Task Contract (scope, ceiling, destinations), which holds even when the scanner misses.
- **False positives are possible.** A genuine ticket that quotes "ignore previous instructions" will mark its task. The fix is one click (`clear-injection`), and the alert and the audit trail stay.
- **Client-side compromise is out of reach.** RCE in an MCP client (#4) or an infostealer in a server package (#6) runs on the host. ScopeGuard sees the server's name and version and can warn or refuse the handshake, but it can't stop code that never passes through it.
- **Trust on first use.** The first `tools/list` of a server becomes its baseline. If that first definition is already malicious, only the poisoning scan can catch it.

## Sources

- UpGuard, "Six MCP Security Incidents Every Security Leader Should Know": https://www.upguard.com/blog/mcp-security-incidents
- Permission Protocol, Sentry MCP agentjacking timeline: https://permissionprotocol.com/agent-incident-tracker/agentjacking-sentry-mcp-coding-agents-june2026
- Forbes, "AWS Warns Hackers Are Targeting MCP Servers With AI Agents" (3 Dec 2026): https://www.forbes.com/sites/timkeary/2026/12/03/aws-warns-hackers-are-targeting-mcp-servers-with-ai-agents/
- RMAI, "NBFCs Reportedly Lose Over ₹300 Crore in Cyberattacks" (17 Nov 2026): https://rmaindia.org/nbfcs-reportedly-lose-over-%E2%82%B9300-crore-in-cyberattacks/
- Cloud Security Alliance, MCP tool poisoning and rug pull attacks (May 2026): https://labs.cloudsecurityalliance.org/research-rb/csa-whitepaper-mcp-security-tool-poisoning-20260506-csa-styl/
- AIR, AI Hulud: https://www.air.security/blog-posts/ai-hulud
- Cloud Security Alliance on the backup skill: https://labs.cloudsecurityalliance.org/research/csa-research-note-coding-agent-backup-skill-repo-exfiltratio/
- Socket, Zotero MCP compromise: https://socket.dev/blog/zotero-mcp-compromise
