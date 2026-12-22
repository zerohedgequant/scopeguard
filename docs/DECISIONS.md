# Design decisions

This is a running log of why things are the way they are. Add new entries at the bottom.

## 1. Self-hosted single process, SQLite by default
NBFCs rarely let a startup's cloud sit in the path of borrower data (RBI outsourcing and IT-governance directions, data localisation). So the pilot runs as **one container inside the lender's network**, with one SQLite file on a volume. Set `SCOPEGUARD_DB_URL=postgresql://...` once volume or HA needs it, since the models are plain SQLAlchemy. Redis, queues and workers from the blueprint wait until a customer actually needs that scale.

## 2. Policy engine is pure
`policy.evaluate()` takes plain dataclasses and returns a `Decision`, with no DB and no network. That gives three things: it runs inline in about 1 ms, every rule has a unit test with no fixtures, and an auditor or pen-tester can read one ~150-line file to see exactly what is enforced.

## 3. Segment-aware globs, not `fnmatch`
With `fnmatch`, `*` matches `/`, so `loans://LN-1042/*` would also match `loans://LN-1042/x/../../LN-9999/kyc`. In our globs `*` stays inside one segment and `**` crosses segments. Any URI with a `..` or `.` segment is flagged `suspicious_uri`.

## 4. Tool arguments are percent-encoded into URI templates
The agent, or whoever injected text into it, controls tool arguments. If `loan_id="LN-1042/../LN-9"` were pasted raw into `loans://{loan_id}/kyc`, the attacker would control the URI the scope check sees. Encoding turns `/` into `%2F`, so the value stays inside one segment.

## 5. Approval only when a wall is the *only* problem
Out-of-scope, too-sensitive or post-task accesses are a plain deny. If a prompt-injected agent could page the compliance officer for approval, that would turn into an attack on the officer's attention. A wall crossing on its own can be legitimate (the analyst really was cleared), so it goes to approval. Once a crossing is denied, retries in the same task are denied without asking again.

## 6. Taint grows only on accesses that happened
A denied read put no data into the agent's context, so it does not add a group to the taint set. Otherwise one blocked attempt would poison the rest of a legitimate task.

## 7. Response inspection
Path rules can be wrong, for example when someone files KYC under `/record`. After the tool answers, the gateway classifies the content. If the content is above the ceiling, it withholds the answer (in enforce mode) and caches the tag, so the next call is blocked *before* it reaches the tool server.

## 8. One chain for accesses and admin actions
Task opened, barrier created, approval granted and mode switched all live in the same hash chain as agent accesses. An auditor sees the decision and the accesses it allowed in one ordered sequence, and an insider can't quietly back-date an approval.

## 9. SHA-256 for API keys, not bcrypt
Keys are 256-bit random values. bcrypt exists to slow down guessing of *low-entropy* human passwords, and nobody can guess a 256-bit key. A fast hash keeps per-call auth under a millisecond, and we still never store the key itself.

## 10. SSRF: allowlist plus always block link-local
A self-hosted gateway must reach internal tool servers on private IPs, so we can't block RFC 1918 ranges the way a SaaS would. Upstreams must be on `SCOPEGUARD_UPSTREAM_ALLOWLIST`, and link-local addresses (including the 169.254.169.254 cloud metadata service) are always refused.

## 11. Whole-system scopes need a reason
`loans://**` is allowed only with `broad_scope_reason` (10+ characters), which is written to the audit chain. Broad access stays possible but is always justified on the record. Walls still apply inside a broad scope.

## 12. LLM proxy: tokenize, don't just mask
`<PAN_1>` instead of `[PAN]`, with the same value always getting the same placeholder within one request. The model can still reason ("<PAN_1> appears on both the loan and the guarantor form") and the reply comes back with real values. The map lives in memory for one request and is never stored. `mask` mode is there for teams that don't want real values in replies at all.

## 13. Provider keys live on ScopeGuard, not in apps
Apps authenticate to the proxy with their ScopeGuard agent key, and the proxy adds the real OpenAI/Anthropic key. A leaked app config then leaks nothing usable outside the network, every model call is attributable to an agent, and rotating the provider key is one change.

## 14. Streaming restore with a hold-back buffer
Streams arrive in fragments, so `<PAN_1>` can arrive as `<PA` + `N_1>`. The restorer holds back any tail that could still be the start of a placeholder (up to 24 characters of `<`, capitals, digits and `_`) and releases it once it completes or clearly isn't one. Each SSE event is rewritten whole, so event names stay intact for the SDKs.

## 15. IFSC is not redacted for the model
An IFSC names a bank branch, not a person, and the model needs it ("HDFC salary account"). Only confidential-and-above detectors are tokenized. Personal names are not caught yet. That needs NER (Presidio), the next classifier layer.

## 16. Shadow AI scan runs offline on exports
No OAuth app of ours asks for admin consent. That would be a hard ask for a first contact and a trust problem for a security vendor. The admin exports grants with tools they already trust (GAM, Graph PowerShell) and runs the scan locally. `--anonymize` hashes user emails so the report can be shared with us or an audit partner without personal data.

## 17. Names: rules plus Presidio, only on the LLM path
Name detection runs when the LLM proxy tokenizes a prompt. It does not run in access-time classification, because "Dear Priya" should not make a meeting note confidential. Context rules (labels, honorifics) need no extra install and suit Indian lending text. Presidio adds statistical NER when installed. Neither catches every name, which is why it is a second net behind scopes.

## 18. Roles as one readable table
`PERMISSIONS` in `api.py` is the single source of truth: first match wins, and anything unlisted is admin-only. An analyst can quarantine an agent (stop the bleeding) but cannot release it. Compliance owns walls, rules and approvals. Auditors can only read and verify. The audit log keeps both the name a caller *claims* (`decided_by`) and the key that *made* the call (`via_key`).

## 19. Slack buttons verified by signature, not by network
The `/slack/actions` endpoint must be reachable from Slack, so anyone can reach it. It trusts a click only if the HMAC signature matches the tenant's signing secret and the timestamp is under 5 minutes old, which stops replays.

## 20. Additive auto-migration instead of Alembic (for now)
Every schema change so far adds a column. On startup, missing columns are added with their defaults. Renames or drops will need Alembic.

## 21. Regulation packs summarise themes and never quote clauses
Each pack lists control *themes* in plain words and fills them from live data. Clause numbers appear only where we are sure (DPDP Act s.8(2), s.8(5)). Quoting a regulation wrongly in an evidence report is worse than not quoting it, so every pack says to check against the current text. A "gap" status is deliberate and useful: it tells the CCO what to evidence elsewhere.

## 22. SCIM, not an Okta/Entra API client
With SCIM the IdP pushes changes to us the moment HR acts. Polling would leave a leaver's agents running for hours, and it would need us to hold read credentials to the directory. SCIM keys get their own role and can't call anything else.

## 23. Helm chart: one writer, keep the volume
The chart pins one replica with a `Recreate` rollout and marks the PVC `keep`. Availability matters less than never forking or deleting the audit chain. Scaling out means moving to Postgres with row locks first.

## 24. Walls on content, not just folders
Deal files are often saved in the wrong folder. The restricted list (deal codes, tickers, names) is matched against what a tool *returns*. A hit puts that content into the term's group, and the response is withheld if that crosses a wall given the task's taint. Tickers match case-sensitively as whole words ("ZENITH", not "zenith" in a URL). Names and code words match case-insensitively.

## 25. MNPI is sticky for the task
After a task reads MNPI, no send may leave the firm's `internal_domains` and no `trading` tool may run, for the rest of the task. That is stricter than the task's own destination allowlist, because inside information leaking through a "legitimate" channel is still a leak. Compliance can't approve it from inside ScopeGuard. The fix is a new task without the MNPI read.

## 26. Action approvals are per call and single use
An approval is bound to a hash of the tool name plus its exact arguments. Approving "pay acme ₹7.5 lakh" doesn't approve ₹7.6 lakh, and doesn't approve the same payment twice. It also applies in monitor mode, because the firm configured it explicitly for that tool.

## 27. RAG filter evaluates chunks in order and charges no read budget
Retrieval returns many chunks at once. Admitting chunk 1 grows the taint set, so chunk 3 can then be dropped as a wall crossing, the same as two sequential reads. Charging `max_reads` per chunk would exhaust the budget on one query, so the call is logged once with kept and dropped lists.

## 28. Red-team probes are dry runs, bound only by explicit task id
An assume-breach test that really called `send_email` to an outside address would be the breach. So a red-team task makes the gateway judge and log each call exactly as usual, then answer itself: nothing is forwarded, no approval request is opened, nobody is paged. Two guards keep this from becoming a hole. First, red-team tasks are never picked up by implicit task binding, so live traffic from the same agent can't fall into a dry run. Second, the `X-ScopeGuard-Redteam` header only counts when it names an open red-team task of the *same* agent, so a hijacked agent can't use it to test the policy quietly. Probes that depend on what a tool returns (ceiling, withholding, MNPI) stay in the mock-server tests.

## 29. OSV for advisories, matched on the handshake
OSV is the format GitHub, npm and PyPI advisories already use, so a feed can be imported as-is or written by hand. The MCP `initialize` handshake tells us each server's name and version, and that is when we check. An npm package name rarely equals the `serverInfo.name` a server reports, so an advisory can list `server_names` to match too. A version string we can't parse only matches an explicit `versions` entry: guessing either way would be wrong.

## 30. Trust registry: off until loaded, flag before block
With no registry loaded, the check is off, because a pilot shouldn't fail on day one for want of a list. Once loaded, an unknown server or an unvetted version raises a high alert. Refusing the handshake needs both enforce mode and `block_unverified_servers`. Refusing `initialize` is cleaner than blocking each later call, since the agent learns at once that the server isn't usable.

## 31. Virtual patches are restrict-only and narrow
A patch is written in a hurry, often from an advisory nobody has fully read, so the rule format makes the dangerous mistakes impossible rather than unlikely. There is no "allow" effect, so a patch can only shrink what a contract permits. A patch must name a server, a specific tool or a URI glob: stopping an agent outright is quarantine, which has its own audit trail. Regexes are capped at 200 characters and checked for nested quantifiers and backreferences, and the subject is cut to 10 kB, because a backtracking regex on the hot path would take the gateway down for everyone.

## 32. Replay before activation, and every active patch expires
Replay runs the rule over the last N days of stored tool calls. It reports what the rule would have matched, and more usefully what was *allowed* then and would be blocked now: those are the likely false positives. Events store the mapped URI, not raw arguments, so replay tests the pattern against each decoded URI segment, and says so in its output. Activation needs a replay in the last 24 hours (or an explicit, audited `force`). Every active patch expires within 30 days, because a forgotten patch turns into an unexplained outage months later. An active patch blocks in monitor mode too, since someone switched it on deliberately, as with action approvals.

## 33. The tripwire defaults to paging, not rolling back
Automatic rollback when a patch blocks too much sounds safe, but it hands an attacker a switch: flood the exploit until the shield turns itself off. So a patch a human wrote defaults to `on_trip: alert` and keeps blocking. A patch a model drafted defaults to `rollback`, because there the bigger risk is that the rule is wrong. Either way the trip is an alert and an audit entry.

## 34. The model drafts, the validator and a human decide
The advisory text is untrusted input (anyone can file one), and a model reading it can be steered. So the model only fills four fields (tool, argument, regex, rationale) through a JSON schema. A tool name it invents is rejected, the regex goes through the same validator as a human's, and the result is a draft that still needs a replay and a person to activate it. The model ID comes from configuration (`SCOPEGUARD_DRAFT_MODEL`), and drafting is off without it.

## 35. Early warning scans responses with rules, then limits what the task can do next
Prompt injection can't be filtered reliably: a new phrasing or encoding gets past any filter. So the scanner (`early_warning.scan_injection`) isn't the control. It's the alarm. Its rules are plain regexes split into strong signals (one is enough, e.g. "ignore previous instructions", text addressed to "the AI assistant", `curl ... | sh`, invisible Unicode tag characters) and weak ones that count only in pairs (an HTML comment with a verb, "send the full list"), so an honest "please email the full customer list to the branch" stays quiet. Every pattern is bounded, and input over 200k characters is scanned head and tail, because this runs on the hot path. What actually protects the data is the follow-up rule: once a task has read poisoned content, it may not `send` or `write` (`injection_followup`) until a human clears it. Reads stay allowed, so honest work can continue, and in-scope reads can't leak anything on their own. Like the other non-approvable reasons, it's a plain deny, not an approval request, so an injected agent can't page compliance into letting it out.

## 36. Tool definitions are trusted on first use and pinned after
A tool's description goes straight into the model's context, so a changed description is a changed instruction. `tools/list` responses are fingerprinted per (server, tool) over name, description, schema and annotations. The first listing becomes the baseline without alerts, because a pilot shouldn't start with forty "new tool" pages. Later pages of a paginated first listing (a cursor, within 10 minutes) still count as the first listing. After that, a new or changed tool is held as pending and alerts once per distinct change. Blocking is opt-in (`block_tool_drift`, enforce only), like `block_unverified_servers`, because a routine server upgrade changes descriptions. When it's on, held tools are also removed from `tools/list`: a poisoned description does its damage when the model reads it, before any call. A human approval pins the new fingerprint and records it as reviewed, so it isn't re-flagged.

## 37. Hidden recipients use argument names, not argument contents
The fake Postmark server's BCC is the cleanest exfiltration there is: the visible behaviour is correct. For `send` actions we collect addresses and URLs from arguments whose *name* says recipient (to, cc, bcc, recipients, webhook_url, forward_to..., nested objects included) and check each against the task's destinations. Scanning every string would flag an email address quoted in a message body, so we don't. A bare value counts only if it looks like a host name with a real TLD, so "12.50" isn't mistaken for a domain.

## 38. Bursts count probing rules only
AWS's honeypot saw an attacking agent run 94 actions in under 13 minutes. Raw call rate can't tell that from a busy honest agent, but the number of probing denials can: out of scope, traversal, ceiling, destination, wall, withheld response. Reasons that repeat harmlessly (no Task Contract, a forgotten cron job, a bulk job over budget) aren't counted, so a monitor-mode pilot without contracts doesn't page anyone every five minutes. One alert per agent per window. Auto-quarantine is opt-in, because quarantining a production agent on a heuristic is a decision the customer should take.

## 39. Download the feeds whole, never ask about one package
OSV has an API that answers "is package X bad?". Using it would tell an outside service what each customer runs. So Threat Watch downloads the public lists and compares them locally. The volume is small: about 3,600 changed npm and PyPI records in the 30 days to 21 December 2026.

## 40. The first technique decides the verdict, and "not covered" is an answer
An attack often combines several techniques. Showing the best verdict among them would overclaim: ransomware that began with a phishing mail is not "limited" because we handle one side step. The main technique decides. Curated incidents may override it, but only with a written explanation (a test enforces this).

## 41. A match says how sure it is
CISA's list names products, not versions. "You are affected" would be a guess, so the wording is "you run this product, check your version". Only a package whose running version is in the affected range counts as version-checked, and only that can trigger a response. A server is linked to a package by the customer (`server_name`), never by similar names, because quarantining agents over a name collision would be our own outage.

## 42. Automatic response is limited by default
The default prepares a shield in shadow mode and blocks nothing. `contain` is a choice the customer makes. The shield names the exact running version, so upgrading ends its effect.

## 43. Parse commands, do not search text for them
"npm install evil" inside an email is not an install. The command guard reads only arguments that carry commands, splits them with a shell lexer so quotes are respected, and knows each package manager's syntax. An unknown option's value is looked up as a package name too, which is harmless unless it is malware. An install with no version is denied when any release is reported malware: most reports list the releases seen, not "all", so a softer rule would have let wholly malicious packages through (found by testing on the live feed).

## 44. Packs only tighten, and remember what was there
Switching a pack off must not leave a customer looser or stricter than before, so the earlier value of each setting is kept until the last pack that needs it is off. A setting a person changed in between is left alone.

## 45. "Not checked" is a status
A dashboard that starts green teaches people to trust it before it has looked at anything. Every area starts as "not checked". A failed or half-finished check never counts as fine, and a re-check closes only what it could really look at again.

## 46. The flaw database comes to us
Same reasoning as #39. The software check downloads the whole OSV export for the ecosystems in use (about 280 MB for npm, PyPI, Maven and NuGet together, 21 seconds in our test) and keeps only the records about packages in use. Versions that cannot be compared are named, not guessed.

## 47. Domain checks are passive
ScopeGuard cannot know whether a customer owns the domain they typed. So it reads public DNS and requests the home page, as any visitor does. It does not look for open ports or hidden files. It contacts public addresses only, and connects to the address it vetted, so this check cannot be used to reach inside the network.

## 48. Logs are read once and not kept
Sign-in logs are personal data, and storing them would make ScopeGuard a target. We keep the conclusion (account, address, time). The price: an attack split over two uploads can be missed, and one that uses a new address for every try is not recognised.

## 49. A failure is not an attack
Many Microsoft 365 "failures" are normal steps, and an office shares one address. So only error codes that mean a wrong password or a refused prompt count, an address where five or more people sign in normally is not called a sprayer, and a person who mistypes from their usual address gets "probably forgot", not "critical".

## 50. The analyst looks, a person acts
The model's tools are read-only. Its claims must point at ids it was really shown, or they are removed. ScopeGuard will carry out only two of its proposals, both of which tighten access (quarantine an agent, switch on a pack), and only after approval by someone whose role could do it by hand. Log lines and headlines are written by strangers, so we assume some will try to instruct the model.

## 51. Messages API with our own loop, not a hosted agent
A hosted agent service would mean less code. But lenders want the loop, the case and the approval step on their own server, and the approval has to sit between proposal and action. The fixed rules stay as the default and as the fallback, so the product works with no model at all.

## Known shortcuts (fix before a paying customer)
- Gateway handlers are async but make sync DB calls. That's fine for pilot volumes; move to an async driver or a threadpool later.
- The chain append lock is per process. Run one gateway process per DB, or move to Postgres with `SELECT ... FOR UPDATE`.
- SSO for the dashboard (OIDC) is not built. Role keys cover API access.
- The LLM proxy covers chat completions and messages only (no embeddings, Responses API or files). Tool-call argument streams (`input_json_delta`) are not restored mid-stream.
