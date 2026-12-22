# Threat Watch

Threat Watch follows attacks reported around the world and answers three questions for each one: does it touch
something you run, what does ScopeGuard do about it, and what do you still have to do.

![Threat Watch](threat-watch.png)

## Where the reports come from

| Feed | What it is | Checked |
|---|---|---|
| `kev` | CISA's list of flaws confirmed as used in real attacks | every hour |
| `osv` | Packages reported as malware, and vulnerable releases, on npm and PyPI | every hour |
| `news` | Headlines from BleepingComputer and The Hacker News | every hour |
| built in | 10 incidents from November and December 2026, read and mapped by hand ([sources](../scopeguard/threat_catalog.py)) | with each release |

The first check takes about half a minute; it loads a year of CISA entries and 30 days of package reports. Later checks
fetch only what changed.

**What you run is never sent out.** Feeds are downloaded whole and compared inside your own database.

## The five answers

| Verdict | Meaning |
|---|---|
| Blocks it | The attack goes through the gateway and a rule stops it in enforce mode. |
| Limits damage | ScopeGuard can't stop the break-in, but limits what the attacker gets through your agents. |
| Early warning | ScopeGuard tells you it touches something you run. You still have to patch. |
| Not covered | ScopeGuard does nothing about it. The entry says what does. |
| No claim | The headline doesn't say how it was done. Read the report. |

Most of the world's attacks land in "early warning" or "not covered": ransomware, phishing and firewall flaws don't go
through an AI agent gateway. Say so to customers. The honest rows make the others believable.

## Set it up

```bash
# 1. List what you run. `owner` is named in the alert.
curl -X POST $SG/v1/stack -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d '[
  {"vendor": "Microsoft", "product": ".NET Framework", "owner": "infra@lender.in"},
  {"vendor": "VMware", "product": "vCenter Server"},
  {"ecosystem": "PyPI", "package": "zotero-mcp-server", "server_name": "zotero", "owner": "ai-team@lender.in"}]'

curl $SG/v1/threat-matches?status=open          # 2. what touches you
curl $SG/v1/threat-watch/brief?days=7           # 3. a one-page brief for the CISO, or for a sales call
curl -X POST $SG/v1/packs/supply-chain/enable -d '{"by": "cco@lender.in"}'   # 4. switch protection on
```

For an MCP server, `server_name` is the name it gives when an agent connects (see `GET /v1/assets`). With it, Threat
Watch checks the version that is really running.

The reply to `POST /v1/stack` has `not_seen_in_catalog`: products that no stored report has named. Usually that is good
news, but check the spelling, because a misspelt product never matches.

A match is one of three strengths:

- **Version checked.** The package version you run is affected.
- **Product.** The report names your product but not the versions. Check yours.
- **Name match only.** Weaker evidence, such as a headline. The alert is medium.

## What happens on a version-checked hit

This applies to MCP servers that are connected through the gateway. Set it with
`PATCH /v1/tenant {"threat_response": ...}`.

| Setting | What ScopeGuard does |
|---|---|
| `alert` | Alerts, changes nothing. |
| `shield` (default) | Also prepares a virtual patch for that exact version in shadow mode. It blocks nothing until you activate it. |
| `contain` | Activates that patch for 7 days. If the package is malware, it also quarantines every agent using the server. |

The patch names the running version, so it stops applying once you upgrade.

## New blocks on tool calls

These read the commands inside a tool call (`command`, `script`, `argv` and similar arguments).

| Rule | Stops | In enforce mode |
|---|---|---|
| `malicious_package` | An agent installing a package reported as malware (npm, pnpm, yarn, bun, pip, uv, pipx, poetry, pdm) | Denied |
| `unpinned_risky_package` | An install with no version, when some releases are malware | Denied, with a hint to pin a clean version |
| `unapproved_git_remote` | Adding or pushing to a git server that is not in the task's `allowed_destinations` | Denied |
| `autorun_write` | Writing a file that runs by itself: agent hooks, editor tasks, CI workflows, git hooks | `autorun_guard`: `off`, `alert` (default), `approve` |

**Before you upgrade a tenant in enforce mode:** if its agents push to a git URL or add a git remote, add that host to
the task's `allowed_destinations`, or the call will be denied.

## Protection packs

Each pack is one switch. Switching on only tightens settings. Switching off restores what was there before, unless
another pack needs it or someone changed it since. `GET /v1/packs` shows what a pack would change and what is missing.

| Pack | For | Changes |
|---|---|---|
| Agent hijack | Agents that read web pages, tickets or email | Withholds poisoned responses, approval for auto-running files, burst alert |
| Supply chain | Teams adding MCP servers and packages | Refuses servers missing from the trust list, hides changed tools |
| AI attacker | Anyone with agents exposed to outsiders | Quarantines an agent that probes, contains malicious servers |
| Data theft | Firms with customer data | Hides personal data from AI models, holds sends after poisoned content |
| Payment fraud | Lenders and payment firms | Names every payment tool that runs without approval, quarantines probing agents |
| Patch watch | Everyone | Matches new flaws to what you run |

A pack shows **partial** when something is still missing, for example no trusted servers listed, or monitor mode.

## Settings and closed networks

| Variable | Default | |
|---|---|---|
| `SCOPEGUARD_THREAT_FEEDS` | `kev,osv,news` | `off` stops all downloads |
| `SCOPEGUARD_THREAT_MINUTES` | `60` | `0` stops the hourly check |

Allow outbound HTTPS to `raw.githubusercontent.com` (`www.cisa.gov` is the fallback),
`osv-vulnerabilities.storage.googleapis.com`, `www.bleepingcomputer.com` and `feeds.feedburner.com`. The Helm chart's
network policy blocks these until you add them. With no internet, download the files elsewhere and load them:

```bash
python -m scopeguard threats import known_exploited_vulnerabilities.json
python -m scopeguard threats import npm-all.zip     # full malware history from the OSV export
python -m scopeguard threats sync                   # or check the feeds once, now
```

The dashboard and the brief say so when a feed stops loading, so a broken feed doesn't look like a quiet week.

## Limits

- **Only what passes the gateway.** A coding agent's built-in shell, a laptop or a build server is not covered.
- **Only what has been reported.** A brand-new malicious package gets through until someone reports it.
- **30 days of package reports by default.** Import the full export for older ones.
- **CISA's list has no version numbers.** Threat Watch says "check yours" instead of guessing.
- **Headlines are sorted by keywords,** and are marked "sorted by headline". They can be wrong, and a headline with no attack word in it is left out.
- **Hidden commands.** A command that is encoded or built from variables is not decoded.
- **npm and PyPI only.**
