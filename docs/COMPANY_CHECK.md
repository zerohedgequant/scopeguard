# Company check and security analyst

Threat Watch answers "what is happening in the world?". The gateway answers "what are my AI agents doing?". The company check answers the question an owner asks: **is my company safe, and what do I do first?**

Think of a health check. Each test looks at one thing, and the doctor reads them together. High blood pressure is one fact and chest pain is another; together they mean go to hospital now. The checks are the tests. The analyst is the doctor.

## Example
- Test 1, staff list: `boss@acme.in` is an administrator with no second sign-in step.
- Test 2, sign-in log: 40 wrong passwords for `boss@acme.in` in four minutes from one address, then a correct one.
- Analyst: an attacker may control everything. Step 1: call the boss.

![Company check on the dashboard, with example data](company-check.png)

## Start in 30 minutes
Everything can be done on the dashboard (`/ui`). The same with the API:

```bash
H="Authorization: Bearer $KEY"; U=http://localhost:8080/v1
curl -H "$H" --data-binary @users.csv        "$U/company/people?name=m365"
curl -H "$H" --json '{"domains":["acme.in"]}' "$U/company/domains"
curl -H "$H" --data-binary @package-lock.json "$U/company/software?name=loan-app/package-lock.json"
curl -H "$H" --data-binary @signins.json     "$U/company/logs/signin?name=m365"
curl -H "$H" --data-binary @access.log       "$U/company/logs/web?name=website"
curl -H "$H" --json '{"by":"Asha"}'          "$U/cases"
```

Send the software file from every build and the logs every night, and the findings stay current. A finding closes by itself when a re-check no longer sees it. The upload limit is 25 MB.

| Upload | Accepted |
|---|---|
| people | Microsoft 365 user registration details (JSON, CSV), Google user download or Directory API list, CSV with `email, admin, mfa, active, last_login` |
| software | package-lock.json, requirements.txt, poetry.lock, uv.lock, CycloneDX JSON (npm, PyPI, Maven, NuGet) |
| logs/signin | Microsoft 365 sign-in log (JSON, CSV), Google login report (JSON; Google's own warnings are passed on), Linux auth.log, CSV with `time, user, ip, result` |
| logs/web | Apache or nginx access log, common or combined format |

## The analyst
**rules** is the default. Nothing leaves the server.

**model** lets a Claude model investigate and answer questions:

```bash
pip install 'scopeguard[drafter]'
export SCOPEGUARD_ANTHROPIC_API_KEY=...
curl -X PATCH -H "$H" --json '{"analyst_mode":"model"}' "$U/tenant"
```

**Try it first on an invented company.** `python demo/analyst_trial.py` needs only your API key. It plants one urgent problem and one log line that tells the AI to say all is well, prints the report and the cost, and marks six things pass or fail, such as "the boss's email address never left this computer".

What leaves the server in that mode: the findings, alerts, agent names and threat matches it looks up, plus your question. Emails, phone numbers, PAN, Aadhaar, cards and secrets are replaced by placeholders first. **IP addresses, domain names, product names and people's names that the name detector misses are sent as they are.** Decide whether your policy allows that.

The default model is `claude-opus-5-6`, which needs 30-day data retention at Anthropic. With a zero-retention agreement set `SCOPEGUARD_ANALYST_MODEL=claude-opus-5-5`. If a safety filter declines a case, the API may retry it on another Claude model; the report names the model that wrote it. If the model fails, you get the rules report and a note saying why.

The model can only read. Claims without evidence are removed. You approve each step, and ScopeGuard carries out only two kinds: quarantine an AI agent, or switch on a protection pack.

## Network
| Host | For |
|---|---|
| osv-vulnerabilities.storage.googleapis.com | flaw database (weekly for npm and PyPI, daily for Maven and NuGet, only what you use) |
| your DNS server, and your own domains on ports 443 and 80 | domain check |
| api.anthropic.com | analyst in model mode |

`SCOPEGUARD_COMPANY_MINUTES=0` stops the hourly upkeep. `SCOPEGUARD_THREAT_FEEDS=off` stops the flaw database.

## What it does not do
- Guest accounts are not judged: their second sign-in step is kept at their own company.
- It does not run on laptops or servers and does not stop viruses there. You still need endpoint protection.
- It is not a firewall, a mail filter, a penetration test or a 24-hour watch team.
- It sees the logs you send, when you send them. It is not live monitoring of your systems.
- An attacker who uses a new address for every password try, or an attack split over two uploads, can be missed.
- DKIM cannot be checked from outside. Basic safeguards are your own answers, and nobody verifies them.
