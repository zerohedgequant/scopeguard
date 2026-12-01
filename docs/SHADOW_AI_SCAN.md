# Shadow AI scan: how to run it

The scan reads **OAuth grant metadata only**, meaning which apps employees clicked "Allow" for and what those apps were allowed to reach. It never reads email or files. It runs on the admin's own laptop, and nothing is uploaded anywhere.

![sample report](shadow-ai-report.png)

## 1. Export the grants (about 10 minutes, read-only)

### Google Workspace (super admin)

With [GAM](https://github.com/GAM-team/GAM):

```bash
gam all users print tokens > google_tokens.csv
```

Without GAM, call Admin SDK Directory API `tokens.list` for each user and save the responses as one JSON list (`[{"userKey": ..., "clientId": ..., "displayText": ..., "scopes": [...]}, ...]`). The scanner accepts both formats.

### Microsoft 365 / Entra ID (Global Reader is enough)

```powershell
Connect-MgGraph -Scopes "Application.Read.All","DelegatedPermissionGrant.Read.All","User.Read.All"
$sp = Get-MgServicePrincipal -All | Select-Object Id,AppId,AppDisplayName,DisplayName,PublisherName
$gr = Get-MgOauth2PermissionGrant -All | Select-Object ClientId,ConsentType,PrincipalId,Scope
$us = Get-MgUser -All | Select-Object Id,UserPrincipalName
@{servicePrincipals=$sp; oauth2PermissionGrants=$gr; users=$us} | ConvertTo-Json -Depth 5 | Out-File m365.json -Encoding utf8
```

## 2. Run the scan

```bash
pip install scopeguard            # or: pip install -e . from this repo
python -m scopeguard shadow-scan \
  --google google_tokens.csv --microsoft m365.json \
  --org "Acme Finance Ltd" --out shadow-ai-report.html \
  --cta "Questions? Write to you@yourdomain.in for a free 30-minute review."
```

Add `--anonymize` to replace user emails with salted hashes before you share the report. Add `--json findings.json` to also get raw data. Try it on the bundled samples:

```bash
python -m scopeguard shadow-scan --google demo/sample_exports/google_tokens.csv \
  --microsoft demo/sample_exports/m365.json --out /tmp/report.html
```

A running ScopeGuard can also do this through `POST /v1/shadow-ai/scan` (`{"google": "<export text>", "microsoft": "<export text>"}`, add `?format=html` for the report). That path anonymises by default and writes a summary (counts and app names, no users) to the audit chain.

## 3. How to read it

| Level | Meaning | Examples |
|---|---|---|
| critical | Whole mailbox, whole Drive/SharePoint, or admin powers | `https://mail.google.com/`, `gmail.modify`, `drive`, `Files.Read.All`, `Sites.Read.All` |
| high | Reads all email, all files, all chats or transcripts | `gmail.readonly`, `drive.readonly`, `Mail.Read`, `OnlineMeetingTranscript.Read.All` |
| medium | Calendar, contacts, directory, metadata | `calendar.readonly`, `Contacts.Read` |
| low | Only files the app created, or sign-in only | `drive.file`, `openid`, `User.Read` |

Apps are ranked by risk level × how many people connected them. An admin consent for everyone counts as wide as it gets. **Known AI** means the app matched the vendor catalog in `scopeguard/shadow_ai.py`. **Possible AI** means its name contains words like *GPT*, *copilot*, *bot* or *notetaker*, so a person should check it.

## Using it as a lead magnet

Offer the scan free to NBFC compliance heads and CA/IS-audit partners. The pitch is: "In 10 minutes, see which AI apps can already read your borrowers' data." The client runs it themselves (their data never leaves their machine). They send you the anonymised report, and the conversation that follows is the sale.
