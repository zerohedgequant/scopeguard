# Slack setup (alerts + one-click approvals)

ScopeGuard talks to Slack in two directions:

| Direction | What | How it is secured |
|---|---|---|
| ScopeGuard → Slack | alerts and approval cards with **Approve 1h** / **Deny** buttons | an incoming-webhook URL, stored on the tenant |
| Slack → ScopeGuard | a button press | Slack signs the request with your app's signing secret; ScopeGuard checks the HMAC and rejects anything older than 5 minutes |

## What you need first
- ScopeGuard reachable over **HTTPS** from Slack at `https://<host>/slack/actions`. Only that one path needs to be public. The `/mcp`, `/llm` and `/v1` paths can stay internal. (A reverse proxy rule or an ingress path is enough.)
- A Slack workspace where you can create apps, or a workspace admin to approve it.
- The ScopeGuard admin key (or a key with the admin role).

## Steps (about 10 minutes)
1. Go to https://api.slack.com/apps → **Create New App** → **From a manifest** → pick the workspace.
2. Paste [`deploy/slack/manifest.yml`](../deploy/slack/manifest.yml), replacing `SCOPEGUARD_HOST` with your host. Create the app.
3. **Basic Information → App Credentials** → copy the **Signing Secret**.
4. **Install App** → install to the workspace. Slack asks which channel the webhook posts to: pick a private channel such as `#scopeguard-alerts` with only the approvers in it.
5. **Incoming Webhooks** → copy the webhook URL (`https://hooks.slack.com/services/...`).
6. Store both on the tenant:
   ```bash
   curl -X PATCH https://<host>/v1/tenant -H "Authorization: Bearer $ADMIN" -H "content-type: application/json" \
     -d '{"slack_webhook": "https://hooks.slack.com/services/...", "slack_signing_secret": "...", "changed_by": "you@firm"}'
   ```
   The audit log records that they were set, never their values.
7. Test it: trigger an approval (the demo does: `python demo/run_demo.py`) and press **Approve 1h** in Slack. The message updates to "Approved for 1 hour by @you", and the approval appears in `GET /v1/approvals` with `decided_by: slack:<user>`.

## Who may press the buttons
Anyone in the channel can press a button, so **channel membership is the approver list**. Keep the channel private and limited to compliance and named approvers. Every press is recorded in the audit log with the Slack user, so a wrong approval is attributable.

## Troubleshooting
| Symptom | Cause |
|---|---|
| Button shows "This app responded with status code 401" | wrong signing secret on the tenant, or the server clock is more than 5 minutes off (fix NTP) |
| No messages at all | webhook URL not set, or ScopeGuard cannot reach `hooks.slack.com` (egress firewall) |
| `400 bad payload` | the request did not come from a ScopeGuard approval card |
| Approvals arrive but nobody acts | the tenant's `approvals_enabled` is off, or the channel has no approvers |
