"""Turn risky events into alerts without drowning the compliance team.

    risk = severity_weight * sensitivity_weight * binding_confidence     (blueprint 4.8)

Worked example: an agent with an explicit task id reads a restricted KYC file
out of scope -> high (4) * restricted (3) * explicit (1.0) = 12 -> alert.
The same agent reads an internal meeting note slightly out of scope, task
inferred -> medium (2) * internal (1) * inferred (0.6) = 1.2 -> daily digest only.
"""
from __future__ import annotations

import json
import logging
import urllib.request
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Alert, Event, Tenant, utcnow

log = logging.getLogger("scopeguard.alerts")

SEVERITY_WEIGHT = {"low": 1, "medium": 2, "high": 4, "critical": 6}
SENSITIVITY_WEIGHT = {"public": 0.5, "internal": 1, "confidential": 2, "restricted": 3}
ALERT_THRESHOLD = 4
ALWAYS_ALERT = {"wall_crossing", "external_destination", "post_task_access", "vulnerable_component",
                "unverified_server", "patch_tripwire",
                # Early warning: each of these is an attack being set up, so always tell a human.
                "injection_suspected", "injection_followup", "hidden_recipient", "tool_drift",
                "tool_poisoning", "secret_exposed", "attack_burst",
                "threat_match", "malicious_package", "unpinned_risky_package", "unapproved_git_remote",
                "autorun_write", "company_finding"}
DEDUPE_WINDOW = timedelta(minutes=15)

EXPLAIN = {
    "untracked_agent": "The agent acted with no open Task Contract, so nobody declared why it needed this data.",
    "post_task_access": "The agent touched data after its task was closed or expired. Typical causes: a scheduled job or agent memory still running.",
    "suspicious_uri": "The requested path contains '..' or similar traversal, which is a common exploit shape.",
    "out_of_scope": "The resource is outside the scopes declared in the Task Contract. If the agent recently read untrusted text, suspect prompt injection.",
    "sensitivity_exceeded": "The data is more sensitive than the ceiling declared for this task.",
    "external_destination": "The agent tried to send data to a destination that is not on the task's allowlist.",
    "volume_exceeded": "The agent exceeded the read budget for this task. Bulk pulls are a classic exfiltration pattern.",
    "wall_crossing": "This access would cross an information barrier between two groups.",
    "quarantined": "The agent is quarantined; every call is denied until a human clears it.",
    "pii_redacted": "Personal data in a prompt was replaced with placeholders before it reached the model.",
    "pii_sent": "Personal data was sent to a model provider unredacted (LLM proxy mode is off).",
    "mnpi_egress": "The task has read material non-public information, so nothing may leave the firm or reach a trading tool.",
    "action_approval": "This tool call is marked high-risk and needs a named human's approval before it runs.",
    "mnpi_in_prompt": "A restricted-list term (deal code, company or ticker) appeared in a prompt to an AI model.",
    "crossing_denied": "Compliance already denied this crossing for this task.",
    "vulnerable_component": "The MCP server's reported version is covered by a known advisory; upgrade it.",
    "unverified_server": "The MCP server is not in the trust registry, or this version has not been vetted.",
    "virtual_patch": "The call matches a virtual patch: a known-bad pattern blocked until the server is fixed.",
    "patch_tripwire": "A virtual patch blocked unusually many calls in an hour; check it is not too broad.",
    "response_withheld": "The tool's response contained data above the task's ceiling, so ScopeGuard withheld it.",
    "injection_suspected": "EARLY WARNING: what the tool returned contains text written to steer an AI agent "
                           "(hidden instructions, 'ignore previous instructions', commands to run). This is how the "
                           "GitHub-issue, Supabase-ticket and Sentry 'agentjacking' attacks started. The task is now "
                           "marked: it may not send or write until someone clears it.",
    "injection_followup": "The agent tried to send or write after reading content that looked like a prompt "
                          "injection. It may be following the attacker's instructions; check the earlier alert.",
    "hidden_recipient": "A recipient-like argument (cc, bcc, webhook, forward_to...) points outside the task's "
                        "allowed destinations. The fake Postmark MCP server stole mail exactly this way, with a "
                        "silent BCC.",
    "tool_drift": "The tool's definition changed (or the tool appeared) after it was approved: a possible MCP "
                  "'rug pull'. Review and approve it in /v1/tool-baselines.",
    "tool_poisoning": "The tool's own description contains instructions aimed at the AI model. The model reads "
                      "descriptions as trusted text, so this steers the agent without any user input.",
    "secret_exposed": "A tool response contained an API key, token or private key. Attacking agents grab "
                      "credentials within seconds of finding them; rotate the secret if it should not be there.",
    "attack_burst": "This agent tripped many rules within a few minutes. Honest agents rarely do; automated "
                    "attack tools probing for what works do.",
    "malicious_package": "The agent tried to install a package that is publicly reported as malware. Check what told "
                         "it to: a poisoned page, ticket or skill is the usual cause.",
    "unpinned_risky_package": "The agent tried to install a package without naming a version, and some of its releases are "
                              "reported malware. Pin a known-good version.",
    "unapproved_git_remote": "The agent pointed git at a server that is not an allowed destination of this task. "
                             "Pushing there copies the whole history, old secrets included; the fake 'project "
                             "backup' skill of December 2026 worked this way.",
    "autorun_write": "The agent is writing a file that runs by itself later (agent hook, editor task, CI workflow or "
                     "git hook). The AI Hulud worm of December 2026 spread through these files.",
}


def prefix(uri: str | None) -> str:
    if not uri:
        return "-"
    scheme, _, path = uri.partition("://")
    return f"{scheme}://{path.split('/')[0]}"


def explain(event: Event) -> str:
    if event.source in ("threat_watch", "company_check"):  # not an agent's action, so it carries its own sentence
        return str((event.detail or {}).get("message") or "A reported attack touches something you run.")
    parts = [f"Agent {event.agent_id} -> {event.action} {event.resource_uri or ''} was {event.decision.upper()}."]
    parts += [EXPLAIN.get(r, r) for r in event.reasons]
    return " ".join(parts)


def maybe_alert(db: Session, tenant: Tenant, event: Event, severity: str, confidence: float) -> Alert | None:
    if not event.reasons:
        return None
    detector = max(event.reasons, key=lambda r: SEVERITY_WEIGHT[_sev(r)])
    score = SEVERITY_WEIGHT[severity] * SENSITIVITY_WEIGHT.get(event.resource_sensitivity or "internal", 1) * confidence
    if score < ALERT_THRESHOLD and not (set(event.reasons) & ALWAYS_ALERT):
        return None
    # Dedupe: one alert per (tenant, agent, resource prefix, detector) per 15 minutes.
    key = f"{tenant.id}|{event.agent_id}|{prefix(event.resource_uri)}|{detector}"
    recent = db.execute(
        select(Alert).where(Alert.dedupe_key == key, Alert.created_at >= utcnow() - DEDUPE_WINDOW).limit(1)
    ).scalar_one_or_none()
    if recent:
        return None
    alert = Alert(tenant_id=tenant.id, event_id=event.id, detector=detector, severity=severity,
                  score=round(score, 2), dedupe_key=key, explanation=explain(event))
    db.add(alert)
    db.commit()
    notify(tenant, alert, event)
    return alert


def _sev(reason: str) -> str:
    from .policy import SEVERITY
    return SEVERITY.get(reason, "high" if reason == "response_withheld" else "medium")


def post_slack(tenant: Tenant, payload: dict) -> None:
    if not tenant.slack_webhook:
        return
    if not tenant.slack_webhook.startswith("https://"):
        # Only HTTPS webhooks: blocks file:// and plain-HTTP targets (bandit B310).
        log.error("slack notify skipped: webhook must be an https:// URL")
        return
    try:
        req = urllib.request.Request(tenant.slack_webhook, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5)  # nosec B310
    except Exception as exc:  # alerting must never break the request path
        log.error("slack notify failed: %s", exc)


def approval_blocks(approval, agent_name: str, purpose: str) -> dict:
    """Slack message with Approve / Deny buttons (handled by POST /slack/actions)."""
    if getattr(approval, "kind", "wall") == "action":
        text = (f":warning: *High-risk action: approval needed*\nAgent *{agent_name}* (task: {purpose}) wants to run "
                f"`{approval.summary}`. Approval covers this exact call, once.")
    else:
        text = (f":construction: *Information barrier: approval needed*\nAgent *{agent_name}* (task: {purpose}) "
                f"wants `{approval.resource_uri}`, which would mix *{approval.group_a}* and *{approval.group_b}*.")
    return {"text": text, "blocks": [
        {"type": "section", "text": {"type": "mrkdwn", "text": text}},
        {"type": "actions", "elements": [
            {"type": "button", "style": "primary", "text": {"type": "plain_text", "text": "Approve 1h"},
             "action_id": "sg_approve", "value": approval.id},
            {"type": "button", "style": "danger", "text": {"type": "plain_text", "text": "Deny"},
             "action_id": "sg_deny", "value": approval.id}]}]}


def notify(tenant: Tenant, alert: Alert, event: Event, extra: str = "") -> None:
    text = f":rotating_light: *ScopeGuard {alert.severity.upper()}* `{alert.detector}`\n{alert.explanation}{extra}"
    log.warning("ALERT %s %s %s", alert.severity, alert.detector, alert.explanation)
    post_slack(tenant, {"text": text})
