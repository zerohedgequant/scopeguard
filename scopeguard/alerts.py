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
                "unverified_server", "patch_tripwire"}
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
}


def prefix(uri: str | None) -> str:
    if not uri:
        return "-"
    scheme, _, path = uri.partition("://")
    return f"{scheme}://{path.split('/')[0]}"


def explain(event: Event) -> str:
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
