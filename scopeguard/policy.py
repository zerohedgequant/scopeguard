"""The policy engine: given one access, decide allow / flag / deny / approve_required.

This module is pure: no database, no network. Everything it needs is passed in.
That keeps it fast (the gateway calls it inline on every tool call, target < 50 ms)
and makes every rule unit-testable with plain objects.

The decision flow follows blueprint section 3.3:
  quarantined? -> task exists? -> task open? -> URI sane? -> in scope? ->
  sensitivity under ceiling? -> destination allowed? -> read budget left? ->
  information barrier respected?
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .classify import RANK, glob_match

READ_ACTIONS = {"read", "query", "tool_call"}

SEVERITY = {
    "quarantined": "high",
    "untracked_agent": "medium",
    "post_task_access": "high",
    "suspicious_uri": "high",
    "out_of_scope": "medium",  # raised to high below when data is above internal
    "sensitivity_exceeded": "high",
    "external_destination": "critical",
    "volume_exceeded": "medium",
    "wall_crossing": "critical",
    "mnpi_egress": "critical",
    "action_approval": "medium",
    "vulnerable_component": "high",
    "unverified_server": "high",
    "virtual_patch": "high",
    "patch_tripwire": "high",
    "response_withheld": "high",
    # Early warning (early_warning.py)
    "injection_suspected": "high",
    "injection_followup": "critical",
    "hidden_recipient": "critical",
    "tool_drift": "high",
    "tool_poisoning": "high",
    "secret_exposed": "high",
    "attack_burst": "critical",
    # Threat Watch (threatwatch.py, command_guard.py)
    "threat_match": "high",
    "malicious_package": "critical",
    "unpinned_risky_package": "high",
    "unapproved_git_remote": "critical",
    "autorun_write": "high",
}
APPROVABLE = {"wall_crossing", "action_approval"}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class TaskView:
    id: str
    status: str
    expires_at: datetime
    allowed_scopes: list[str]
    sensitivity_ceiling: str
    allowed_destinations: list[str]
    max_reads: int
    reads_so_far: int
    touched_groups: list[str]
    mnpi: bool = False
    injection_seen: bool = False  # a response this task read looked like a prompt injection


@dataclass
class Access:
    action: str  # read | query | tool_call | send | write
    uri: str
    sensitivity: str
    groups: list[str] = field(default_factory=list)
    destination: str | None = None
    trading: bool = False           # the tool places orders or feeds a trading system
    needs_approval: bool = False    # the tool_map marks this call as high-risk
    approved: bool = False          # a human already approved exactly this call
    internal_domains: list[str] = field(default_factory=list)
    # Other recipients of a send besides `destination` (cc, bcc, webhook ...).
    extra_destinations: list[str] = field(default_factory=list)


@dataclass
class Crossing:
    kind: str  # owner_vs_resource | taint_mix
    groups: tuple[str, str]


@dataclass
class Decision:
    action: str  # allow | flag | deny | approve_required
    reasons: list[str] = field(default_factory=list)
    crossing: Crossing | None = None
    # Groups to add to the taint set if this access goes ahead.
    new_groups: list[str] = field(default_factory=list)

    @property
    def proceeds(self) -> bool:
        return self.action in ("allow", "flag")

    def severity(self, sensitivity: str = "internal") -> str:
        best = "low"
        for r in self.reasons:
            s = SEVERITY.get(r, "medium")
            if r == "out_of_scope" and RANK.get(sensitivity, 1) > RANK["internal"]:
                s = "high"
            if SEVERITY_RANK[s] > SEVERITY_RANK[best]:
                best = s
        return best


def pair(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a <= b else (b, a)


def suspicious_uri(uri: str) -> bool:
    """Path traversal or empty segments in a URI are never legitimate in a scope check."""
    _, _, path = uri.partition("://")
    segments = path.split("/")
    return any(s in ("..", ".") for s in segments) or "\x00" in uri


def domain_allowed(destination: str, allowed: list[str]) -> bool:
    """Exact domain or a subdomain of an allowed one. 'evil-client.com' is NOT 'client.com'."""
    d = destination.lower().rstrip(".")
    for a in allowed:
        a = a.lower().rstrip(".")
        if d == a or d.endswith("." + a):
            return True
    return False


def wall_crossing(owner_group: str | list[str] | None, task: TaskView, access: Access,
                  barriers: set[tuple[str, str]], approved: set[tuple[str, str]]) -> Crossing | None:
    """Blueprint 6.5. (a) owner vs resource, (b) mixing inside one task via the taint set.

    owner_group may be a list: with directory sync an owner can sit in several groups.
    """
    new = set(access.groups)
    touched = set(task.touched_groups)
    owners = [owner_group] if isinstance(owner_group, str) else list(owner_group or [])
    for og in sorted(owners):
        for g in sorted(new):
            p = pair(og, g)
            if g != og and p in barriers and p not in approved:
                return Crossing("owner_vs_resource", p)
    for a in sorted(touched):
        for b in sorted(new):
            p = pair(a, b)
            if a != b and p in barriers and p not in approved:
                return Crossing("taint_mix", p)
    return None


def evaluate(*, now: datetime, mode: str, approvals_enabled: bool, agent_status: str,
             owner_group: str | list[str] | None, task: TaskView | None, access: Access,
             barriers: set[tuple[str, str]], approved: set[tuple[str, str]]) -> Decision:
    block = "deny" if mode == "enforce" else "flag"

    if agent_status == "quarantined":
        return Decision("deny", ["quarantined"])
    if task is None:
        return Decision(block, ["untracked_agent"])

    reasons: list[str] = []
    if task.status != "open" or now > task.expires_at:
        reasons.append("post_task_access")
    if suspicious_uri(access.uri):
        reasons.append("suspicious_uri")
    if not any(glob_match(access.uri, p) for p in task.allowed_scopes):
        reasons.append("out_of_scope")
    if RANK[access.sensitivity] > RANK[task.sensitivity_ceiling]:
        reasons.append("sensitivity_exceeded")
    if access.action == "send" and access.destination is not None:
        if not domain_allowed(access.destination, task.allowed_destinations):
            reasons.append("external_destination")
    # Hidden recipients (the fake Postmark MCP BCC'd every email): every address in a
    # recipient-like argument must pass the same allowlist as the main destination.
    if access.action == "send" and any(not domain_allowed(d, task.allowed_destinations)
                                       for d in access.extra_destinations):
        reasons.append("hidden_recipient")
    if access.action in READ_ACTIONS and task.reads_so_far + 1 > task.max_reads:
        reasons.append("volume_exceeded")
    crossing = wall_crossing(owner_group, task, access, barriers, approved)
    if crossing:
        reasons.append("wall_crossing")
    # MNPI: once a task has read inside information, nothing may leave the firm or reach a trading tool.
    if task.mnpi and (access.trading or (access.action == "send" and not (
            access.destination and domain_allowed(access.destination, access.internal_domains)))):
        reasons.append("mnpi_egress")
    # The task read content that looked like a prompt injection: stop it from sending or
    # writing anything until a human looks. This is what turns "the agent read a poisoned
    # ticket" into an alert before the data leaves, instead of after.
    if task.injection_seen and access.action in ("send", "write"):
        reasons.append("injection_followup")
    if access.needs_approval and not access.approved:
        reasons.append("action_approval")

    new_groups = sorted(set(access.groups) - set(task.touched_groups))
    if not reasons:
        return Decision("allow", [], None, new_groups)
    if mode != "enforce":
        # Monitor mode never blocks; that is the promise that gets a pilot installed.
        # The one exception is an approval step the firm configured explicitly on a tool.
        if "action_approval" in reasons and approvals_enabled:
            return Decision("approve_required", reasons, crossing, new_groups)
        return Decision("flag", reasons, crossing, new_groups)
    # A wall crossing or a high-risk action on its own can be legitimate, so ask a human.
    # Anything else wrong (out of scope, too sensitive, task over, MNPI egress) is a plain
    # deny: we do not want a prompt-injected agent to page compliance for approval.
    if set(reasons) <= APPROVABLE and approvals_enabled:
        return Decision("approve_required", reasons, crossing, new_groups)
    return Decision("deny", reasons, crossing, new_groups)
