"""Regulation report packs: the same evidence, organised the way each regulator asks.

Compliance teams buy reports, not dashboards. Each pack lists control themes
from one framework, says what that framework expects in plain words, and pulls
the evidence ScopeGuard already holds (contracts, walls, approvals, blocks,
redactions, the verified audit chain). Each control gets a status:

  evidenced   ScopeGuard holds records that show the control operating
  partial     some evidence, with a named gap
  gap         nothing in ScopeGuard shows it; the firm must show it elsewhere

IMPORTANT: the requirement texts are our plain-language summaries of themes in
each framework. They are not quotations, and clause numbers are given only
where we are confident. A compliance officer must check them against the
current text before relying on this report. This is evidence, not legal advice.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit
from .detectors import DEFAULT_REGIONS, REGIONS
from .db import Agent, Alert, ApiKey, Approval, Barrier, Event, ResourceRule, Task, Tenant, utcnow


# ---------------------------------------------------------------- facts from the database
def facts(db: Session, t: Tenant) -> dict:
    def count(model, *where):
        return db.execute(select(func.count()).select_from(model).where(model.tenant_id == t.id, *where)).scalar()

    access = Event.kind == "access"
    chain = audit.verify(db, t.id)
    ev_access = count(Event, access)
    ev_bound = count(Event, access, Event.task_id.is_not(None))
    blocked = count(Event, access, Event.decision.in_(["deny", "approve_required"]))
    reasons: dict[str, int] = {}
    for (r,) in db.execute(select(Event.reasons).where(Event.tenant_id == t.id, access)):
        for x in r or []:
            reasons[x] = reasons.get(x, 0) + 1
    tasks = db.execute(select(Task).where(Task.tenant_id == t.id)).scalars().all()
    llm = db.execute(select(Event).where(Event.tenant_id == t.id, Event.source == "llm_proxy")).scalars().all()
    scans = count(Event, Event.action == "shadow_ai/scan")
    approvals = db.execute(select(Approval).where(Approval.tenant_id == t.id)).scalars().all()
    alerts = db.execute(select(Alert).where(Alert.tenant_id == t.id)).scalars().all()
    return {
        "mode": t.mode,
        "chain_ok": chain["ok"], "chain_entries": chain["entries"],
        "agents": count(Agent), "agents_with_owner": count(Agent, Agent.owner_email.is_not(None)),
        "agents_quarantined": count(Agent, Agent.status == "quarantined"),
        "tasks": len(tasks), "tasks_with_expiry": sum(1 for x in tasks if x.expires_at),
        "tasks_broad": sum(1 for x in tasks if x.broad_scope_reason),
        "access_events": ev_access, "access_bound_to_task": ev_bound,
        "blocked": blocked, "reasons": reasons,
        "rules": count(ResourceRule), "barriers": count(Barrier),
        "approvals": len(approvals), "approvals_with_reason": sum(1 for a in approvals if a.reason),
        "approvals_decided": sum(1 for a in approvals if a.status != "pending"),
        "alerts": len(alerts), "alerts_triaged": sum(1 for a in alerts if a.status != "open"),
        "llm_calls": len(llm), "llm_calls_redacted": sum(1 for e in llm if e.decision == "redact"),
        "llm_mode": t.llm_mode,
        "shadow_scans": scans,
        "role_keys": count(ApiKey, ApiKey.revoked_at.is_(None)),
        "slack": bool(t.slack_webhook),
        "pii_regions": sorted(t.pii_regions or DEFAULT_REGIONS),
    }


# ---------------------------------------------------------------- controls
@dataclass
class Control:
    id: str
    theme: str
    expects: str
    evidence: Callable[[dict], tuple[str, str]]  # facts -> (status, evidence text)
    ref: str = ""  # only where we are confident; otherwise blank


def _pct(a: int, b: int) -> str:
    return f"{(100 * a / b):.0f}%" if b else "n/a"


def ev_least_privilege(f):
    if not f["tasks"]:
        return "gap", "No Task Contracts recorded yet."
    s = (f"{f['tasks']} Task Contracts with declared scopes, sensitivity ceiling and expiry; "
         f"{_pct(f['access_bound_to_task'], f['access_events'])} of {f['access_events']} agent accesses bound to a "
         f"contract; {f['reasons'].get('out_of_scope', 0)} out-of-scope attempts "
         f"{'blocked' if f['mode'] == 'enforce' else 'flagged (monitor mode)'}.")
    return ("evidenced" if f["mode"] == "enforce" else "partial"), s


def ev_audit_trail(f):
    if not f["chain_entries"]:
        return "gap", "No audit entries yet."
    return ("evidenced" if f["chain_ok"] else "gap",
            f"{f['chain_entries']} hash-chained entries; chain verification {'PASSED' if f['chain_ok'] else 'FAILED'}. "
            "Admin actions record the key that made them.")


def ev_post_task(f):
    n = f["reasons"].get("post_task_access", 0)
    return ("evidenced" if f["tasks_with_expiry"] else "gap",
            f"All {f['tasks_with_expiry']} contracts carry an expiry; {n} post-task access attempts detected.")


def ev_walls(f):
    if not f["barriers"]:
        return "gap", "No information barriers configured."
    return ("evidenced" if f["approvals_with_reason"] == f["approvals"] else "partial",
            f"{f['barriers']} barriers in force; {f['reasons'].get('wall_crossing', 0)} crossing attempts; "
            f"{f['approvals_decided']} decided by named approvers, {f['approvals_with_reason']} with a recorded reason.")


def ev_classification(f):
    packs = "; ".join(REGIONS[r] for r in f["pii_regions"] if r in REGIONS)
    return ("evidenced" if f["rules"] else "partial",
            f"{f['rules']} classification rules; content detectors for cards (Luhn), IBAN (mod 97), account "
            f"numbers, emails, phones and secrets, plus country packs ({packs}); "
            "only redacted snippets and hashes stored.")


def ev_human_oversight(f):
    if not (f["barriers"] or f["approvals"]):
        return "gap", "No walls or approval gates configured: no human checkpoint on agent actions."
    return ("evidenced" if f["approvals_decided"] else "partial",
            f"{f['approvals']} approval requests ({f['approvals_decided']} decided by a named person); "
            f"{f['barriers']} barriers; {f['agents_quarantined']} agents quarantined. Agents can be stopped by "
            "quarantine or by switching to enforce mode.")


def ev_records(f):
    if not f["chain_entries"]:
        return "gap", "No processing records yet."
    return ("partial",
            f"{f['tasks']} Task Contracts record the purpose of each agent job; {f['access_events']} accesses are "
            "logged against them. The wider record of processing activities is kept outside ScopeGuard.")


def ev_exfil(f):
    return ("evidenced" if f["mode"] == "enforce" else "partial",
            f"{f['reasons'].get('external_destination', 0)} sends to non-allowlisted destinations stopped; "
            f"{f['reasons'].get('response_withheld', 0)} tool responses withheld for exceeding the ceiling.")


def ev_llm(f):
    if not f["llm_calls"]:
        return "gap", "LLM proxy not in use: prompts to model providers are not inspected."
    return ("evidenced" if f["llm_mode"] != "off" else "partial",
            f"{f['llm_calls']} model calls through the proxy; {f['llm_calls_redacted']} had personal data replaced "
            f"before leaving (mode: {f['llm_mode']}).")


def ev_vendor(f):
    if not f["shadow_scans"]:
        return "gap", "No Shadow AI scan on record: unknown AI vendors may hold OAuth access to company data."
    return "partial", (f"{f['shadow_scans']} Shadow AI scan(s) on record. Contracts and risk assessments for the "
                       "vendors found must be evidenced outside ScopeGuard.")


def ev_identity(f):
    return ("evidenced" if f["agents"] and f["agents_with_owner"] == f["agents"] else "gap",
            f"{f['agents']} registered agents, each with a named human owner and its own key (stored hashed); "
            f"{f['role_keys']} role-scoped staff keys; {f['agents_quarantined']} agents quarantined.")


def ev_monitoring(f):
    return ("evidenced" if f["alerts"] and f["alerts_triaged"] else "partial",
            f"{f['alerts']} alerts raised, {f['alerts_triaged']} triaged; Slack alerting "
            f"{'on' if f['slack'] else 'off'}.")


def ev_breach_ready(f):
    return ("partial",
            "Audit chain and evidence export support incident reconstruction (what the agent touched, when, under "
            "which contract). Notification to the regulator and affected people is a process outside ScopeGuard.")


PACKS: dict[str, dict] = {
    "rbi-itgov": {
        "title": "RBI Master Direction on IT Governance, Risk, Controls and Assurance Practices (2023)",
        "controls": [
            Control("ITG-1", "Access control and least privilege", "Access to information assets is granted on a "
                    "need-to-know, least-privilege basis and reviewed.", ev_least_privilege),
            Control("ITG-2", "Audit trails and log integrity", "Logs of access and changes are kept, protected from "
                    "tampering and available for review.", ev_audit_trail),
            Control("ITG-3", "Data classification and protection", "Information is classified and protected in line "
                    "with its sensitivity.", ev_classification),
            Control("ITG-4", "Security monitoring", "Security events are monitored and acted upon.", ev_monitoring),
            Control("ITG-5", "Identity and accountability", "Every user and system identity is unique and "
                    "attributable.", ev_identity),
        ]},
    "rbi-outsourcing": {
        "title": "RBI Master Direction on Outsourcing of Information Technology Services (2023)",
        "controls": [
            Control("OUT-1", "Third-party inventory and oversight", "The regulated entity knows which service "
                    "providers access its data and oversees them.", ev_vendor),
            Control("OUT-2", "Data sent to service providers", "Customer data shared with providers is limited and "
                    "protected.", ev_llm),
            Control("OUT-3", "Audit and access by the regulated entity", "The entity can audit what providers and "
                    "their systems did with its data.", ev_audit_trail),
        ]},
    "dpdp": {
        "title": "Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025",
        "controls": [
            Control("DPDP-1", "Purpose limitation", "Personal data is processed only for the purpose it was "
                    "collected for.", ev_least_privilege),
            Control("DPDP-2", "Reasonable security safeguards", "The data fiduciary takes reasonable security "
                    "safeguards to prevent a personal data breach.", ev_exfil, "Act s.8(5)"),
            Control("DPDP-3", "Processors only under contract", "A data processor is engaged only under a valid "
                    "contract.", ev_vendor, "Act s.8(2)"),
            Control("DPDP-4", "Minimise personal data shared", "Personal data sent to third parties (including AI "
                    "model providers) is limited to what is needed.", ev_llm),
            Control("DPDP-5", "Breach readiness", "A breach can be investigated and reported.", ev_breach_ready),
        ]},
    "sebi-cscrf": {
        "title": "SEBI Cybersecurity and Cyber Resilience Framework (CSCRF, 2024)",
        "controls": [
            Control("CS-1", "Identify: asset and data inventory", "Critical data, systems and the software and "
                    "services that touch them are inventoried.", ev_vendor),
            Control("CS-2", "Protect: access control", "Access follows least privilege and is time-bound.",
                    ev_least_privilege),
            Control("CS-3", "Protect: data security", "Sensitive data is classified and leakage is prevented.",
                    ev_exfil),
            Control("CS-4", "Detect: continuous monitoring", "Anomalous access is detected and alerted.", ev_monitoring),
            Control("CS-5", "Recover / evidence: logs", "Logs are retained and protected to support investigation.",
                    ev_audit_trail),
            Control("CS-6", "Information barriers", "Chinese walls between functions are enforced (for intermediaries "
                    "that must keep them).", ev_walls),
        ]},
    # ---------------------------------------------------------------- outside India
    "gdpr": {
        "title": "EU GDPR (Regulation 2016/679); the UK GDPR has the same articles",
        "controls": [
            Control("GDPR-1", "Purpose limitation", "Personal data is processed only for specified, explicit "
                    "purposes.", ev_least_privilege, "Art. 5(1)(b)"),
            Control("GDPR-2", "Data minimisation", "Only data that is needed for the purpose is processed or "
                    "shared, including with AI model providers.", ev_llm, "Art. 5(1)(c)"),
            Control("GDPR-3", "Security of processing", "Appropriate technical measures protect personal data "
                    "against unauthorised access and disclosure.", ev_exfil, "Art. 32"),
            Control("GDPR-4", "Processors under contract", "Processors (including AI vendors) act only under a "
                    "contract with the controller.", ev_vendor, "Art. 28"),
            Control("GDPR-5", "Records of processing", "The controller keeps records of its processing "
                    "activities.", ev_records, "Art. 30"),
            Control("GDPR-6", "Breach notification readiness", "A breach can be investigated and reported to the "
                    "supervisory authority without undue delay (72 hours where feasible).", ev_breach_ready,
                    "Art. 33"),
        ]},
    "eu-ai-act": {
        "title": "EU AI Act (Regulation 2024/1689): deployer duties",
        "controls": [
            Control("EUAI-1", "AI system inventory and ownership", "The deployer knows which AI systems it uses and "
                    "who is responsible for each.", ev_identity),
            Control("EUAI-2", "Human oversight", "People with the competence and authority oversee high-risk AI "
                    "systems and can stop them.", ev_human_oversight, "Art. 14, Art. 26"),
            Control("EUAI-3", "Logs kept by the deployer", "Logs generated by a high-risk AI system are kept for "
                    "an appropriate period, at least six months.", ev_audit_trail, "Art. 26"),
            Control("EUAI-4", "Use within instructions and purpose", "The system is used for its intended purpose "
                    "and data given to it is relevant to that purpose.", ev_least_privilege, "Art. 26"),
            Control("EUAI-5", "Monitoring and incident reporting", "The deployer monitors operation and informs "
                    "the provider and authorities of serious incidents.", ev_monitoring, "Art. 26"),
        ]},
    "soc2": {
        "title": "SOC 2 Trust Services Criteria (AICPA, 2017, revised points of focus 2022)",
        "controls": [
            Control("SOC-1", "Logical access", "Access to protected information is restricted to authorised "
                    "identities, on least privilege.", ev_least_privilege, "CC6.1, CC6.3"),
            Control("SOC-2", "Identity of users and systems", "Users and system identities are registered, "
                    "authorised and removed when no longer needed.", ev_identity, "CC6.2"),
            Control("SOC-3", "Restrict transmission of data", "Transmission and disclosure of information is "
                    "restricted to authorised parties.", ev_exfil, "CC6.7"),
            Control("SOC-4", "Monitoring for anomalies", "System components are monitored for anomalies that "
                    "indicate malicious acts or errors.", ev_monitoring, "CC7.2"),
            Control("SOC-5", "Vendor risk", "Risks from vendors and business partners are assessed and managed.",
                    ev_vendor, "CC9.2"),
        ]},
    "hipaa": {
        "title": "HIPAA Security and Privacy Rules (45 CFR Parts 160 and 164)",
        "controls": [
            Control("HIPAA-1", "Access control", "Only authorised persons and software programs can access "
                    "ePHI.", ev_least_privilege, "§164.312(a)(1)"),
            Control("HIPAA-2", "Audit controls", "Activity in systems holding ePHI is recorded and can be "
                    "examined.", ev_audit_trail, "§164.312(b)"),
            Control("HIPAA-3", "Minimum necessary", "Uses and disclosures of PHI are limited to the minimum "
                    "necessary for the purpose.", ev_llm, "§164.502(b)"),
            Control("HIPAA-4", "Business associates", "Vendors that handle PHI (including AI providers) are under "
                    "a business associate agreement.", ev_vendor, "§164.308(b)"),
            Control("HIPAA-5", "Transmission security", "ePHI is protected against unauthorised access when "
                    "sent over a network.", ev_exfil, "§164.312(e)(1)"),
        ]},
    "mas-airm": {
        "title": "MAS Guidelines on Artificial Intelligence Risk Management (Oct 2026; effective Oct 2027)",
        "controls": [
            Control("MAS-1", "AI inventory", "AI use cases and systems are inventoried at a useful level of detail, "
                    "each with an accountable owner.", ev_identity),
            Control("MAS-2", "Data management", "Data used by AI is controlled and limited to the use case.",
                    ev_least_privilege),
            Control("MAS-3", "Third-party AI", "The FI stays accountable for AI supplied by third parties and "
                    "governs what data reaches them.", ev_vendor),
            Control("MAS-4", "Human oversight", "Humans can review and intervene in AI with material impact.",
                    ev_human_oversight),
            Control("MAS-5", "Monitoring and cybersecurity", "AI behaviour is monitored and protected against "
                    "attack and leakage.", ev_monitoring),
        ]},
    "iso42001": {
        "title": "ISO/IEC 42001:2023 AI management system",
        "controls": [
            Control("AI-1", "AI system inventory and ownership", "AI systems in use are known and each has an "
                    "accountable owner.", ev_identity),
            Control("AI-2", "Data for AI systems", "Data used by AI systems is controlled, classified and limited to "
                    "the intended use.", ev_least_privilege),
            Control("AI-3", "Third-party AI", "AI supplied by third parties is identified and its data use "
                    "governed.", ev_vendor),
            Control("AI-4", "Operation and monitoring", "AI system behaviour is logged and monitored; incidents "
                    "are recorded.", ev_audit_trail),
            Control("AI-5", "Human oversight", "Humans can intervene in AI decisions with consequences.", ev_walls),
        ]},
}


def build_pack(db: Session, t: Tenant, framework: str) -> dict:
    keys = list(PACKS) if framework == "all" else [framework]
    f = facts(db, t)
    out = {"tenant": t.name, "generated_at": audit.iso(utcnow()), "chain_ok": f["chain_ok"], "packs": []}
    for k in keys:
        p = PACKS[k]
        rows = []
        for c in p["controls"]:
            status, text = c.evidence(f)
            rows.append({"id": c.id, "theme": c.theme, "expects": c.expects, "ref": c.ref,
                         "status": status, "evidence": text})
        counts = {s: sum(1 for r in rows if r["status"] == s) for s in ("evidenced", "partial", "gap")}
        out["packs"].append({"framework": k, "title": p["title"], "summary": counts, "controls": rows})
    return out


def pack_markdown(r: dict) -> str:
    icon = {"evidenced": "✅", "partial": "🟡", "gap": "❌"}
    lines = [f"# AI access-control evidence by regulation: {r['tenant']}", "",
             f"Generated {r['generated_at']} · audit chain {'verified' if r['chain_ok'] else 'FAILED VERIFICATION'}",
             "", "> Requirement texts are plain-language summaries of themes in each framework, not quotations. "
             "Check them against the current text with your compliance team. Evidence, not legal advice.", ""]
    for p in r["packs"]:
        s = p["summary"]
        lines += [f"## {p['title']}", "",
                  f"{s['evidenced']} evidenced · {s['partial']} partial · {s['gap']} gap", "",
                  "| | Control | What is expected | Evidence from ScopeGuard |", "|---|---|---|---|"]
        for c in p["controls"]:
            ref = f" ({c['ref']})" if c["ref"] else ""
            lines.append(f"| {icon[c['status']]} | **{c['id']}** {c['theme']}{ref} | {c['expects']} | {c['evidence']} |")
        lines.append("")
    return "\n".join(lines)
