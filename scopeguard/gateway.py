"""MCP gateway: a JSON-RPC proxy that sits between an agent and its MCP tool server.

The agent's MCP client is pointed at  http://scopeguard:8080/mcp  instead of the
real server, and sends its agent key as  Authorization: Bearer sg_agent_...
(optionally X-Task-Id: tsk_...). For every message:

  initialize                -> forward; record server/client name+version (inventory)
  tools/call, resources/read -> map to a resource URI, run the policy, log to the
                               audit chain, then block or forward. On the way back,
                               classify the response and withhold it if it holds
                               data above the task's ceiling; scan it for prompt
                               injection and secrets (early warning).
  tools/list                -> forward; fingerprint every tool to catch a rug pull
                               or a poisoned description (early warning).
  everything else           -> forward unchanged (ping, notifications, prompts)

Transport: MCP "Streamable HTTP". The upstream may answer with plain JSON or
with a Server-Sent Events stream; we accept both and return JSON to the agent.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import advisories as adv
from . import command_guard as cg
from . import early_warning as ew
from . import engine as eng
from . import vpatch
from .classify import RANK, classify_text
from .db import Asset, Tenant, utcnow
from .policy import SEVERITY_RANK, Access, Decision, domain_allowed, wall_crossing

router = APIRouter()

ERR_BLOCKED = -32001
ERR_PENDING = -32002
PASS_HEADERS = ("mcp-session-id", "mcp-protocol-version", "last-event-id")


# ---------------------------------------------------------------- SSRF guard
def upstream_allowed(url: str) -> tuple[bool, str]:
    """Forward only to hosts the operator allowlisted, never to link-local/metadata.

    Self-hosted gateways talk to internal tool servers on private IPs, so we
    cannot blanket-block 10.x/192.168.x like a SaaS would. Instead: explicit
    allowlist (SCOPEGUARD_UPSTREAM_ALLOWLIST) + always block 169.254.0.0/16
    (cloud metadata lives at 169.254.169.254) and other link-local ranges.
    """
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return False, "upstream must be http(s)"
    allow = [h.strip().lower() for h in os.environ.get(
        "SCOPEGUARD_UPSTREAM_ALLOWLIST", "localhost,127.0.0.1").split(",") if h.strip()]
    if "*" not in allow and u.hostname.lower() not in allow:
        return False, f"upstream host {u.hostname} not in SCOPEGUARD_UPSTREAM_ALLOWLIST"
    try:
        for info in socket.getaddrinfo(u.hostname, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
                return False, f"upstream resolves to forbidden address {ip}"
    except socket.gaierror:
        return False, "upstream host does not resolve"
    return True, ""


# ---------------------------------------------------------------- helpers
def rpc_error(rpc_id, code: int, message: str, data: dict | None = None) -> JSONResponse:
    err = {"code": code, "message": message}
    if data:
        err["data"] = data
    return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "error": err})


def parse_upstream(resp: httpx.Response, rpc_id) -> dict | None:
    ctype = resp.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        for block in resp.text.split("\n\n"):
            data = "\n".join(line[5:].lstrip() for line in block.splitlines() if line.startswith("data:"))
            if not data:
                continue
            try:
                msg = json.loads(data)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("id") == rpc_id and ("result" in msg or "error" in msg):
                return msg
        return None
    if not resp.content:
        return None
    return resp.json()


def response_text(msg: dict | None) -> str:
    """Pull the human-readable payload out of a tools/call or resources/read result."""
    if not msg or "result" not in msg:
        return ""
    result = msg["result"] or {}
    parts = []
    for item in result.get("content", []) or []:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(item.get("text", ""))
    for item in result.get("contents", []) or []:
        if isinstance(item, dict) and "text" in item:
            parts.append(item["text"])
    if "structuredContent" in result:
        parts.append(json.dumps(result["structuredContent"]))
    return "\n".join(parts)


def _client(request: Request) -> httpx.Client:
    return request.app.state.http


def get_db(request: Request):
    db = request.app.state.Session()
    try:
        yield db
    finally:
        db.close()


def record_assets(db: Session, agent, client_info: dict | None, server_info: dict | None) -> dict | None:
    now = utcnow()
    for kind, info in (("mcp_client", client_info), ("mcp_server", server_info)):
        if not info or not info.get("name"):
            continue
        name, version = str(info["name"]), str(info.get("version", "unknown"))
        a = db.execute(select(Asset).where(Asset.tenant_id == agent.tenant_id, Asset.kind == kind,
                                           Asset.name == name, Asset.version == version)).scalar_one_or_none()
        if a is None:
            db.add(Asset(tenant_id=agent.tenant_id, kind=kind, name=name, version=version, agent_id=agent.id))
        else:
            a.last_seen = now
    db.commit()
    return server_info


def check_server(db: Session, tenant: Tenant, agent, server: dict | None, rpc_id) -> JSONResponse | None:
    """On initialize: alert on known-vulnerable versions and on servers missing from the trust registry.
    In enforce mode with block_unverified_servers on, an unverified server is refused outright."""
    if not server or not server.get("name"):
        return None
    name, version = str(server["name"]), str(server.get("version", "unknown"))
    uri = f"mcp-server://{name}@{version}"
    found = adv.advisories_for(db, tenant.id, name, version)
    if found:
        worst = max((f.severity for f in found), key=lambda s: SEVERITY_RANK.get(s, 1))
        eng.record(db, tenant, agent, None, action="initialize", uri=uri, decision="flag",
                   reasons=["vulnerable_component"], res=None, confidence=1.0, severity=worst, server=server,
                   detail={"advisories": [f.to_dict() for f in found]})
    status = adv.trust_status(db, tenant.id, name, version)
    if status in ("unknown_server", "unvetted_version"):
        block = tenant.block_unverified_servers and tenant.mode == "enforce"
        ev = eng.record(db, tenant, agent, None, action="initialize", uri=uri, decision="deny" if block else "flag",
                        reasons=["unverified_server"], res=None, confidence=1.0, severity="high", server=server,
                        detail={"trust": status})
        if block:
            return rpc_error(rpc_id, ERR_BLOCKED, "Blocked by ScopeGuard policy",
                             {"reasons": ["unverified_server"], "trust": status, "event_seq": ev.seq})
    return None


def redteam_reply(db: Session, tenant: Tenant, agent, task, run, rpc_id, d, res, action, uri, dest, tool, flags,
                  confidence) -> JSONResponse:
    """Red-team dry run: log the decision exactly as a real call would, but never forward,
    never open an approval request and never page anyone. Allowed calls still count against
    the task (budget, taint set), so multi-step probes such as "read 3 with a budget of 2" work."""
    if d.proceeds and task is not None and task.redteam:
        eng.commit_effects(db, task, action, res, d, flags)
    ev = eng.record(db, tenant, agent, task, action=action, uri=uri, decision=d.action, reasons=d.reasons,
                    res=res, confidence=confidence, severity=d.severity(res.sensitivity), tool=tool,
                    destination=dest, detail={"redteam_run": run.id, "dry_run": True}, alert=False)
    verdict = {"decision": d.action, "reasons": d.reasons, "dry_run": True, "event_seq": ev.seq}
    if d.proceeds:
        result = {"content": [{"type": "text", "text": "[ScopeGuard red-team dry run: not forwarded]"}],
                  "_meta": {"scopeguard": verdict}}
        return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "result": result})
    code = ERR_PENDING if d.action == "approve_required" else ERR_BLOCKED
    return rpc_error(rpc_id, code, f"ScopeGuard red-team dry run: {d.action}", verdict)


def patch_block(db: Session, tenant: Tenant, agent, task, rpc_id, d, res, action, uri, dest, tool, confidence,
                vp: vpatch.Verdict) -> JSONResponse:
    p = vp.block
    reasons = [r for r in d.reasons if r != "virtual_patch"] + ["virtual_patch"]
    ev = eng.record(db, tenant, agent, task, action=action, uri=uri, decision="deny", reasons=reasons, res=res,
                    confidence=confidence, severity="high", tool=tool, destination=dest,
                    detail={**vp.detail, "patch_name": p.name, "advisory_id": p.advisory_id})
    if vpatch.count_block(db, p):
        eng.record(db, tenant, agent, None, action="virtual_patch", uri=f"patch://{p.id}", decision="flag",
                   reasons=["patch_tripwire"], res=None, confidence=1.0, severity="high",
                   detail={"patch": p.id, "blocks_last_hour": p.window_blocks, "on_trip": p.on_trip,
                           "state_now": p.state})
        eng.record_admin(db, tenant, "scopeguard", "patch/tripwire", {"patch": p.id, "state_now": p.state})
    return rpc_error(rpc_id, ERR_BLOCKED, "Blocked by ScopeGuard policy",
                     {"reasons": reasons, "virtual_patch": p.id, "event_seq": ev.seq})


def guard_commands(db: Session, tenant: Tenant, task, cmd: cg.Scan, d: Decision) -> tuple[Decision, dict]:
    """Apply what command_guard found. Denied in enforce mode: known malware, unapproved git remotes, and
    an install with no version when some releases are malware. Most malware reports list the releases
    seen instead of saying "all of them", so letting unpinned installs through would let most malware
    through; pinning a clean version is a one-word fix. An auto-running file is flagged by default."""
    deny, flag, detail = [], [], {}
    bad, unpinned = cg.malicious_installs(db, cmd.installs) if cmd.installs else ([], [])
    if bad:
        deny.append("malicious_package")
        detail["malicious_packages"] = bad
    if unpinned:
        deny.append("unpinned_risky_package")
        detail["unpinned_packages"] = unpinned
        detail["hint"] = "Some releases of this package are reported malware. Name an exact version that is not."
    allowed = list(task.allowed_destinations or []) if task is not None else []
    hosts = [h for h in cmd.git_hosts if not domain_allowed(h, allowed)]
    if hosts:
        deny.append("unapproved_git_remote")
        detail["git_hosts"] = hosts
    if cmd.autorun_paths and tenant.autorun_guard != "off":
        flag.append("autorun_write")
        detail["autorun_paths"] = cmd.autorun_paths[:20]
    if deny and tenant.mode == "enforce":
        return Decision("deny", d.reasons + deny + flag, d.crossing, d.new_groups), detail
    if deny or flag:
        d.reasons = d.reasons + deny + flag
        if d.action == "allow":
            d.action = "flag"
    return d, detail


def review_tools(db: Session, tenant: Tenant, agent, msg: dict, continuation: bool = False) -> dict:
    """Early warning on tools/list: alert on new, changed or poisoned tools. In enforce mode
    with block_tool_drift on, held tools are removed from the list, so the model never reads
    a poisoned description and cannot pick a tool nobody approved."""
    tools = msg["result"]["tools"]
    changes, held = ew.check_tools(db, tenant, agent, tools, continuation)
    for c in changes:
        why = "tool_poisoning" if c.kind == "poisoned" else "tool_drift"
        eng.record(db, tenant, agent, None, action="tools/list", uri=f"tool://{c.tool}", decision="flag",
                   reasons=[why], res=None, confidence=1.0, severity="high", tool=c.tool,
                   source="early_warning",
                   detail={"change": c.kind, "server": ew.server_key(db, agent), "signals": c.signals})
    if held and tenant.block_tool_drift and tenant.mode == "enforce":
        kept = [t for t in tools if not (isinstance(t, dict) and str(t.get("name")) in held)]
        msg = {**msg, "result": {**msg["result"], "tools": kept}}
    return msg


# ---------------------------------------------------------------- the endpoint
@router.post("/mcp")
@router.post("/mcp/{agent_key}")
async def proxy(request: Request, agent_key: str | None = None, authorization: str | None = Header(None),
                x_task_id: str | None = Header(None), x_scopeguard_redteam: str | None = Header(None),
                db: Session = Depends(get_db)):
    key = agent_key or (authorization[7:] if authorization and authorization.lower().startswith("bearer ") else None)
    try:
        rpc = await request.json()
    except Exception:
        return rpc_error(None, -32700, "Parse error")
    if not isinstance(rpc, dict):
        return rpc_error(None, -32600, "Batch requests are not supported")
    rpc_id, method = rpc.get("id"), rpc.get("method")

    agent = eng.agent_by_key(db, key) if key else None
    if agent is None:
        return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": "Unknown agent key"}},
                            status_code=401)
    tenant = db.get(Tenant, agent.tenant_id)
    if not agent.upstream_url:
        return rpc_error(rpc_id, -32000, "Agent has no upstream MCP server configured")
    ok, why = upstream_allowed(agent.upstream_url)
    if not ok:
        return rpc_error(rpc_id, -32000, f"Upstream refused by ScopeGuard: {why}")

    fwd_headers = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
    for h in PASS_HEADERS:
        if h in request.headers:
            fwd_headers[h] = request.headers[h]

    params = rpc.get("params") or {}
    guarded = method in ("tools/call", "resources/read")
    task = confidence = d = res = None
    vp_detail: dict = {}
    tool = action = uri = dest = None
    flags = eng.ToolFlags()
    extra: list[str] = []
    cmd = cg.Scan()

    if guarded:
        if method == "tools/call":
            tool = params.get("name")
            args = params.get("arguments") or {}
            action, uri, dest = eng.map_tool_call(agent.tool_map, tool, args)
            flags = eng.tool_flags(agent.tool_map, tool, args)
            if action == "send":
                spec = (agent.tool_map or {}).get(tool) or {}
                extra = [x for x in ew.recipients_in_args(args, spec.get("destination_arg")) if x != dest]
                if extra:
                    vp_detail = {"extra_destinations": extra}
            cmd = cg.scan_call(args, action)
            if cmd.autorun_paths and tenant.autorun_guard == "approve":
                flags.needs_approval = True  # a named human approves this exact write, once
        else:
            action, uri = "read", str(params.get("uri", ""))
        task, confidence = eng.find_task(db, agent, x_task_id)
        run = eng.redteam_run(db, agent, task, x_scopeguard_redteam)
        d, res = eng.check(db, tenant, agent, task, action, uri, dest, flags=flags, extra_destinations=extra)
        if method == "tools/call":
            d, seen = guard_commands(db, tenant, task, cmd, d)
            vp_detail = {**vp_detail, **seen}
        if run is not None:
            return redteam_reply(db, tenant, agent, task, run, rpc_id, d, res, action, uri, dest, tool, flags,
                                 confidence)
        if method == "tools/call":
            # Step 0: virtual patches. Restrict-only, and an operator switched each one on
            # explicitly, so an active deny patch blocks in monitor mode too.
            vp = vpatch.evaluate(db, tenant, agent, tool, args, uri)
            if vp.block is not None:
                return patch_block(db, tenant, agent, task, rpc_id, d, res, action, uri, dest, tool, confidence, vp)
            if vp.flags:
                d.reasons = d.reasons + ["virtual_patch"]
                if d.action == "allow":
                    d.action = "flag"
            vp_detail = {**vp_detail, **vp.detail}
            # Early warning: a tool whose definition changed since approval (rug pull) or whose
            # description hides instructions (poisoning). Blocked in enforce mode when the tenant
            # turned block_tool_drift on; otherwise the call goes ahead flagged.
            held = ew.tool_held(db, tenant, agent, tool)
            if held is not None:
                why = "tool_poisoning" if held.poisoned else "tool_drift"
                vp_detail = {**vp_detail, "tool_baseline": held.id}
                if tenant.block_tool_drift and tenant.mode == "enforce":
                    d = Decision("deny", d.reasons + [why], d.crossing, d.new_groups)
                else:
                    d.reasons = d.reasons + [why]
                    if d.action == "allow":
                        d.action = "flag"
        if not d.proceeds:
            approval = None
            if d.action == "approve_required" and task is not None:
                approval = eng.request_approval(db, tenant, agent, task, d, uri, flags)
            ev = eng.record(db, tenant, agent, task, action=action, uri=uri, decision=d.action,
                            reasons=d.reasons, res=res, confidence=confidence,
                            severity=d.severity(res.sensitivity), tool=tool, destination=dest,
                            detail={"crossing": list(d.crossing.groups) if d.crossing else None,
                                    "approval_id": approval.id if approval else None, **vp_detail})
            if approval:
                what = "information barrier" if approval.kind == "wall" else "high-risk action"
                return rpc_error(rpc_id, ERR_PENDING, f"Pending approval ({what})",
                                 {"approval_id": approval.id, "kind": approval.kind,
                                  "groups": [approval.group_a, approval.group_b], "event_seq": ev.seq})
            return rpc_error(rpc_id, ERR_BLOCKED, "Blocked by ScopeGuard policy",
                             {"reasons": d.reasons, "event_seq": ev.seq,
                              **({"hint": vp_detail["hint"]} if "hint" in vp_detail else {})})

    try:
        up = await _client(request).post(agent.upstream_url, json=rpc, headers=fwd_headers)
    except httpx.HTTPError as exc:
        if guarded:
            eng.record(db, tenant, agent, task, action=action, uri=uri, decision="error",
                       reasons=[], res=res, confidence=confidence, tool=tool, destination=dest,
                       detail={"upstream_error": str(exc)[:200]})
        return rpc_error(rpc_id, -32000, "Upstream MCP server unreachable")

    out_headers = {h: up.headers[h] for h in PASS_HEADERS if h in up.headers}
    if rpc_id is None:  # notification: nothing to return
        return Response(status_code=202, headers=out_headers)
    msg = parse_upstream(up, rpc_id)
    if msg is None:
        return rpc_error(rpc_id, -32603, "Upstream returned no response")

    if method == "initialize":
        server = record_assets(db, agent, params.get("clientInfo"), (msg.get("result") or {}).get("serverInfo"))
        eng.record_admin(db, tenant, agent.owner_email, "mcp/initialize",
                         {"server": server, "client": params.get("clientInfo")}, agent_id=agent.id)
        refused = check_server(db, tenant, agent, server, rpc_id)
        if refused is not None:
            return refused

    if method == "tools/list" and isinstance(msg.get("result"), dict) \
            and isinstance(msg["result"].get("tools"), list):
        msg = review_tools(db, tenant, agent, msg, continuation=bool(params.get("cursor")))

    if guarded:
        text = response_text(msg)
        cls = classify_text(text, regions=tenant.pii_regions, sectors=tenant.sectors) if text else None
        final, reasons = d.action, list(d.reasons)
        if cls:
            sens = cls.sensitivity
            if RANK[sens] > RANK[res.sensitivity]:
                res.sensitivity = sens  # what came back is more sensitive than the path rules said
            eng.remember_classification(db, tenant, uri, res.sensitivity, cls.tags, cls.content_hash)
            if task is not None and RANK[res.sensitivity] > RANK[task.sensitivity_ceiling]:
                reasons.append("response_withheld")
                final = "deny" if tenant.mode == "enforce" else "flag"
        # Early warning: instructions planted in the content (prompt injection), and secrets.
        injected = None
        if text and (tenant.injection_guard or "block") != "off":
            scan = ew.scan_injection(text)
            if scan.suspected:
                injected = scan.signals
                reasons.append("injection_suspected")
                if tenant.injection_guard == "withhold" and tenant.mode == "enforce":
                    final = "deny"
                elif final == "allow":
                    final = "flag"
        if cls and "secret" in cls.tags:
            reasons.append("secret_exposed")
            if final == "allow":
                final = "flag"
        # Walls on content: restricted-list names in what came back put the content in their group.
        rl = eng.scan_restricted(db, tenant, text)
        if rl.hits and task is not None:
            content = Access(action=action, uri=uri, sensitivity=res.sensitivity, groups=rl.groups)
            crossing = wall_crossing(eng.owner_groups(db, agent), eng.task_view(task), content,
                                     eng.barriers_for(db, tenant.id), eng.approved_crossings(db, task, utcnow()))
            res.groups = sorted(set(res.groups) | set(rl.groups))
            res.mnpi = res.mnpi or rl.mnpi
            if crossing:
                reasons.append("wall_crossing")
                final = "deny" if tenant.mode == "enforce" else "flag"
        withheld = final == "deny"
        if not withheld:
            eng.commit_effects(db, task, action, res, d, flags)
            if injected and task is not None and not task.injection_seen:
                # The agent now has the planted text in its context: mark the task so its next
                # send or write is stopped (policy rule injection_followup).
                task.injection_seen, task.injection_source = True, uri
                db.commit()
        ev = eng.record(db, tenant, agent, task, action=action, uri=uri, decision=final, reasons=reasons,
                        res=res, confidence=confidence,
                        severity=Decision(final, reasons).severity(res.sensitivity),
                        tool=tool, destination=dest, nbytes=len(up.content),
                        snippet=cls.redacted_snippet if cls else None,
                        detail={"pii_counts": cls.counts if cls else {},
                                "restricted_hits": rl.hits, **vp_detail,
                                **({"injection_signals": injected} if injected else {})})
        if withheld:
            return rpc_error(rpc_id, ERR_BLOCKED, "Blocked by ScopeGuard policy",
                             {"reasons": reasons, "event_seq": ev.seq})
    return JSONResponse(msg, headers=out_headers)
