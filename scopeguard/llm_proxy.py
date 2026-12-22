"""LLM API proxy with PII redaction: the on-ramp for firms that don't use MCP.

Point any OpenAI- or Anthropic-compatible SDK at ScopeGuard instead of the model
provider, and use the ScopeGuard *agent key* as the API key:

    from openai import OpenAI
    client = OpenAI(base_url="http://scopeguard:8080/llm/openai/v1", api_key="sg_agent_...")

    import anthropic
    client = anthropic.Anthropic(base_url="http://scopeguard:8080/llm/anthropic", api_key="sg_agent_...")

For every request:
  1. Authenticate the agent key -> agent + tenant.
  2. Walk the prompt (messages, system, tool results) and swap PII for placeholders:
       "Aadhaar 2345 6789 0124, PAN ABCPE1234K" -> "Aadhaar <AADHAAR_1>, PAN <PAN_1>"
  3. Forward to the real provider with the provider key that ScopeGuard holds
     (SCOPEGUARD_OPENAI_API_KEY / SCOPEGUARD_ANTHROPIC_API_KEY). Apps never
     hold the provider key, so a leaked app config leaks nothing usable.
  4. Swap placeholders in the reply back to real values (mode "tokenize"), or
     leave them masked (mode "mask"), and stream if the client asked to stream.
  5. Write one audit-chain entry: model, PII counts by type, prompt hash. Never
     the prompt itself.

Gemini, Azure OpenAI, Groq and local vLLM speak the OpenAI format: point
SCOPEGUARD_OPENAI_BASE_URL at them.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field

import httpx
from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.orm import Session

from . import engine as eng
from .classify import DETECTOR_LEVEL, Vault, max_level
from .db import Tenant
from .gateway import get_db

router = APIRouter(prefix="/llm")

# Keys whose string values are structure, not content: never rewrite them.
SKIP_KEYS = {"role", "type", "id", "tool_use_id", "tool_call_id", "name", "model", "media_type",
             "cache_control", "data", "url", "image_url", "signature", "stop_reason", "finish_reason"}
PLACEHOLDER_MAX = 24  # longest placeholder we emit, e.g. "<AADHAAR_123>"


@dataclass
class Provider:
    name: str
    base_env: str
    base_default: str
    key_env: str
    prompt_fields: tuple[str, ...]

    @property
    def base(self) -> str:
        return os.environ.get(self.base_env, self.base_default).rstrip("/")

    def auth_headers(self) -> dict:
        key = os.environ.get(self.key_env)
        if not key:
            return {}
        if self.name == "anthropic":
            return {"x-api-key": key, "anthropic-version": "2023-06-01"}
        return {"authorization": f"Bearer {key}"}


PROVIDERS = {
    "openai": Provider("openai", "SCOPEGUARD_OPENAI_BASE_URL", "https://api.openai.com/v1",
                       "SCOPEGUARD_OPENAI_API_KEY", ("messages",)),
    "anthropic": Provider("anthropic", "SCOPEGUARD_ANTHROPIC_BASE_URL", "https://api.anthropic.com",
                          "SCOPEGUARD_ANTHROPIC_API_KEY", ("messages", "system")),
}
# (provider, path the client calls) -> path on the provider's base URL.
# OpenAI's base URL already ends in /v1, Anthropic's does not.
ROUTES = {("openai", "v1/chat/completions"): "chat/completions", ("anthropic", "v1/messages"): "v1/messages"}


def redact_tree(node, vault: Vault, key: str | None = None):
    """Return a copy of a JSON tree with PII in every content string replaced."""
    if isinstance(node, str):
        return node if key in SKIP_KEYS else vault.tokenize(node)
    if isinstance(node, list):
        return [redact_tree(x, vault, key) for x in node]
    if isinstance(node, dict):
        return {k: redact_tree(v, vault, k) for k, v in node.items()}
    return node


def restore_tree(node, vault: Vault, key: str | None = None):
    if isinstance(node, str):
        return node if key in SKIP_KEYS else vault.restore(node)
    if isinstance(node, list):
        return [restore_tree(x, vault, key) for x in node]
    if isinstance(node, dict):
        return {k: restore_tree(v, vault, k) for k, v in node.items()}
    return node


@dataclass
class StreamRestorer:
    """Restore placeholders in a token stream where "<PAN_1>" may arrive as "<PA" + "N_1>".

    Hold back any tail that could still be the start of a placeholder; release it
    as soon as it either completes or clearly isn't one.
    """
    vault: Vault
    carry: str = ""

    def feed(self, text: str) -> str:
        buf = self.carry + text
        cut = buf.rfind("<")
        if cut != -1 and ">" not in buf[cut:] and len(buf) - cut <= PLACEHOLDER_MAX \
                and all(c.isupper() or c.isdigit() or c == "_" for c in buf[cut + 1:]):
            self.carry, buf = buf[cut:], buf[:cut]
        else:
            self.carry = ""
        return self.vault.restore(buf)

    def flush(self) -> str:
        out, self.carry = self.vault.restore(self.carry), ""
        return out


@dataclass
class CallInfo:
    provider: str
    model: str
    stream: bool
    vault: Vault
    prompt_hash: str
    level: str = "public"
    counts: dict = field(default_factory=dict)


def _agent_key(authorization: str | None, x_api_key: str | None) -> str | None:
    if x_api_key:
        return x_api_key
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:]
    return None


def _record(db: Session, tenant: Tenant, agent, task, info: CallInfo, decision: str, nbytes: int,
            extra: dict | None = None):
    reasons = ["pii_redacted"] if info.counts and tenant.llm_mode != "off" else (["pii_sent"] if info.counts else [])
    res = eng.ResourceInfo(sensitivity=info.level, groups=[], tags=sorted(info.counts), known=True)
    return eng.record(db, tenant, agent, task, action="llm/send", uri=f"llm://{info.provider}/{info.model}",
                      decision=decision, reasons=reasons, res=res, confidence=1.0 if task else 0.6,
                      severity="low" if decision == "redact" else "medium", source="llm_proxy",
                      destination=PROVIDERS[info.provider].base.split("://")[-1].split("/")[0], nbytes=nbytes,
                      detail={"pii_counts": info.counts, "prompt_sha256": info.prompt_hash,
                              "mode": tenant.llm_mode, "stream": info.stream, **(extra or {})})


@router.post("/{provider}/{path:path}")
async def llm(provider: str, path: str, request: Request, authorization: str | None = Header(None),
              x_api_key: str | None = Header(None), x_task_id: str | None = Header(None),
              db: Session = Depends(get_db)):
    if provider not in PROVIDERS or (provider, path) not in ROUTES:
        return JSONResponse({"error": {"message": f"ScopeGuard LLM proxy supports {sorted(ROUTES)}"}}, 404)
    p = PROVIDERS[provider]
    key = _agent_key(authorization, x_api_key)
    agent = eng.agent_by_key(db, key) if key else None
    if agent is None:
        return JSONResponse({"error": {"message": "Unknown ScopeGuard agent key"}}, 401)
    if agent.status == "quarantined":
        return JSONResponse({"error": {"message": "Agent is quarantined by ScopeGuard"}}, 403)
    upstream_headers = p.auth_headers()
    if not upstream_headers:
        return JSONResponse({"error": {"message": f"{p.key_env} is not set on the ScopeGuard server"}}, 500)
    for h in ("anthropic-version", "anthropic-beta", "openai-organization"):
        if h in request.headers:
            upstream_headers[h] = request.headers[h]
    tenant = db.get(Tenant, agent.tenant_id)
    task, _ = eng.find_task(db, agent, x_task_id)

    body = await request.json()
    raw = json.dumps({k: body.get(k) for k in p.prompt_fields}, sort_keys=True)
    # Deal code names and restricted-list companies must not go to an outside model.
    rl = eng.scan_restricted(db, tenant, raw)
    if rl.mnpi:
        res = eng.ResourceInfo(sensitivity="restricted", groups=rl.groups, tags=["mnpi"], known=True, mnpi=True)
        blocked = tenant.mode == "enforce"
        eng.record(db, tenant, agent, task, action="llm/send", uri=f"llm://{provider}/{body.get('model', '?')}",
                   decision="deny" if blocked else "flag", reasons=["mnpi_in_prompt"], res=res, confidence=1.0,
                   severity="critical", source="llm_proxy", detail={"restricted_hits": rl.hits})
        if blocked:
            return JSONResponse({"error": {"type": "scopeguard_blocked", "message":
                                           "Blocked by ScopeGuard: prompt mentions restricted-list names "
                                           f"({', '.join(rl.hits)})"}}, 403)
    vault = Vault(regions=tenant.pii_regions, sectors=tenant.sectors)
    if tenant.llm_mode != "off":
        for f in p.prompt_fields:
            if f in body:
                body[f] = redact_tree(body[f], vault, f if f == "system" else None)
    info = CallInfo(provider, str(body.get("model", "?")), bool(body.get("stream")), vault,
                    hashlib.sha256(raw.encode()).hexdigest(),
                    counts=dict(vault.counts) or _count_only(raw, tenant.pii_regions, tenant.sectors))
    info.level = max_level("internal", *(DETECTOR_LEVEL[k] for k in info.counts))
    decision = "redact" if vault.counts else "allow"
    restore = tenant.llm_mode == "tokenize"
    url = f"{p.base}/{ROUTES[(provider, path)]}"
    client: httpx.AsyncClient = request.app.state.http

    if not info.stream:
        try:
            up = await client.post(url, json=body, headers=upstream_headers)
        except httpx.HTTPError as exc:
            _record(db, tenant, agent, task, info, "error", 0, {"upstream_error": str(exc)[:200]})
            return JSONResponse({"error": {"message": "Model provider unreachable"}}, 502)
        _record(db, tenant, agent, task, info, decision, len(up.content), {"status": up.status_code})
        try:
            data = up.json()
        except ValueError:
            return JSONResponse({"error": {"message": "Non-JSON reply from provider"}}, 502)
        return JSONResponse(restore_tree(data, vault) if restore else data, status_code=up.status_code)

    _record(db, tenant, agent, task, info, decision, 0)
    req = client.build_request("POST", url, json=body, headers=upstream_headers)
    up = await client.send(req, stream=True)

    async def relay():
        """Re-emit the provider's SSE stream event by event, restoring placeholders in text deltas."""
        restorer = StreamRestorer(vault)
        block: list[str] = []
        try:
            async for line in up.aiter_lines():
                if line != "":
                    block.append(line)
                    continue
                if block:
                    for out in _process_event(provider, block, restorer, restore):
                        yield out
                    block = []
            if block:
                for out in _process_event(provider, block, restorer, restore):
                    yield out
        finally:
            await up.aclose()

    return StreamingResponse(relay(), status_code=up.status_code,
                             media_type=up.headers.get("content-type", "text/event-stream"))


def _count_only(raw: str, regions=None, sectors=None) -> dict:
    """With llm_mode 'off' we still count what *would* have been redacted, for the audit log."""
    v = Vault(regions=regions, sectors=sectors)
    v.tokenize(raw)
    return dict(v.counts)


def _delta_text(provider: str, ev: dict):
    """Locate the streamed text fragment in one SSE event, as (container, key)."""
    if provider == "openai":
        for ch in ev.get("choices") or []:
            d = ch.get("delta") or {}
            if isinstance(d.get("content"), str):
                return d, "content"
    elif ev.get("type") == "content_block_delta":
        d = ev.get("delta") or {}
        if d.get("type") == "text_delta":
            return d, "text"
    return None


def _is_block_end(provider: str, ev: dict) -> bool:
    if provider == "openai":
        return any(ch.get("finish_reason") for ch in ev.get("choices") or [])
    return ev.get("type") in ("content_block_stop", "message_delta", "message_stop")


def _tail_event(provider: str, text: str, like: dict | None = None) -> dict:
    if provider == "openai":
        base = {k: v for k, v in (like or {}).items() if k in ("id", "object", "created", "model")}
        return {**base, "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": None}]}
    idx = (like or {}).get("index", 0)
    return {"type": "content_block_delta", "index": idx, "delta": {"type": "text_delta", "text": text}}


def _sse(event_name: str | None, data: str) -> str:
    return (f"event: {event_name}\n" if event_name else "") + f"data: {data}\n\n"


def _process_event(provider: str, lines: list[str], restorer: StreamRestorer, restore: bool):
    """One SSE event in, one or two SSE events out (a held-back tail may be released first)."""
    if not restore:
        yield "\n".join(lines) + "\n\n"
        return
    name = next((ln[6:].strip() for ln in lines if ln.startswith("event:")), None)
    data = "\n".join(ln[5:].lstrip() for ln in lines if ln.startswith("data:"))
    if not data:
        yield "\n".join(lines) + "\n\n"
        return
    if data == "[DONE]":
        tail = restorer.flush()
        if tail:
            yield _sse(None, json.dumps(_tail_event(provider, tail)))
        yield _sse(name, data)
        return
    try:
        ev = json.loads(data)
    except json.JSONDecodeError:
        yield "\n".join(lines) + "\n\n"
        return
    ref = _delta_text(provider, ev)
    if ref is not None:
        holder, k = ref
        holder[k] = restorer.feed(holder[k])
        yield _sse(name, json.dumps(ev))
        return
    if restorer.carry and _is_block_end(provider, ev):
        tail = restorer.flush()
        yield _sse("content_block_delta" if provider == "anthropic" else None,
                   json.dumps(_tail_event(provider, tail, ev)))
    yield _sse(name, json.dumps(restore_tree(ev, restorer.vault)))
