"""Thin Python SDK for agents that do not speak MCP (blueprint 6.4).

    import scopeguard.sdk as sg

    admin = sg.Admin("http://localhost:8080", admin_key)          # orchestrator side
    agent = sg.Agent("http://localhost:8080", agent_key)          # inside the agent

    with admin.task(agent_id, purpose="Resolve ticket for LN-1042",
                    scopes=["loans://LN-1042/**"], ceiling="confidential",
                    requested_by="ops@lender.in", ttl_minutes=30) as task:

        @agent.guard(action="read", uri="loans://{loan_id}/record", task=task)
        def read_loan(loan_id): ...

        read_loan("LN-1042")      # allowed
        read_loan("LN-2000")      # raises sg.Blocked in enforce mode
    # task closes here; any later call is post_task_access
"""
from __future__ import annotations

import functools
import inspect
from contextlib import contextmanager
from urllib.parse import quote

import httpx


class Blocked(PermissionError):
    def __init__(self, decision: dict):
        self.decision = decision
        super().__init__(f"ScopeGuard {decision.get('decision')}: {', '.join(decision.get('reasons', []))}")


class _Client:
    def __init__(self, endpoint: str, key: str, http: httpx.Client | None = None):
        self.http = http or httpx.Client(base_url=endpoint.rstrip("/"), timeout=10)
        self.headers = {"Authorization": f"Bearer {key}"}

    def _post(self, path: str, json: dict) -> dict:
        r = self.http.post(path, json=json, headers=self.headers)
        r.raise_for_status()
        return r.json()


class Task(dict):
    @property
    def id(self) -> str:
        return self["id"]


class Admin(_Client):
    def open_task(self, agent_id: str, purpose: str, scopes: list[str], requested_by: str,
                  ceiling: str = "internal", destinations: list[str] | None = None,
                  max_reads: int = 100, ttl_minutes: int = 120) -> Task:
        return Task(self._post("/v1/tasks", {
            "agent_id": agent_id, "purpose": purpose, "allowed_scopes": scopes, "requested_by": requested_by,
            "sensitivity_ceiling": ceiling, "allowed_destinations": destinations or [],
            "max_reads": max_reads, "ttl_minutes": ttl_minutes}))

    def close_task(self, task_id: str, reason: str = "done") -> dict:
        return self._post(f"/v1/tasks/{task_id}/close", {"reason": reason})

    @contextmanager
    def task(self, agent_id: str, **kw):
        t = self.open_task(agent_id, **kw)
        try:
            yield t
        finally:
            self.close_task(t.id)


class Agent(_Client):
    def decide(self, action: str, uri: str, task_id: str | None = None,
               destination: str | None = None, tool: str | None = None) -> dict:
        return self._post("/v1/decide", {"action": action, "resource_uri": uri, "task_id": task_id,
                                         "destination": destination, "tool": tool})

    def filter_chunks(self, chunks: list[dict], task: Task | str | None = None) -> list[dict]:
        """Keep only retrieved chunks this agent may read for this task.
        Each chunk: {"id", "uri", "text"?, "groups"?, "sensitivity"?}."""
        tid = task.id if isinstance(task, Task) else task
        r = self._post("/v1/rag/filter", {"task_id": tid, "chunks": chunks})
        ok = set(r["allowed"])
        return [c for c in chunks if c["id"] in ok]

    def guard(self, action: str, uri: str, task: Task | str | None = None, destination_arg: str | None = None):
        """Decorator: ask ScopeGuard before the function runs; raise Blocked unless allowed/flagged.

        `uri` is a template filled from the function's arguments (percent-encoded,
        the same way the gateway does it).
        """
        def wrap(fn):
            sig = inspect.signature(fn)

            @functools.wraps(fn)
            def inner(*args, **kwargs):
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                vals = {k: quote(str(v), safe="@.") for k, v in bound.arguments.items()}
                dest = bound.arguments.get(destination_arg) if destination_arg else None
                tid = task.id if isinstance(task, Task) else task
                d = self.decide(action, uri.format(**vals), task_id=tid, destination=dest, tool=fn.__name__)
                if d["decision"] not in ("allow", "flag"):
                    raise Blocked(d)
                return fn(*args, **kwargs)
            return inner
        return wrap
