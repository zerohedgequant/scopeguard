import itertools
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from demo.mock_lender_mcp import TOOL_MAP, app as mock_app  # noqa: E402
from demo.mock_llm import app as mock_llm  # noqa: E402
from scopeguard.api import create_tenant_record  # noqa: E402
from scopeguard.app import create_app  # noqa: E402

UPSTREAM = "http://localhost:9100/mcp"


class HostRouter(httpx.AsyncBaseTransport):
    """Send each upstream request to an in-process ASGI app chosen by host name."""

    def __init__(self, routes):
        self.routes = {h: httpx.ASGITransport(app=a) for h, a in routes.items()}

    async def handle_async_request(self, request):
        return await self.routes[request.url.host].handle_async_request(request)


class Env:
    def __init__(self, client: TestClient, admin_key: str):
        self.c = client
        self.admin_key = admin_key
        self.ids = itertools.count(1)

    @property
    def admin(self):
        return {"Authorization": f"Bearer {self.admin_key}"}

    def post(self, path, json=None, **kw):
        r = self.c.post(path, json=json, headers=self.admin, **kw)
        assert r.status_code < 300, r.text
        return r.json()

    def get(self, path):
        r = self.c.get(path, headers=self.admin)
        assert r.status_code < 300, r.text
        return r.json()

    def patch(self, path, json):
        r = self.c.patch(path, json=json, headers=self.admin)
        assert r.status_code < 300, r.text
        return r.json()

    def agent(self, name="support-bot", group="nbfc-support", owner="ops@lender.in"):
        return self.post("/v1/agents", {"name": name, "owner_email": owner, "owner_group": group,
                                        "upstream_url": UPSTREAM, "tool_map": TOOL_MAP})

    def task(self, agent_id, scopes, ceiling="confidential", **kw):
        body = {"agent_id": agent_id, "requested_by": "ops@lender.in", "purpose": kw.pop("purpose", "test"),
                "allowed_scopes": scopes, "sensitivity_ceiling": ceiling, **kw}
        return self.post("/v1/tasks", body)

    def mcp(self, agent_key, method, params=None, task_id=None):
        h = {"Authorization": f"Bearer {agent_key}"}
        if task_id:
            h["X-Task-Id"] = task_id
        r = self.c.post("/mcp", json={"jsonrpc": "2.0", "id": next(self.ids), "method": method,
                                      "params": params or {}}, headers=h)
        return r.json()

    def call(self, agent_key, tool, task_id=None, **args):
        return self.mcp(agent_key, "tools/call", {"name": tool, "arguments": args}, task_id)


@pytest.fixture(autouse=True)
def _rules_only_ner(monkeypatch):
    """Tests use the deterministic rule-based name detector; Presidio has its own test."""
    from scopeguard import ner
    monkeypatch.setenv("SCOPEGUARD_NER", "rules")
    ner._presidio.cache_clear()
    yield
    ner._presidio.cache_clear()


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEGUARD_OPENAI_BASE_URL", "http://fake-llm/v1")
    monkeypatch.setenv("SCOPEGUARD_ANTHROPIC_BASE_URL", "http://fake-llm")
    monkeypatch.setenv("SCOPEGUARD_OPENAI_API_KEY", "sk-provider-openai")
    monkeypatch.setenv("SCOPEGUARD_ANTHROPIC_API_KEY", "sk-provider-anthropic")
    app = create_app(f"sqlite:///{tmp_path}/t.db", sweep_seconds=0,
                     transport=HostRouter({"localhost": mock_app, "fake-llm": mock_llm}))
    with TestClient(app) as client:
        with app.state.Session() as db:
            rec = create_tenant_record(db, "Test NBFC", "enforce")
        e = Env(client, rec["admin_key"])
        e.app = app
        e.tenant_id = rec["tenant_id"]
        yield e
