"""FastAPI application: control-plane API + MCP gateway in one self-hostable process."""
from __future__ import annotations

import logging
import os
import threading
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from . import __version__
from .api import router as api_router
from .api import slack_router
from .db import make_engine, make_sessionmaker
from .gateway import router as gw_router
from .llm_proxy import router as llm_router
from .sweeper import sweep

log = logging.getLogger("scopeguard")


def create_app(db_url: str | None = None, sweep_seconds: float | None = None,
               transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    engine = make_engine(db_url)
    Session = make_sessionmaker(engine)
    interval = sweep_seconds if sweep_seconds is not None else float(os.environ.get("SCOPEGUARD_SWEEP_SECONDS", "60"))
    stop = threading.Event()

    def sweeper_loop():
        while not stop.wait(interval):
            try:
                with Session() as db:
                    sweep(db)
            except Exception:  # keep the loop alive
                log.exception("sweeper failed")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.http = httpx.AsyncClient(timeout=30, transport=transport, follow_redirects=False)
        th = None
        if interval > 0:
            th = threading.Thread(target=sweeper_loop, daemon=True)
            th.start()
        yield
        stop.set()
        await app.state.http.aclose()

    app = FastAPI(title="ScopeGuard", version=__version__, lifespan=lifespan,
                  description="Purpose-bound access control and tamper-evident audit for AI agents.")
    app.state.Session = Session
    app.state.engine = engine
    app.include_router(api_router)
    app.include_router(gw_router)
    app.include_router(llm_router)
    app.include_router(slack_router)
    from .scim import router as scim_router
    app.include_router(scim_router)

    @app.get("/health")
    def health():
        return {"ok": True, "version": app.version}

    @app.get("/", response_class=HTMLResponse)
    @app.get("/ui", response_class=HTMLResponse)
    def ui():
        from .ui import PAGE
        return PAGE

    return app
