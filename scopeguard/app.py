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
from .analyst import close_interrupted
from .api import router as api_router
from .api import slack_router
from .company_api import router as company_router
from .company_api import upkeep
from .db import make_engine, make_sessionmaker
from .gateway import router as gw_router
from .llm_proxy import router as llm_router
from .sweeper import sweep
from .threatwatch import enabled_feeds, store_curated
from .threatwatch import sync as sync_threats

log = logging.getLogger("scopeguard")


def create_app(db_url: str | None = None, sweep_seconds: float | None = None,
               transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    engine = make_engine(db_url)
    Session = make_sessionmaker(engine)
    interval = sweep_seconds if sweep_seconds is not None else float(os.environ.get("SCOPEGUARD_SWEEP_SECONDS", "60"))
    threat_minutes = float(os.environ.get("SCOPEGUARD_THREAT_MINUTES", "60"))
    company_minutes = float(os.environ.get("SCOPEGUARD_COMPANY_MINUTES", "60"))
    stop = threading.Event()
    with Session() as db:
        store_curated(db)  # the hand-checked incidents, so the feed is useful with no internet too
        close_interrupted(db)

    def sweeper_loop():
        while not stop.wait(interval):
            try:
                with Session() as db:
                    sweep(db)
            except Exception:  # keep the loop alive
                log.exception("sweeper failed")

    def threat_loop():
        while not stop.is_set():
            try:
                with Session() as db:
                    sync_threats(db)
            except Exception:  # keep the loop alive
                log.exception("threat feed check failed")
            stop.wait(threat_minutes * 60)

    def company_loop():
        while not stop.is_set():
            try:
                with Session() as db:
                    upkeep(db)
            except Exception:  # keep the loop alive
                log.exception("company check failed")
            stop.wait(company_minutes * 60)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.http = httpx.AsyncClient(timeout=30, transport=transport, follow_redirects=False)
        th = None
        if interval > 0:
            th = threading.Thread(target=sweeper_loop, daemon=True)
            th.start()
            if threat_minutes > 0 and enabled_feeds():
                threading.Thread(target=threat_loop, daemon=True).start()
            if company_minutes > 0:
                threading.Thread(target=company_loop, daemon=True).start()
        yield
        stop.set()
        await app.state.http.aclose()

    app = FastAPI(title="ScopeGuard", version=__version__, lifespan=lifespan,
                  description="Purpose-bound access control and tamper-evident audit for AI agents.")
    app.state.Session = Session
    app.state.engine = engine
    app.include_router(api_router)
    app.include_router(company_router)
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
