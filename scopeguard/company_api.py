"""REST API of the company check and the security analyst."""
from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from . import analyst, company, domains, inventory, logwatch, people
from . import engine as eng
from .api import admin_tenant, allowed_roles, owned
from .db import Case, Finding, ScanRun, SoftwareItem, Tenant
from .gateway import get_db
from .threatwatch import enabled_feeds

router = APIRouter(prefix="/v1")
MAX_UPLOAD = 25_000_000
MAX_DOMAINS = 50
NAME = r"^[\w .@()/+-]{1,120}$"


def upkeep(db: Session) -> None:
    """Runs every hour: look at each domain once a day, refresh the flaw database when it is due."""
    domains.recheck_due(db)
    if "osv" in enabled_feeds():
        inventory.refresh(db)


async def upload_body(request: Request, t: Tenant = Depends(admin_tenant)) -> bytes:
    """Read the file, but stop at the limit instead of filling the memory. Runs after the key check."""
    out = bytearray()
    async for chunk in request.stream():
        out += chunk
        if len(out) > MAX_UPLOAD:
            raise HTTPException(413, f"The file is larger than {MAX_UPLOAD // 1_000_000} MB; split it")
    if not out:
        raise HTTPException(400, "Send the file as the request body")
    return bytes(out)


def _who(db: Session) -> str:
    return db.info.get("via_key", "admin")


def _run(db: Session, t: Tenant, what: str, name: str, fn) -> dict:
    try:
        out = fn(db, db.get(Tenant, t.id))
    except company.CheckError as exc:
        db.rollback()
        raise HTTPException(400, str(exc)) from None
    eng.record_admin(db, t, _who(db), "company/check", {"check": what, "name": name, "found": out["found"],
                                                        "new": out["new"]})
    return out


@router.get("/company")
def get_overview(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Every area with its status. An area nobody checked says so."""
    return company.overview(db, t)


class DomainsIn(BaseModel):
    domains: list[str] = Field(min_length=1, max_length=10)


@router.post("/company/domains")
def add_domains(body: DomainsIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Check your domains now and once a day from here on. Public records and one page request; no probing."""
    try:
        names = list(dict.fromkeys(domains.clean_domain(d) for d in body.domains))
    except company.CheckError as exc:
        raise HTTPException(400, str(exc)) from None
    have = set(db.execute(select(ScanRun.scan).where(ScanRun.tenant_id == t.id, ScanRun.area == "domains")).scalars())
    if len(have | {f"domain:{n}" for n in names}) > MAX_DOMAINS:
        raise HTTPException(400, f"At most {MAX_DOMAINS} domains")
    return [_run(db, t, "domain", n, lambda d, tt, n=n: domains.check(d, tt, n)) for n in names]


@router.post("/company/software")
def upload_software(request: Request, bg: BackgroundTasks, name: str = Query(pattern=NAME),
                    raw: bytes = Depends(upload_body), t: Tenant = Depends(admin_tenant),
                    db: Session = Depends(get_db)):
    """Body: the lock file or SBOM. `name` is app and file name, e.g. loan-app/package-lock.json. Sending
    the same name again replaces the earlier upload, so a build can do it every time."""
    out = _run(db, t, "software", name, lambda d, tt: inventory.upload(d, tt, name, raw))
    if "osv" in enabled_feeds() and inventory.due(db):
        bg.add_task(_refresh, request.app.state.Session)
        out["loading"] = True
    return out


def _refresh(Session) -> None:
    with Session() as db:
        inventory.refresh(db)


@router.post("/company/people")
def upload_people(name: str = Query("accounts", pattern=NAME), raw: bytes = Depends(upload_body),
                  t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Body: the user export of Microsoft 365, Google Workspace, or a plain CSV."""
    return _run(db, t, "people", name, lambda d, tt: people.check_accounts(d, tt, name, raw))


@router.post("/company/logs/{kind}")
def upload_log(kind: str, name: str = Query("log", pattern=NAME), raw: bytes = Depends(upload_body),
               t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Body: a sign-in log (kind=signin) or a web server access log (kind=web). The log is not stored."""
    fn = {"signin": logwatch.check_signins, "web": logwatch.check_weblog}.get(kind)
    if fn is None:
        raise HTTPException(404, "kind is signin or web")
    return _run(db, t, kind, name, lambda d, tt: fn(d, tt, name, raw))


@router.get("/company/basics")
def get_basics(t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return people.basics(db, t)


class BasicsIn(BaseModel):
    answers: dict[str, str]
    by: str = Field(min_length=1, max_length=200)


@router.post("/company/basics")
def post_basics(body: BasicsIn, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return _run(db, t, "basics", body.by, lambda d, tt: people.answer_basics(d, tt, body.answers, body.by))


@router.delete("/company/checks/{scan:path}")
def delete_check(scan: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    """Forget one check and its findings: a domain you sold, an application you retired."""
    run = db.execute(select(ScanRun).where(ScanRun.tenant_id == t.id, ScanRun.scan == scan)).scalar_one_or_none()
    if run is None:
        raise HTTPException(404, "No such check")
    db.delete(run)
    for model in (Finding, SoftwareItem):
        db.execute(delete(model).where(model.tenant_id == t.id, model.scan == scan))
    db.commit()
    eng.record_admin(db, t, _who(db), "company/forget", {"check": scan})
    return {"removed": scan}


@router.get("/findings")
def get_findings(status: str = Query("open", pattern="^(open|resolved|accepted|false_alarm|all)$"),
                 area: str | None = None, limit: int = Query(200, ge=1, le=2000), t: Tenant = Depends(admin_tenant),
                 db: Session = Depends(get_db)):
    return [company.finding_out(f) for f in
            company.list_findings(db, t, None if status == "all" else status, area, limit)]


@router.get("/findings/{finding_id}")
def get_finding(finding_id: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return company.finding_out(owned(db, Finding, finding_id, t), 5000)


class FindingPatch(BaseModel):
    status: str = Field(pattern="^(open|resolved|accepted|false_alarm)$")
    by: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=3, max_length=2000)


@router.patch("/findings/{finding_id}")
def patch_finding(finding_id: str, body: FindingPatch, t: Tenant = Depends(admin_tenant),
                  db: Session = Depends(get_db)):
    f = owned(db, Finding, finding_id, t)
    return company.finding_out(company.decide(db, t, f, body.status, body.by, body.reason))


# ---------------------------------------------------------------- the analyst
class CaseIn(BaseModel):
    question: str = Field("", max_length=2000)
    by: str = Field(min_length=1, max_length=200)


@router.post("/cases")
def open_case(body: CaseIn, request: Request, bg: BackgroundTasks, t: Tenant = Depends(admin_tenant),
              db: Session = Depends(get_db)):
    """Start an investigation. It runs in the background: read /v1/cases/{id} until status is done."""
    if db.execute(select(Case.id).where(Case.tenant_id == t.id, Case.status == "running").limit(1)).first():
        raise HTTPException(409, "An investigation is already running")
    c = Case(tenant_id=t.id, question=body.question, opened_by=body.by)
    db.add(c)
    db.commit()
    eng.record_admin(db, t, body.by, "case/open", {"case": c.id, "mode": t.analyst_mode or "rules"})
    bg.add_task(analyst.run_case, request.app.state.Session, c.id)
    return analyst.case_out(c)


@router.get("/cases")
def list_cases(limit: int = Query(20, ge=1, le=200), t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return [analyst.case_out(c, full=False) for c in db.execute(
        select(Case).where(Case.tenant_id == t.id).order_by(Case.created_at.desc()).limit(limit)).scalars()]


@router.get("/cases/{case_id}")
def get_case(case_id: str, t: Tenant = Depends(admin_tenant), db: Session = Depends(get_db)):
    return analyst.case_out(owned(db, Case, case_id, t))


class ActionIn(BaseModel):
    decision: str = Field(pattern="^(approve|done|reject)$")
    by: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=3, max_length=2000)


@router.post("/cases/{case_id}/actions/{n}")
def decide(case_id: str, n: int, body: ActionIn, request: Request, t: Tenant = Depends(admin_tenant),
           db: Session = Depends(get_db)):
    """Approve, finish or reject one proposed action."""
    c = owned(db, Case, case_id, t)
    if not 0 <= n < len(c.actions or []):
        raise HTTPException(404, "No such action")
    a = c.actions[n]
    if a["status"] in ("done", "rejected"):
        raise HTTPException(409, f"This action is already {a['status']}")
    if body.decision == "done" and a["kind"] != "manual":
        raise HTTPException(400, "ScopeGuard carries this one out itself: approve or reject it")
    route = analyst.ACTION_ROUTES.get(a["kind"])
    if body.decision == "approve" and route and request.state.role not in allowed_roles("POST", route):
        raise HTTPException(403, f"Role '{request.state.role}' may not do this; ask an administrator")
    try:
        return analyst.decide_action(db, db.get(Tenant, t.id), c, n, body.decision, body.by, body.reason)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


