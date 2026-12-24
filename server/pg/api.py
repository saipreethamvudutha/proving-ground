"""HTTP API. Requests only read data or change the queue. They never run a tool."""
import socket
import threading
from contextlib import asynccontextmanager
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import evidence, queue, tracing
from .config import ROOT, settings
from .connectors import CONNECTORS
from .api_work import router
from .db import Session
from .models import Activity, Evidence, Result, Run, Target

@asynccontextmanager
async def lifespan(_: FastAPI):
    # Version checks start each tool once. Do it early, so the first page load is not slow.
    threading.Thread(target=lambda: [c.health() for c in CONNECTORS.values()], daemon=True).start()
    yield


app = FastAPI(title="Proving Ground API", version="0.1.0", lifespan=lifespan)
# Sign-on arrives in M5. Until then the API is local only, and these two checks
# stop other websites in the user's browser from driving it.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

app.include_router(router)


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.method not in ("GET", "HEAD") and request.headers.get("x-pg-request") != "1":
        return JSONResponse({"detail": "missing X-PG-Request header"}, 403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                           "frame-ancestors 'none'; base-uri 'none'")
    return response


def db():
    with Session.begin() as session:
        yield session


Db = Depends(db)
MAX_ID = 2**63 - 1
Id = Annotated[int, Path(ge=1, le=MAX_ID)]


class NewRun(BaseModel):
    target_id: int = Field(ge=1, le=2**31 - 1)
    tool: str
    params: dict[Literal["suite", "repeats", "prompts"], int | Literal["quality", "security", "basic", "conversations", "holdout"]] = Field(default_factory=dict)
    timeout_s: int = Field(default=900, ge=10, le=7200)


def reachable(url: str) -> bool:
    parts = urlsplit(url)
    try:
        socket.create_connection((parts.hostname, parts.port), 0.3).close()
        return True
    except OSError:
        return False


def run_json(r: Run, target: Target) -> dict:
    keys = ("id", "tool", "category", "trigger", "status", "summary", "progress", "error", "tool_version",
            "dataset_version", "target_version", "model_version", "attempts", "cancel_requested", "created_at", "started_at",
            "finished_at", "params", "timeout_s")
    return {k: getattr(r, k) for k in keys} | {"target": target.name, "target_id": target.id}


def find(session: DbSession, model, key: int):
    row = session.get(model, key)
    if row is None:
        raise HTTPException(404, "not found")
    return row


@app.get("/api/health")
def health(s: DbSession = Db):
    s.scalar(select(1))
    return {"ok": True}


@app.get("/api/targets")
def targets(s: DbSession = Db):
    return [{k: getattr(t, k) for k in ("id", "name", "kind", "base_url", "version", "product", "approved")}
            for t in s.scalars(select(Target).order_by(Target.id))]


@app.get("/api/tools")
def tools():
    return [{"name": c.name, "title": c.title, "category": c.category, "official_ui": c.official_ui,
             "ui_url": c.ui_url, "target_kind": c.target_kind, "ui_running": bool(c.ui_url) and reachable(c.ui_url), **vars(c.health())}
            for c in CONNECTORS.values()]


@app.get("/api/overview")
def overview(s: DbSession = Db):
    """Latest finished run per tool and target. Scores of different tools are never combined."""
    latest = (select(func.max(Run.id)).where(Run.status.in_(("passed", "failed", "error")), ~Run.params.has_key("case"))
              .group_by(Run.tool, Run.target_id, Run.category))
    rows = s.execute(select(Run, Target).join(Target).where(Run.id.in_(latest)).order_by(Run.tool, Target.id)).all()
    live = s.execute(select(Run, Target).join(Target).where(Run.status.in_(("queued", "running"))).order_by(Run.id)).all()
    out = {"live": [run_json(r, t) for r, t in live]}
    for category in ("eval", "security"):
        out[category] = [run_json(r, t) for r, t in rows if r.category == category]
    return out


@app.get("/api/runs")
def runs(tool: str | None = None, before: Annotated[int | None, Query(ge=1, le=MAX_ID)] = None, limit: int = 50,
         suites: bool = False, s: DbSession = Db):
    q = select(Run, Target).join(Target).order_by(Run.id.desc()).limit(max(1, min(limit, 200)))
    if tool:
        q = q.where(Run.tool == tool)
    if suites:
        q = q.where(Run.params.has_key("suite"))
    if before:
        q = q.where(Run.id < before)
    return [run_json(r, t) for r, t in s.execute(q)]


@app.post("/api/runs", status_code=202)
def start(body: NewRun, s: DbSession = Db):
    tool = CONNECTORS.get(body.tool)
    if tool is None:
        raise HTTPException(404, "unknown tool")
    if not (h := tool.health()).installed:
        raise HTTPException(409, f"{tool.title} is not installed. {h.message}")
    target = s.get(Target, body.target_id)
    if target is not None and target.kind != tool.target_kind:
        raise HTTPException(409, f"{tool.title} tests targets of type {tool.target_kind}, not {target.kind}")
    params, allowed = dict(body.params), {"promptfoo": ("quality", "security", "basic"), "inspect": ("conversations", "holdout")}.get(tool.name)
    if allowed:
        if params.setdefault("suite", allowed[0]) not in allowed:
            raise HTTPException(422, f"{tool.title} has no suite called {params['suite']}")
    elif "suite" in params:
        raise HTTPException(422, f"{tool.title} has no suites")
    try:
        run = queue.enqueue(s, target_id=body.target_id, tool=tool.name, category=tool.category_of(params), trigger="Dashboard",
                            actor="local user", params=params, timeout_s=body.timeout_s)
    except queue.NotApproved as exc:
        raise HTTPException(403, str(exc)) from None
    return {"id": run.id}


@app.post("/api/runs/{run_id}/cancel", status_code=202)
def cancel(run_id: Id, s: DbSession = Db):
    find(s, Run, run_id)
    if not queue.cancel(s, run_id, "local user"):
        raise HTTPException(409, "run already finished")
    return {"id": run_id}


@app.get("/api/runs/{run_id}")
def run_detail(run_id: Id, s: DbSession = Db):
    run = find(s, Run, run_id)
    results = s.scalars(select(Result).where(Result.run_id == run_id).order_by(Result.id).limit(2000))
    files = s.scalars(select(Evidence).where(Evidence.run_id == run_id).order_by(Evidence.id))
    return run_json(run, s.get(Target, run.target_id)) | {
        "results": [{k: getattr(r, k) for k in ("id", "case_id", "passed", "detail", "evidence_id")} | {"traces": [
            f"{settings.trace_url}/redirects/traces/{tracing.trace_id(r.id, n)}" for n in range(len(tracing.answers(r.detail)))] if settings.trace_url else []}
            for r in results],
        "evidence": [{"id": e.id, "name": e.name, "sha256": e.sha256, "size": e.size, "intact": evidence.verify(e)}
                     for e in files]}


def intact(s: DbSession, evidence_id: int) -> Evidence:
    ev = find(s, Evidence, evidence_id)
    if s.get(Run, ev.run_id).params.get("suite") == "holdout":
        raise HTTPException(403, "this file holds the hidden test set, which is reported only as totals")
    if not evidence.verify(ev):
        raise HTTPException(409, "file is missing or does not match its recorded hash")
    return ev


@app.get("/api/evidence/{evidence_id}")
def raw(evidence_id: Id, s: DbSession = Db):
    """The exact stored bytes, always as plain text, because tool output is hostile."""
    ev = intact(s, evidence_id)
    return FileResponse(settings.evidence_dir / ev.path, media_type="text/plain; charset=utf-8",
                        headers={"Content-Security-Policy": "sandbox; default-src 'none'"})


# Sandboxed pages have no localStorage, and some reports crash without it.
MEMORY_STORAGE = """<script>for (const name of ["localStorage", "sessionStorage"]) {
  const m = new Map();
  Object.defineProperty(window, name, {value: {getItem: k => m.get(String(k)) ?? null, setItem: (k, v) => void m.set(String(k), String(v)),
    removeItem: k => void m.delete(String(k)), clear: () => m.clear(), key: i => [...m.keys()][i] ?? null, get length() { return m.size; }}});
}</script>"""


def report_html(s: DbSession, evidence_id: int) -> str:
    ev = intact(s, evidence_id)
    if not ev.name.endswith(".html"):
        raise HTTPException(404, "not a report")
    return (settings.evidence_dir / ev.path).read_text("utf-8", "replace")


@app.get("/api/evidence/{evidence_id}/view")
def view(evidence_id: Id, s: DbSession = Db):
    """A tool's HTML report inside a frame that may only ever show this server.

    A sandbox alone lets a script leak data by navigating away. The wrapper's
    frame-src stops that.
    """
    report_html(s, evidence_id)
    return HTMLResponse(f"""<!doctype html><html lang="en"><title>Tool report</title>
<style>html,body,iframe{{margin:0;border:0;width:100%;height:100%;display:block}}</style>
<iframe title="Tool report" sandbox="allow-scripts" src="/api/evidence/{evidence_id}/content"></iframe></html>""", headers={
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-src 'self'; frame-ancestors 'none'"})


@app.get("/api/evidence/{evidence_id}/content")
def content(evidence_id: Id, request: Request, s: DbSession = Db):
    if request.headers.get("sec-fetch-dest") != "iframe":
        raise HTTPException(403, "reports open only inside the viewer")
    html = report_html(s, evidence_id)
    return HTMLResponse(html.replace("<head>", "<head>" + MEMORY_STORAGE, 1), headers={
        "Content-Security-Policy": "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; "
                                   "style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'"})


@app.get("/api/activity")
def activity(s: DbSession = Db):
    rows = s.scalars(select(Activity).order_by(Activity.id.desc()).limit(100))
    return [{k: getattr(a, k) for k in ("id", "at", "actor", "action", "detail")} for a in rows]


WEB = ROOT / "web/dist"
if WEB.is_dir():
    app.mount("/", StaticFiles(directory=WEB, html=True), name="web")
