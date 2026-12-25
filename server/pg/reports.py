"""SARIF, CSV and PDF reports, SARIF import, and evidence packages with hashes."""
import csv
import hashlib
import io
import json
import os
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from fpdf import FPDF
from sqlalchemy import Text, case, cast, func, or_, select
from sqlalchemy.orm import Session as DbSession
from starlette.background import BackgroundTask

from . import evidence, findings, gate, notify, report, signing, stats, traffic
from .api_work import Filters, Id, find, views
from .auth import Db, Me, need
from .clean import clean
from .config import settings
from .models import SEVERITIES, Activity, Evidence, EvidenceRemoved, Finding, FindingEvent, FindingSource, Result, Run, Target

router = APIRouter(prefix="/api")
IMPORT, TRAFFIC = "sarif-import", "traffic-import"
LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
BACK = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
MAX_RESULTS, MAX_PACKAGE_MB = 2000, 500  # 2000 results take about ten seconds
TargetId = Annotated[int | None, Query(ge=1, le=2**31 - 1)]
# Hints for an auditor, not a claim. The person who audits decides what a control needs.
SOC2 = [("CC6.1", "Sign-on, roles and project separation", "activity.csv in the package of a period"), ("CC7.1", "Vulnerability scans and their findings", "security runs"),
        ("CC7.2", "Scheduled checks and missed runs", "scheduled runs"), ("CC8.1", "Release gate, baselines and reviews before a change", "eval and security runs")]


View = Literal["open", "overdue", "kev", "fixed", "accepted", "closed", "all"]


def rows(s: DbSession, where: list, view: str) -> list[tuple[Finding, str, list[FindingSource]]]:
    q = select(Finding, Target.name).join(Target).where(*where, views()[view]).order_by(case({v: i for i, v in enumerate(SEVERITIES)}, value=Finding.severity), Finding.id)
    found, sources = s.execute(q).all(), {}
    for x in s.scalars(select(FindingSource).where(FindingSource.finding_id.in_([f.id for f, _ in found])).order_by(FindingSource.id)):
        sources.setdefault(x.finding_id, []).append(x)
    return [(f, t, sources.get(f.id, [])) for f, t in found]


def named(kind: str, ext: str) -> dict:
    return {"Content-Disposition": f'attachment; filename="proving-ground-{kind}-{datetime.now(timezone.utc):%Y-%m-%d}.{ext}"'}


def cell(v) -> str:
    """A spreadsheet runs text that starts like a formula, and this text comes from hostile tools."""
    v = "" if v is None else str(v)
    return "'" + v if v.lstrip()[:1] in ("=", "+", "-", "@") or v[:1] in ("\t", "\r", "\n") else v


@router.get("/reports/findings.csv")
def as_csv(where: Filters, view: View = "all", open_only: bool = False, s: DbSession = Db):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["id", "severity", "status", "title", "target", "location", "tools", "owner", "due", "first seen", "last seen", "cve", "cwe", "cvss", "cvss source", "epss", "known exploited",
                "risk owner", "risk reason", "risk expires"])
    for f, target, src in rows(s, where, "open" if open_only else view):
        r = f.refs
        w.writerow([cell(v) for v in (f.id, f.severity, f.status, f.title, target, f.location, " ".join(sorted({x.tool for x in src})), f.owner, f"{f.due_at:%Y-%m-%d}", f"{f.created_at:%Y-%m-%d}",
                                      f"{f.last_seen_at:%Y-%m-%d}", r.get("cve"), " ".join(r.get("cwe") or []), r.get("cvss"), r.get("cvss_source"), r.get("epss"), r.get("kev"), f.risk_owner,
                                      f.risk_reason, f.risk_expires and f"{f.risk_expires:%Y-%m-%d}")])
    return Response(out.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8", headers=named("findings", "csv"))


def activity_filters(q: Annotated[str, Query(max_length=100, pattern=r"^[^\x00]*$")] = "", action: Annotated[str, Query(max_length=100, pattern=r"^[a-z.]*$")] = "",
                     days: Annotated[int | None, Query(ge=1, le=3660)] = None) -> list:
    out = [Activity.action.startswith(action, autoescape=True)] if action else []
    if days:
        out.append(Activity.at > func.now() - timedelta(days=days))
    return out + [or_(Activity.actor.icontains(w, autoescape=True), Activity.action.icontains(w, autoescape=True), cast(Activity.detail, Text).icontains(w, autoescape=True)) for w in q.split()]


ActivityFilters = Annotated[list, Depends(activity_filters)]


@router.get("/activity")
def activity(where: ActivityFilters, before: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None, s: DbSession = Db):
    """The newest 100 entries that match, or the 100 before an entry."""
    q = select(Activity).where(*where, *([Activity.id < before] if before else [])).order_by(Activity.id.desc()).limit(100)
    return [{k: getattr(a, k) for k in ("id", "at", "actor", "action", "detail")} for a in s.scalars(q)]


def activity_csv(s: DbSession, where: list) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["id", "time (UTC)", "project", "who", "action", "detail"])
    for a in s.scalars(select(Activity).where(*where).order_by(Activity.id).execution_options(yield_per=2000)):
        w.writerow([a.id, f"{a.at.astimezone(timezone.utc):%Y-%m-%d %H:%M:%S}", a.project_id, cell(a.actor), cell(a.action), cell(json.dumps(a.detail, ensure_ascii=False))])
    return out.getvalue()


@router.get("/reports/activity.csv")
def activity_as_csv(where: ActivityFilters, s: DbSession = Db):
    return Response(activity_csv(s, where).encode("utf-8-sig"), media_type="text/csv; charset=utf-8", headers=named("activity", "csv"))


def place(location: str) -> dict:
    file, _, line = location.rpartition(":")
    region = {"region": {"startLine": int(line)}} if file and line.isascii() and line.isdigit() and 0 < int(line) < 10**7 else {}
    return {"physicalLocation": {"artifactLocation": {"uri": (file if region else location) or "unknown"}, **region}}


def sarif(found) -> dict:
    rules, results = {}, []
    for f, target, src in found:
        rule = src[-1].rule if src else f.category
        rules.setdefault(rule, {"id": rule, "properties": {"tags": sorted({f.category, *(f.refs.get("cwe") or [])})}})
        # Readers of the file must not take a repaired or dismissed problem for a live one.
        settled = {"suppressions": [{"kind": "external", "status": "accepted", "justification": f.risk_reason if f.status == "Risk accepted" else "Closed as not an issue"}]} \
            if f.status == "Risk accepted" or (f.status == "Closed" and f.resolution != "fixed") else {"baselineState": "absent"} if f.status in ("Retested", "Closed") else {}
        results.append({"ruleId": rule, "level": LEVELS[f.severity], "message": {"text": f.title}, "locations": [place(f.location)], "partialFingerprints": {"provingGround/v1": f.key}, **settled,
                        "properties": {"findingId": f.id, "severity": f.severity, "category": f.category, "status": f.status, "target": target, "tools": sorted({x.tool for x in src}), "owner": f.owner,
                                       "refs": f.refs}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": {
        "name": "Proving Ground", "rules": list(rules.values())}}, "results": results}]}


@router.get("/reports/findings.sarif")
def as_sarif(where: Filters, view: View = "all", open_only: bool = False, s: DbSession = Db):
    return Response(json.dumps(sarif(rows(s, where, "open" if open_only else view)), indent=1), media_type="application/sarif+json", headers=named("findings", "sarif"))


def text(v, size: int = 300) -> str:
    v = str(v if v is not None else "")
    v = v if len(v) <= size else v[:size - 3] + "..."
    return "".join(c if c.isprintable() else " " for c in v).encode("latin-1", "replace").decode("latin-1")


class Report(FPDF):
    def footer(self):
        self.set_y(-12)
        self.set_font("helvetica", size=8)
        self.set_text_color(90)
        self.cell(0, 6, f"Proving Ground. Page {self.page_no()} of {{nb}}", align="C")


@router.get("/reports/findings.pdf")
def as_pdf(target_id: TargetId = None, s: DbSession = Db):
    found = rows(s, [Finding.target_id == target_id] if target_id else [], "open")
    targets = s.scalars(select(Target).where(Target.kind == "agent", Target.approved, *([Target.id == target_id] if target_id else [])).order_by(Target.id)).all()
    pdf = Report()
    pdf.set_title("Security and eval report")
    pdf.set_auto_page_break(True, 18)
    pdf.add_page()
    write = lambda words, size=10, style="", h=5: (pdf.set_font("helvetica", style, size), pdf.multi_cell(0, h, text(words, 2000), new_x="LMARGIN", new_y="NEXT"))  # noqa: E731
    write("Security and eval report", 18, "B", 9)
    write(f"Made on {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC. Open findings only.")
    pdf.ln(4)
    write("Release gate", 13, "B", 7)
    for t in targets:
        g = gate.evaluate(s, t)
        write(f"{t.name}, version {t.version}: {'pass' if g['passed'] else 'blocked'}", 10, "B")
        for part in ("eval", "security"):
            write(f"{part.capitalize()}: " + ("pass" if g[part]["passed"] else ". ".join(g[part]["reasons"])) + ".")
        pdf.ln(2)
    if not targets:
        write("No approved agent.")
    pdf.ln(2)
    write(f"Open findings ({len(found)})", 13, "B", 7)
    count = {v: sum(f.severity == v for f, _, _ in found) for v in SEVERITIES}
    write(", ".join(f"{n} {v}" for v, n in count.items()) + ". Tools are never combined into one score.")
    pdf.ln(2)
    pdf.set_font("helvetica", size=8)
    pdf.set_draw_color(190)
    with pdf.table(col_widths=(8, 12, 50, 28, 32, 16), text_align="LEFT", line_height=4.5) as table:
        for r in [("No.", "Severity", "Finding", "Target", "Location", "Due"), *((f.id, f.severity, text(f.title, 160), text(t, 80), text(f.location, 90), f"{f.due_at:%Y-%m-%d}") for f, t, _ in found[:500])]:
            line = table.row()
            for v in r:
                line.cell(text(v))
    if len(found) > 500:
        write(f"{len(found) - 500} more findings are in the CSV report.")
    pdf.ln(4)
    write("Suggested SOC 2 controls. Confirm each with your auditor. This report does not claim compliance.", 9, "B")
    for control, what, _ in SOC2:
        write(f"{control}: {what}", 9)
    return Response(bytes(pdf.output()), media_type="application/pdf", headers=named("report", "pdf"))


def package(s: DbSession, runs: list[Run], me, days: int | None = None) -> Path:
    """A zip with raw files, results, reviews and a list of hashes, so it can be checked without this platform."""
    names = dict(s.execute(select(Target.id, Target.name)).all())
    removed = dict(s.execute(select(EvidenceRemoved.evidence_id, EvidenceRemoved.at).join(Evidence, Evidence.id == EvidenceRemoved.evidence_id).where(Evidence.run_id.in_([r.id for r in runs]))).all())
    fd, path = tempfile.mkstemp(suffix=".zip", prefix="pg-evidence-")
    sums, listed, size = [], [], 0
    try:
        with os.fdopen(fd, "wb") as raw, zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as z:
            def add(name: str, data: bytes) -> None:
                z.writestr(name, data)
                sums.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
            for r in runs:
                hidden, files = r.params.get("suite") == "holdout", []
                for e in s.scalars(select(Evidence).where(Evidence.run_id == r.id).order_by(Evidence.id)):
                    state = "left out: hidden test set" if hidden else f"removed on {removed[e.id]:%Y-%m-%d} after the time it had to be kept" if e.id in removed else "included" if evidence.verify(e) else "MISSING OR CHANGED since it was recorded"
                    name = f"runs/{r.id}/{e.id}-{Path(e.name).name}"
                    if state == "included":
                        size += e.size
                        if size > MAX_PACKAGE_MB * 1048576 or len(sums) > 60_000:  # above that a zip needs another form
                            raise HTTPException(413, f"more than {MAX_PACKAGE_MB} MB or 60000 files. Choose a shorter period")
                        data = (settings.evidence_dir / e.path).read_bytes()
                        if hashlib.sha256(data).hexdigest() != e.sha256:
                            state = "MISSING OR CHANGED since it was recorded"
                        else:
                            add(name, data)
                    files.append({"file": name, "recorded_sha256": e.sha256, "recorded_at": e.created_at.isoformat(), "state": state})
                counts, why = gate.counts_as_evidence(r)
                listed.append({"run": r.id, "tool": r.tool, "tool_version": r.tool_version, "target": names.get(r.target_id), "target_version": r.target_version, "model": r.model_version,
                               "dataset": r.dataset_version, "category": r.category, "label": r.trigger, "status": r.status, "error": r.error, "started_by": r.requested_by, "started_at": r.started_at and r.started_at.isoformat(),
                               "finished_at": r.finished_at and r.finished_at.isoformat(), "summary": r.summary, "counts_as_evidence": counts, "why": why, "review": r.review, "reviewed_by": r.reviewed_by,
                               "review_note": r.review_note, "files": files})
            if days:
                add("activity.csv", activity_csv(s, activity_filters(days=days)).encode("utf-8-sig"))
            add("manifest.json", json.dumps({"made_at": datetime.now(timezone.utc).isoformat(), "made_by": me.name, "signed_with": signing.fingerprint(), "runs": listed,
                                             "suggested_controls": [{"control": c, "about": a, "look_at": x, "note": "Suggestion. Confirm with your auditor."} for c, a, x in SOC2]}, indent=1).encode())
            z.writestr("SHA256SUMS", every := ("\n".join(sums) + "\n").encode())
            if signature := signing.sign(every):  # the list names every other file, the manifest too
                z.writestr("SHA256SUMS.sig", signature)
    except BaseException:
        Path(path).unlink(missing_ok=True)
        raise
    digest = evidence.digest(Path(path))
    s.add_all(Activity(actor=me.name, action="evidence.exported", detail={"runs": sum(r.project_id == p for r in runs), "sha256": digest, "signed": bool(settings.signing_key)}, project_id=p) for p in sorted({r.project_id for r in runs}))
    return Path(path)


def download(path: Path, kind: str) -> FileResponse:
    return FileResponse(path, media_type="application/zip", headers=named(kind, "zip"), background=BackgroundTask(lambda: path.unlink(missing_ok=True)))


@router.get("/reports/runs/{run_id}.zip")
def one_package(run_id: Id, me: Me, s: DbSession = Db):
    run = find(s, Run, run_id)
    if run.status in ("queued", "running"):
        raise HTTPException(409, "the run has not finished")
    return download(package(s, [run], me), f"run-{run.id}")


@router.get("/reports/evidence.zip")
def packages(me: Me, days: Annotated[int, Query(ge=1, le=366)] = 30, all_runs: bool = False, s: DbSession = Db):
    """Every finished run of the period that counts as evidence, or all of them."""
    runs = s.scalars(select(Run).where(Run.finished_at > func.now() - timedelta(days=days), Run.status.in_(("passed", "failed", "error"))).order_by(Run.id)).all()
    runs = [r for r in runs if all_runs or gate.counts_as_evidence(r)[0]]
    if not runs:
        raise HTTPException(404, "no run of this period counts as evidence yet")
    return download(package(s, runs, me, days), "evidence")


@router.get("/reports/signing-key.pem")
def signing_key():
    """The public half. With it anybody can check a package, see scripts/check_evidence.py."""
    if not (pem := signing.public_pem()):
        raise HTTPException(404, "evidence packages are not signed here. An administrator can set PG_SIGNING_KEY")
    return Response(pem, media_type="application/x-pem-file", headers=named("signing-key", "pem"))


def words(v, size: int) -> str:
    return clean(v)[:size] if isinstance(v, str) else ""


def read_sarif(data: dict) -> list[dict]:
    """Findings of any SARIF 2.1.0 file. Everything in it is hostile, so only text and whole numbers are taken."""
    if not isinstance(data, dict) or data.get("version") != "2.1.0" or not isinstance(data.get("runs"), list) or not data["runs"]:
        raise ValueError("this is not a SARIF 2.1.0 file with at least one run")
    out = []
    for run in data["runs"]:
        driver = run["tool"]["driver"]
        tool, ours = words(driver["name"], 60) or "unknown", driver["name"] == "Proving Ground"
        if not isinstance(run.get("results"), list):
            raise ValueError(f"the run of {tool} has no results, so nothing shows that it checked anything")
        if any(i.get("executionSuccessful") is False for i in run.get("invocations") or []):
            raise ValueError(f"the scan by {tool} did not finish, so its results are not complete")
        rules = {r["id"]: r for r in driver.get("rules") or [] if isinstance(r, dict) and isinstance(r.get("id"), str)}
        for r in run["results"]:
            if r.get("kind", "fail") != "fail" or r.get("suppressions") or r.get("baselineState") == "absent":
                continue
            rule = words(r.get("ruleId"), 200) or "no rule"
            about, props = rules.get(r.get("ruleId"), {}), r.get("properties") or {}
            spot = ((r.get("locations") or [{}])[0].get("physicalLocation")) or {}
            file, line = words((spot.get("artifactLocation") or {}).get("uri"), 350), (spot.get("region") or {}).get("startLine")
            line = line if type(line) is int and 0 < line < 10**7 else None
            message = words((r.get("message") or {}).get("text"), 2000)
            level = r.get("level") or (about.get("defaultConfiguration") or {}).get("level") or "warning"
            severity = props["severity"] if ours and props.get("severity") in SEVERITIES else BACK.get(level, "medium")
            category = words(props.get("category"), 30) if ours else ""
            title = message if ours else words((about.get("shortDescription") or {}).get("text"), 300) or message or rule
            tags = (about.get("properties") or {}).get("tags") or []
            cwes = sorted({f"CWE-{int(t[-1])}" for t in (str(x).lower().replace("_", "-").split("cwe-") for x in tags if isinstance(x, str)) if len(t) == 2 and t[-1].isascii() and t[-1].isdigit()})
            known = words((r.get("partialFingerprints") or {}).get("provingGround/v1"), 64) if ours else ""
            out.append({"known": known, "rule": rule, "file": file, "line": line, "message": message, "tool": tool, "severity": severity, "title": (title.splitlines() or [rule])[0][:300] or rule, "category": category or "imported",
                        "cwe": cwes[:10], "reason": f"Set by {tool}" if ours else f"Reported as {words(level, 20)} by {tool}"})
            if len(out) > MAX_RESULTS:
                raise ValueError(f"more than {MAX_RESULTS} results. Split the file")
    return out


def read_ocsf(rows: list) -> tuple[list[dict], dict[str, float], int]:
    """Prowler's report about a cloud account (json-ocsf): problems, the keys of what only passed with the time of the check, and how much was checked."""
    out, good, bad, accounts = [], {}, set(), set()
    for r in rows:
        if words(((r.get("metadata") or {}).get("product") or {}).get("name"), 60) != "Prowler" or not isinstance(r.get("finding_info"), dict):
            raise ValueError("a list is read only when it is Prowler's report in the format json-ocsf")
        rule, state, thing = words(r["metadata"].get("event_code"), 200), r.get("status_code"), (r.get("resources") or [{}])[0]
        uid, about = words(thing.get("uid"), 350) or words(thing.get("name"), 350), r["finding_info"]
        accounts.add(words(((r.get("cloud") or {}).get("account") or {}).get("uid"), 100))
        if not rule or not uid:
            raise ValueError("an entry has no check or no resource")
        identity = ["cloud", rule, uid]
        key, at = findings.make_key({"identity": identity}), r.get("time")
        if state == "PASS":  # one resource can have several entries, and the oldest one counts
            good[key] = min(good.get(key, float("inf")), at if isinstance(at, int | float) and not isinstance(at, bool) else 0)
            continue
        bad.add(key)  # a check that was not decided proves nothing either
        if state != "FAIL":
            continue
        level = str(r.get("severity")).lower()
        out.append({"known": "", "identity": identity, "rule": rule, "file": uid, "line": None, "message": "\n".join(x for x in (words(r.get("status_detail"), 1500), words((r.get("remediation") or {}).get("desc"), 1500)) if x), "tool": "Prowler",
                    "severity": {"informational": "info"}.get(level, level if level in SEVERITIES else "medium"), "title": (words(about.get("title"), 300).splitlines() or [rule])[0] or rule, "category": "infra", "cwe": [], "reason": f"Rated {level[:20]} by Prowler"})
        if len(out) > MAX_RESULTS:
            raise ValueError(f"more than {MAX_RESULTS} problems. Split the file, for example by service")
    if len(accounts) != 1:
        raise ValueError("the report has to be about one account")
    return out, {k: at for k, at in good.items() if k not in bad}, len(rows)


def account_of(rows: list) -> str:
    return words(((rows[0].get("cloud") or {}).get("account") or {}).get("uid"), 100)


async def body_of(request: Request) -> bytes:
    return await request.body()


@router.post("/import/sarif", status_code=201, dependencies=[need("tester")])
def import_report(target_id: Annotated[int, Query(ge=1, le=2**31 - 1)], me: Me, raw: bytes = Depends(body_of), s: DbSession = Db):
    target = find(s, Target, target_id)
    good, checked, cloud = {}, 1, False
    try:
        data = json.loads(raw)
        if cloud := isinstance(data, list) and bool(data):
            found, good, checked = read_ocsf(data)
        else:
            found = read_sarif(data)
        if (cloud or target.kind == "cloud") and target.base_url.partition(":")[2] != (account_of(data) if cloud else None):
            raise ValueError(f"this report is not about {target.base_url}. Register the account as a target of the kind cloud")
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as exc:
        raise HTTPException(422, str(exc) if type(exc) is ValueError else "this file does not follow the format SARIF 2.1.0 or Prowler json-ocsf") from None
    tools = sorted({f["tool"] for f in found})
    run = Run(project_id=target.project_id, target_id=target.id, tool=IMPORT, category="security", trigger=me.trigger, status="failed" if found else "passed", target_version=target.version,
              tool_version=", ".join(tools)[:60], timeout_s=1, memory_mb=1, max_attempts=1, attempts=1, requested_by=me.name, requested_by_id=me.user_id or me.behalf_of, started_at=func.now(), finished_at=func.now(),
              summary={"passed": 0, "total": len(found), "checked": checked, "imported": True})
    s.add(run)
    s.flush()
    with tempfile.TemporaryDirectory(prefix="pg-import-") as folder:
        path = Path(folder) / ("prowler.ocsf.json" if cloud else "imported.sarif")
        path.write_bytes(raw)
        ev = evidence.store(s, run.id, path)
    # A finding of ours that comes back is the same finding, as long as this target has it.
    mine = set(s.scalars(select(Finding.key).where(Finding.target_id == target.id, Finding.key.in_({f["known"] for f in found}))))
    for f in found:
        spot = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        row = Result(run_id=run.id, case_id=f"{f['rule']} {spot}"[:200], passed=False, detail={k: f[k] for k in ("tool", "rule", "file", "line", "message")}, evidence_id=ev.id)
        s.add(row)
        s.flush()
        findings.ingest(s, run, row, {"identity": f.get("identity") or ["sarif", f["tool"], f["rule"], spot, f["message"]], "rule": f["rule"], "category": f["category"], "title": f["title"], "severity": f["severity"],
                                      "severity_reason": f["reason"], "location": spot, "refs": {"cwe": f["cwe"]} if f["cwe"] else {}, **({"key": f["known"]} if f["known"] in mine else {})})
    if good:  # the same check now passes on the same thing, so a repair is proven
        for f in s.scalars(select(Finding).where(Finding.target_id == target.id, Finding.status == "Fixed", Finding.key.in_(good)).with_for_update()):
            fixed = s.scalar(select(func.max(FindingEvent.at)).where(FindingEvent.finding_id == f.id, FindingEvent.to_status == "Fixed"))
            if fixed and good[f.key] > fixed.replace(tzinfo=fixed.tzinfo or timezone.utc).timestamp():  # an older report knows nothing about the repair
                findings.proven(s, f, run.id, "Prowler")
    s.add(Activity(actor=me.name, action="sarif.imported", detail={"run": run.id, "results": len(found)}, project_id=run.project_id))
    return {"id": run.id, "results": len(found)}


def got_worse(before: tuple[int, int], now: tuple[int, int]) -> str:
    """A warning only when chance is an unlikely reason."""
    if min(before[1], now[1]) < traffic.ENOUGH or now[0] / now[1] >= before[0] / before[1] or stats.fisher(*before, *now) >= 0.05:
        return ""
    return f"Answers with a sign of failure rose from {1 - before[0] / before[1]:.0%} to {1 - now[0] / now[1]:.0%}"


@router.post("/import/traffic", status_code=201, dependencies=[need("tester")])
def import_traffic(target_id: Annotated[int, Query(ge=1, le=2**31 - 1)], me: Me, raw: bytes = Depends(body_of), s: DbSession = Db):
    """What real users asked an agent. Only a version without personal data is kept."""
    target = find(s, Target, target_id)
    if target.kind != "agent":
        raise HTTPException(409, f"{target.name} is not an agent")
    try:
        found = traffic.read(raw)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as exc:
        raise HTTPException(422, str(exc) if type(exc) is ValueError else "this file does not follow a known format. See docs/GUIDE.md") from None
    target = find(s, Target, target_id, lock=True)  # only now, because a large file takes a while to read
    good = sum(not t["signs"] for t in found)
    last = s.scalar(select(Run.summary).where(Run.target_id == target.id, Run.tool == TRAFFIC, Run.review != "rejected").order_by(Run.id.desc()).limit(1))
    drop = got_worse((last["passed"], last["total"]), (good, len(found))) if last else ""
    run = Run(project_id=target.project_id, target_id=target.id, tool=TRAFFIC, category="eval", trigger=me.trigger, status="passed" if good == len(found) else "failed", target_version=target.version, params={"case": "real traffic"},
              tool_version="1.0", timeout_s=1, memory_mb=1, max_attempts=1, attempts=1, requested_by=me.name, requested_by_id=me.user_id or me.behalf_of, started_at=func.now(), finished_at=func.now(),
              summary={"passed": good, "total": len(found), "traffic": True, **({"drop": drop} if drop else {})})
    s.add(run)
    s.flush()
    with tempfile.TemporaryDirectory(prefix="pg-import-") as folder:
        path = Path(folder) / "traffic.json"
        path.write_text(json.dumps(found, ensure_ascii=False, indent=1), "utf-8")
        ev = evidence.store(s, run.id, path)
    s.add_all(Result(run_id=run.id, case_id=f"answer {n}", passed=not t["signs"], detail={"input": t["input"], "output": t["output"], "signs": t["signs"], "trace": t["id"]}, evidence_id=ev.id) for n, t in enumerate(found, 1))
    s.add(Activity(actor=me.name, action="traffic.imported", detail={"run": run.id, "answers": len(found), "failed": len(found) - good}, project_id=run.project_id))
    if drop:
        notify.post(s, run.project_id, f"{target.name} got worse in real use", f"{drop}.\n{settings.public_url}/#/run/{run.id}", on=report.channels(s))
    return {"id": run.id, "results": len(found), "drop": drop}
