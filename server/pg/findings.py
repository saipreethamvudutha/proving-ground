"""Findings workflow. The server owns every rule here; the interface only asks."""
import hashlib
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .clean import clean
from .config import settings
from .models import Finding, FindingEvent, FindingSource, Result, Run

DUE_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180, "info": 365}
# What a person may do. Retested is missing on purpose: only a passing retest sets it.
MOVES = {
    "New": {"Confirmed", "Risk accepted", "Closed"},
    "Confirmed": {"Assigned", "Risk accepted", "Closed"},
    "Assigned": {"Fixed", "Risk accepted", "Closed"},
    "Fixed": {"Assigned", "Risk accepted"},
    "Retested": {"Closed", "Assigned"},
    "Closed": {"Confirmed"},
    "Risk accepted": {"Confirmed"},
}


class NotAllowed(Exception):
    pass


def make_key(info: dict) -> str:
    return hashlib.sha256("|".join(str(p).lower() for p in info["identity"]).encode()).hexdigest()


def _move(db: Session, f: Finding, to: str, actor: str, note: str = "", run_id: int | None = None) -> None:
    db.add(FindingEvent(finding_id=f.id, actor=actor, from_status=f.status, to_status=to, note=clean(note), run_id=run_id))
    f.status = to


def ingest(db: Session, run: Run, result: Result, info: dict) -> Finding:
    """Merge one reported problem into the findings list."""
    key = make_key(info)
    f = db.scalar(select(Finding).where(Finding.target_id == run.target_id, Finding.key == key).with_for_update())
    severity = info["severity"]
    if f is None:
        f = Finding(project_id=run.project_id, target_id=run.target_id, key=key, title=clean(info["title"])[:300],
                    category=info["category"], severity=severity, severity_reason=clean(info.get("severity_reason", "")),
                    location=clean(info.get("location", ""))[:400], refs=clean(info.get("refs", {})), status="New",
                    owner=settings.default_owner, due_at=datetime.now(timezone.utc) + timedelta(days=DUE_DAYS[severity]))
        db.add(f)
        db.flush()
        db.add(FindingEvent(finding_id=f.id, actor=run.tool, from_status="New", to_status="New", note="First reported", run_id=run.id))
    else:
        f.last_seen_at = func.now()
        f.refs = {**clean(info.get("refs", {})), **f.refs}
        # A repaired problem that returns is open again. "Not an issue" and accepted risks stay as decided.
        if f.status == "Retested" or (f.status == "Closed" and f.resolution == "fixed"):
            f.resolution, f.retest_run_id = "", None
            _move(db, f, "Confirmed", run.tool, "The problem came back", run.id)
    db.add(FindingSource(finding_id=f.id, run_id=run.id, result_id=result.id, tool=run.tool, rule=clean(info["rule"])[:200]))
    return f


def transition(db: Session, f: Finding, to: str, actor: str, *, note: str = "", owner: str = "",
               risk_owner: str = "", expires: datetime | None = None) -> None:
    if to == "Retested":
        raise NotAllowed("only a passing retest can set Retested")
    if to not in MOVES[f.status]:
        raise NotAllowed(f"a finding cannot go from {f.status} to {to}")
    if to == "Assigned":
        if not (owner or f.owner).strip():
            raise NotAllowed("an owner is required")
        f.owner = (owner or f.owner).strip()
    if to == "Closed":
        if f.status == "Retested":
            f.resolution = "fixed"
        elif not note.strip():
            raise NotAllowed("closing without a passing retest needs a reason, and is recorded as not an issue")
        else:
            f.resolution = "not an issue"
    if to == "Risk accepted":
        now = datetime.now(timezone.utc)
        if not risk_owner.strip() or not note.strip() or expires is None:
            raise NotAllowed("accepting a risk needs an owner, a reason and an expiry date")
        if not now < expires <= now + timedelta(days=366):
            raise NotAllowed("the expiry date must be within the next year")
        f.risk_owner, f.risk_reason, f.risk_expires = risk_owner.strip(), note.strip(), expires
    if to in ("Confirmed", "Assigned"):
        f.resolution, f.retest_run_id = "", None
    _move(db, f, to, actor, note)


def expire_risks(db: Session) -> None:
    due = db.scalars(select(Finding).where(Finding.status == "Risk accepted", Finding.risk_expires < func.now())
                     .with_for_update(skip_locked=True))
    for f in due:
        _move(db, f, "Confirmed", "system", "The accepted risk expired")


def settle_retest(db: Session, run: Run, status: str, failed_keys: set[str], passed_rules: set[str], checked: int) -> None:
    """Decide a retest from what the run really checked."""
    f = db.get(Finding, run.params["retest_finding"], with_for_update=True)
    if f is None or f.status != "Fixed":
        return
    if f.key in failed_keys:
        return _move(db, f, "Assigned", run.tool, "Retest failed: the problem is still there", run.id)
    rules = set(db.scalars(select(FindingSource.rule).where(FindingSource.finding_id == f.id, FindingSource.tool == run.tool)))
    # Silence is not proof. The same check must have run and passed, or the scanner must have read files.
    if status == "error" or not (rules & passed_rules or checked):
        db.add(FindingEvent(finding_id=f.id, actor=run.tool, from_status=f.status, to_status=f.status,
                            note="Retest proved nothing: the check did not run", run_id=run.id))
        return
    f.retest_run_id = run.id
    db.flush()
    _move(db, f, "Retested", run.tool, "Retest passed", run.id)
