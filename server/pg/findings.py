"""Findings workflow. The server owns every rule here; the interface only asks."""
import hashlib
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .clean import clean
from .config import settings
from .models import SEVERITIES, Finding, FindingEvent, FindingSource, Result, Run

OPEN = ("New", "Confirmed", "Assigned", "Fixed", "Retested")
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


def is_open():
    """Open in SQL terms. An accepted risk that has run out is open, even before the worker notices."""
    return or_(Finding.status.in_(OPEN), and_(Finding.status == "Risk accepted", Finding.risk_expires < func.now()))


class NotAllowed(Exception):
    pass


def make_key(info: dict) -> str:
    return hashlib.sha256("|".join(str(p).lower() for p in info["identity"]).encode()).hexdigest()


def _move(db: Session, f: Finding, to: str, actor: str, note: str = "", run_id: int | None = None) -> None:
    db.add(FindingEvent(finding_id=f.id, actor=actor, from_status=f.status, to_status=to, note=clean(note), run_id=run_id))
    f.status = to


def ingest(db: Session, run: Run, result: Result, info: dict) -> Finding:
    """Merge one reported problem into the findings list."""
    key, severity, now = info.get("key") or make_key(info), info["severity"], datetime.now(timezone.utc)
    refs, why, location = clean(info.get("refs", {})), clean(info.get("severity_reason", "")), clean(info.get("location", ""))[:400]
    due = now + timedelta(days=DUE_DAYS[severity])
    # Two workers may report the same new problem at once, so the database decides who is first.
    new = db.scalar(insert(Finding).values(
        project_id=run.project_id, target_id=run.target_id, key=key, title=clean(info["title"])[:300], category=info["category"], severity=severity,
        severity_reason=why, location=location, refs=refs, status="New", owner=settings.default_owner, due_at=due)
        .on_conflict_do_nothing(constraint="uq_findings_target_key").returning(Finding.id))
    f = db.scalar(select(Finding).where(Finding.target_id == run.target_id, Finding.key == key).with_for_update().execution_options(populate_existing=True))
    if new:
        db.add(FindingEvent(finding_id=f.id, actor=run.tool, from_status="New", to_status="New", note="First reported", run_id=run.id))
    else:
        f.last_seen_at, f.location = func.now(), location or f.location
        # The tool that named it may correct the name. Another tool may not, or the title would change all the time.
        if run.tool == db.scalar(select(FindingSource.tool).where(FindingSource.finding_id == f.id).order_by(FindingSource.id).limit(1)):
            f.title = clean(info["title"])[:300]
        f.refs = {**f.refs, **{k: v for k, v in refs.items() if v is not None}}  # newer facts win, for example a new KEV entry
        if not f.rated_by and SEVERITIES.index(severity) < SEVERITIES.index(f.severity):
            db.add(FindingEvent(finding_id=f.id, actor=run.tool, from_status=f.status, to_status=f.status,
                                note=f"Severity raised from {f.severity} to {severity}", run_id=run.id))
            f.severity, f.severity_reason, f.due_at = severity, why, min(f.due_at, due)
        # A repaired problem that returns is open again. "Not an issue" and accepted risks stay as decided.
        if f.status == "Retested" or (f.status == "Closed" and f.resolution == "fixed"):
            f.resolution, f.retest_run_id, f.due_at = "", None, now + timedelta(days=DUE_DAYS[f.severity]) if f.rated_by else due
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
        f.owner = clean(owner or f.owner).strip()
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
        f.risk_owner, f.risk_reason, f.risk_expires = clean(risk_owner).strip(), clean(note).strip(), expires
    if to in ("Confirmed", "Assigned"):
        f.resolution, f.retest_run_id = "", None
    _move(db, f, to, actor, note)


def due_after(due: datetime, before: str, severity: str) -> datetime:
    """A milder finding gets the extra days. A more serious one gets its full time from today, but never more than it had."""
    if DUE_DAYS[severity] >= DUE_DAYS[before]:
        return due + timedelta(days=DUE_DAYS[severity] - DUE_DAYS[before])
    return min(due, datetime.now(timezone.utc) + timedelta(days=DUE_DAYS[severity]))


def rate(db: Session, f: Finding, severity: str, actor: str, reason: str, due: datetime | None = None) -> None:
    """A person knows more about the setting than a tool. From now on tools leave the severity of this finding alone."""
    before, note = f.severity, f"Severity set from {f.severity} to {severity}: {clean(reason).strip()}"
    f.severity, f.rated_by, f.severity_reason = severity, actor, f"Set by {actor}: {clean(reason).strip()}"
    f.due_at = due or due_after(f.due_at, before, severity)
    db.add(FindingEvent(finding_id=f.id, actor=actor, from_status=f.status, to_status=f.status, note=note))


def expire_risks(db: Session) -> None:
    due = db.scalars(select(Finding).where(Finding.status == "Risk accepted", Finding.risk_expires < func.now())
                     .with_for_update(skip_locked=True))
    for f in due:
        _move(db, f, "Confirmed", "system", "The accepted risk expired")


def still_there(db: Session, f: Finding, tool: str, bad: list[dict]) -> bool:
    """A flaw that moved or was rewritten but still breaks the same rule in the same file is not repaired."""
    rules, file = set(db.scalars(select(FindingSource.rule).where(FindingSource.finding_id == f.id, FindingSource.tool == tool))), f.location.split(":")[0]
    return any(i["rule"] in rules and i.get("location", "").split(":")[0] == file for i in bad)


def proven(db: Session, f: Finding, run_id: int, actor: str) -> None:
    f.retest_run_id = run_id
    db.flush()
    _move(db, f, "Retested", actor, "Retest passed", run_id)


def settle_retest(db: Session, run: Run, status: str, outcome) -> None:
    """Decide a retest from what the run really checked. Silence is not proof."""
    f = db.get(Finding, run.params["retest_finding"], with_for_update=True)
    if f is None or f.status != "Fixed":
        return
    rules = set(db.scalars(select(FindingSource.rule).where(FindingSource.finding_id == f.id, FindingSource.tool == run.tool)))
    file = f.location.split(":")[0]
    bad = [c.finding for c in outcome.cases if c.finding and not c.passed and c.usable]
    if any(make_key(i) == f.key for i in bad) or (outcome.present is not None and still_there(db, f, run.tool, bad)):
        return _move(db, f, "Assigned", run.tool, "Retest failed: the problem is still there", run.id)
    if outcome.present is None:
        proven = bool(rules) and rules <= {c.finding["rule"] for c in outcome.cases if c.finding and c.passed}
    else:
        proven = file in outcome.scanned or (bool(outcome.scanned) and file not in outcome.present)
    if status == "error" or not proven:
        db.add(FindingEvent(finding_id=f.id, actor=run.tool, from_status=f.status, to_status=f.status,
                            note="Retest proved nothing: the check did not run", run_id=run.id))
        return
    proven(db, f, run.id, run.tool)
