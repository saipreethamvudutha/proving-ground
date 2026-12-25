"""PostgreSQL job queue. A worker owns a run only while its lease is valid."""
import hashlib
import secrets
from datetime import timedelta
from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session, aliased
from . import notify
from .clean import clean
from .config import settings
from .models import Activity, Control, Run, Target


class NotApproved(Exception):
    pass


class Refused(Exception):
    """The run is allowed in general, but not now."""


def stopped(db: Session) -> Control | None:
    c = db.get(Control, 1)
    return c if c and c.stopped else None


def enqueue(db: Session, *, target_id: int, tool: str, category: str, trigger: str,
            actor: str, params: dict | None = None, timeout_s: int | None = None, schedule_id: int | None = None, user_id: int | None = None) -> Run:
    target = db.get(Target, target_id, with_for_update=True)  # locked, so two requests cannot both take the last free place
    if target is None or not target.approved:
        raise NotApproved(f"target {target_id} is not on the approved list")
    db.execute(text("SELECT pg_advisory_xact_lock_shared(7202)"))  # a stop waits for this run to be saved, and then ends it too
    if c := stopped(db):
        raise Refused(f"everything was stopped by {c.actor}: {c.reason}")
    recent = db.scalar(select(func.count()).select_from(Run).where(Run.target_id == target.id, Run.tool.not_in(("sarif-import", "traffic-import")), Run.created_at > func.now() - timedelta(hours=1)))
    if recent >= target.max_runs_per_hour:
        raise Refused(f"{target.name} allows {target.max_runs_per_hour} runs in one hour")
    run = Run(project_id=target.project_id, target_id=target.id, tool=tool, category=category,
              trigger=trigger, params=params or {}, target_version=target.version,
              timeout_s=timeout_s or settings.default_timeout_s,
              memory_mb=settings.default_memory_mb, max_attempts=settings.max_attempts, requested_by=actor, requested_by_id=user_id, schedule_id=schedule_id)
    db.add(run)
    db.flush()
    db.add(Activity(actor=actor, action="run.queued", detail={"run": run.id, "tool": tool}, project_id=run.project_id))
    return run


def recover(db: Session) -> None:
    """Give runs of dead workers back to the queue, or end them."""
    expired = (Run.status == "running", Run.lease_until < func.now())
    done = dict(finished_at=func.now(), worker_id=None, lease_until=None)
    db.execute(update(Run).where(*expired, Run.cancel_requested).values(status="cancelled", **done))
    lost = db.execute(update(Run).where(*expired, Run.attempts >= Run.max_attempts).values(
        status="error", error="worker was lost and no attempts are left", **done).returning(Run.id, Run.project_id)).all()
    for run_id, project_id in lost:
        db.add(Activity(actor="platform", action="run.error", detail={"run": run_id}, project_id=project_id))
        notify.about_run(db, run_id)
    db.execute(update(Run).where(*expired).values(status="queued", worker_id=None, lease_until=None))


def claim(db: Session, worker_id: str) -> Run | None:
    db.execute(text("SELECT pg_advisory_xact_lock(7201)"))  # claiming is short, and one at a time keeps the rule below true
    recover(db)
    if stopped(db):
        return None
    # One run at a time against each target, so two workers cannot double the load on it.
    busy = aliased(Run)
    run = db.scalar(select(Run).where(Run.status == "queued", ~select(busy.id).where(busy.status == "running", busy.target_id == Run.target_id).exists()).order_by(Run.id)
                    .limit(1).with_for_update(skip_locked=True))
    if run is None:
        return None
    run.status, run.worker_id = "running", worker_id
    run.attempts += 1
    key = secrets.token_urlsafe(32)  # a new one for each attempt, so a lost worker can not go on
    run.model_key_hash = hashlib.sha256(key.encode()).hexdigest()
    run.started_at = func.now()
    run.lease_until = func.now() + timedelta(seconds=settings.lease_seconds)
    db.flush()
    db.refresh(run)
    run.model_key = key
    return run


def heartbeat(db: Session, run_id: int, worker_id: str, progress: str) -> str:
    """Renew the lease. Returns 'ok', 'cancel' or 'lost'."""
    row = db.execute(update(Run).where(Run.id == run_id, Run.worker_id == worker_id, Run.status == "running")
                     .values(lease_until=func.now() + timedelta(seconds=settings.lease_seconds), progress=clean(progress)[-500:])
                     .returning(Run.cancel_requested)).first()
    return "lost" if row is None else "cancel" if row[0] else "ok"


def cancel(db: Session, run_id: int, actor: str) -> bool:
    now_done = db.execute(update(Run).where(Run.id == run_id, Run.status == "queued").values(
        status="cancelled", cancel_requested=True, finished_at=func.now())).rowcount
    asked = now_done or db.execute(update(Run).where(Run.id == run_id, Run.status == "running")
                                   .values(cancel_requested=True)).rowcount
    if asked:
        db.add(Activity(actor=actor, action="run.cancel", detail={"run": run_id}, project_id=db.scalar(select(Run.project_id).where(Run.id == run_id))))
    return bool(asked)


def stop_all(db: Session, actor: str, reason: str) -> int:
    """Emergency stop: refuse new runs first, then end the queued and running ones."""
    db.execute(text("SELECT pg_advisory_xact_lock(7202)"))
    c = db.get(Control, 1, with_for_update=True)
    c.stopped, c.actor, c.reason, c.at = True, actor[:100], clean(reason), func.now()
    db.flush()
    ended = db.execute(update(Run).where(Run.status == "queued").values(status="cancelled", cancel_requested=True, finished_at=func.now())).rowcount
    ended += db.execute(update(Run).where(Run.status == "running").values(cancel_requested=True)).rowcount
    db.add(Activity(actor=actor, action="emergency.stop", detail={"reason": clean(reason), "runs": ended}))
    return ended


def release(db: Session, actor: str) -> None:
    c = db.get(Control, 1, with_for_update=True)
    c.stopped, c.actor, c.reason, c.at = False, actor[:100], "", func.now()
    db.add(Activity(actor=actor, action="emergency.released"))


def finish(db: Session, run_id: int, worker_id: str, status: str, **values) -> bool:
    """Only the current lease holder may finish a run."""
    return bool(db.execute(update(Run).where(Run.id == run_id, Run.worker_id == worker_id, Run.status == "running")
                           .values(status=status, finished_at=func.now(), lease_until=None, **values)).rowcount)
