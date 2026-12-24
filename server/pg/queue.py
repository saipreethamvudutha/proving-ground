"""PostgreSQL job queue. A worker owns a run only while its lease is valid."""
from datetime import timedelta
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session
from .clean import clean
from .config import settings
from .models import Activity, Run, Target


class NotApproved(Exception):
    pass


def enqueue(db: Session, *, target_id: int, tool: str, category: str, trigger: str,
            actor: str, params: dict | None = None, timeout_s: int | None = None) -> Run:
    target = db.get(Target, target_id)
    if target is None or not target.approved:
        raise NotApproved(f"target {target_id} is not on the approved list")
    run = Run(project_id=target.project_id, target_id=target.id, tool=tool, category=category,
              trigger=trigger, params=params or {}, target_version=target.version,
              timeout_s=timeout_s or settings.default_timeout_s,
              memory_mb=settings.default_memory_mb, max_attempts=settings.max_attempts)
    db.add(run)
    db.flush()
    db.add(Activity(actor=actor, action="run.queued", detail={"run": run.id, "tool": tool}))
    return run


def recover(db: Session) -> None:
    """Give runs of dead workers back to the queue, or end them."""
    expired = (Run.status == "running", Run.lease_until < func.now())
    done = dict(finished_at=func.now(), worker_id=None, lease_until=None)
    db.execute(update(Run).where(*expired, Run.cancel_requested).values(status="cancelled", **done))
    db.execute(update(Run).where(*expired, Run.attempts >= Run.max_attempts).values(
        status="error", error="worker was lost and no attempts are left", **done))
    db.execute(update(Run).where(*expired).values(status="queued", worker_id=None, lease_until=None))


def claim(db: Session, worker_id: str) -> Run | None:
    recover(db)
    run = db.scalar(select(Run).where(Run.status == "queued").order_by(Run.id)
                    .limit(1).with_for_update(skip_locked=True))
    if run is None:
        return None
    run.status, run.worker_id = "running", worker_id
    run.attempts += 1
    run.started_at = func.now()
    run.lease_until = func.now() + timedelta(seconds=settings.lease_seconds)
    db.flush()
    db.refresh(run)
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
        db.add(Activity(actor=actor, action="run.cancel", detail={"run": run_id}))
    return bool(asked)


def finish(db: Session, run_id: int, worker_id: str, status: str, **values) -> bool:
    """Only the current lease holder may finish a run."""
    return bool(db.execute(update(Run).where(Run.id == run_id, Run.worker_id == worker_id, Run.status == "running")
                           .values(status=status, finished_at=func.now(), lease_until=None, **values)).rowcount)
