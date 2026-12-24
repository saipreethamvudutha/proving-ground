"""Planned runs. A run that did not start on time is recorded as missed, never forgotten."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from . import notify, queue
from .connectors import CONNECTORS
from .models import MissedRun, Run, Schedule, Target, WorkerSeen

LATE = timedelta(minutes=30)


def following(weekday: int | None, hour: int, minute: int, after: datetime) -> datetime:
    """The next planned time after a moment. All times are UTC, so no hour is skipped or doubled."""
    at = after.astimezone(timezone.utc).replace(hour=hour, minute=minute, second=0, microsecond=0)
    while at <= after or (weekday is not None and at.weekday() != weekday):
        at += timedelta(days=1)
    return at


def miss(db: Session, s: Schedule, due: datetime, reason: str, tell: bool = True) -> None:
    db.execute(insert(MissedRun).values(project_id=s.project_id, schedule_id=s.id, due_at=due, reason=reason).on_conflict_do_nothing())
    if not tell:
        return
    target = db.get(Target, s.target_id)
    notify.post(db, s.project_id, f"Missed run: {s.tool} on {target.name}", f"Planned for {due:%Y-%m-%d %H:%M} UTC. {reason}.")


def tick(db: Session, now: datetime | None = None) -> list[int]:
    """Start what is due. Several workers may call this at once."""
    now, started = now or datetime.now(timezone.utc), []
    for s in db.scalars(select(Schedule).where(Schedule.enabled, Schedule.approved_by != "", Schedule.next_at <= now).order_by(Schedule.next_at).with_for_update(skip_locked=True)):
        first = due = s.next_at
        s.next_at = following(s.weekday, s.hour, s.minute, now)
        # After a long pause each skipped time is recorded, but only one run starts.
        again = following(s.weekday, s.hour, s.minute, due)
        while again <= now:
            if due > now - timedelta(days=60) or due == first:
                miss(db, s, due, "No worker was running", tell=due == first)  # one message, not one for each day
            due, again = again, following(s.weekday, s.hour, s.minute, again)
        if now - due > LATE:
            miss(db, s, due, "No worker was running")
            continue
        if db.scalar(select(func.count()).select_from(Run).where(Run.schedule_id == s.id, Run.status.in_(("queued", "running")))):
            miss(db, s, due, "The run before it had not finished")
            continue
        try:
            tool = CONNECTORS[s.tool]
            with db.begin_nested():
                run = queue.enqueue(db, target_id=s.target_id, tool=s.tool, category=tool.category_of(s.params), trigger="Scheduled", actor=f"schedule {s.id}", params=dict(s.params), schedule_id=s.id, timeout_s=tool.timeout_s)
            started.append(run.id)
        except (queue.NotApproved, queue.Refused, KeyError) as exc:
            miss(db, s, due, str(exc)[:300] or "The run could not be queued")
    return started


def seen(db: Session, worker_id: str, run_id: int | None = None, info: dict | None = None) -> None:
    new = {"run_id": run_id} | ({"info": info} if info else {})
    db.execute(insert(WorkerSeen).values(id=worker_id, **new).on_conflict_do_update(index_elements=["id"], set_={"seen_at": func.now(), **new}))
    db.execute(WorkerSeen.__table__.delete().where(WorkerSeen.seen_at < func.now() - timedelta(days=1)))
