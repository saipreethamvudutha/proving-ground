"""python -m pg.prune --days 365 [--yes]: removes raw evidence files that are older than the time you have to keep them.

Without --yes it only says what it would do. Results, reviews, findings, the activity log and the hash of every file stay.
Files that something still rests on also stay: approved baselines, findings that are open or accepted, proofs of repair, and the
newest result of every test. Old records of single model calls and delivered messages go too.
"""
import argparse
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, or_, select

from . import findings
from .config import settings
from .db import Session
from .models import Activity, Baseline, Evidence, EvidenceRemoved, Finding, FindingSource, ModelCall, Outbox, Run


def candidates(db, before: datetime) -> list[tuple[Evidence, int]]:
    newest = select(func.max(Run.id)).where(Run.status.in_(("passed", "failed")), Run.review != "rejected", Run.trigger != "Tool UI", ~Run.params.has_key("case")).group_by(Run.target_id, Run.tool, Run.params["suite"].astext)  # noqa: W601
    needed = (select(Baseline.run_id), newest, select(Finding.retest_run_id).where(Finding.retest_run_id.is_not(None)),
              select(FindingSource.run_id).join(Finding, Finding.id == FindingSource.finding_id).where(or_(findings.is_open(), Finding.status == "Risk accepted")))
    return db.execute(select(Evidence, Run.project_id).join(Run, Run.id == Evidence.run_id).where(
        Run.finished_at < before, Run.status.not_in(("queued", "running")), *(Run.id.not_in(q) for q in needed),
        Evidence.id.not_in(select(EvidenceRemoved.evidence_id))).order_by(Evidence.id)).all()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--days", type=int, required=True)
    p.add_argument("--yes", action="store_true")
    a = p.parse_args(argv)
    if a.days < 30:
        p.error("keep at least 30 days")
    before = datetime.now(timezone.utc) - timedelta(days=a.days)
    with Session.begin() as db:
        found = candidates(db, before)
        calls, sent = ModelCall.at < before, (Outbox.created_at < before) & Outbox.finding_id.is_(None) & Outbox.state.in_(("sent", "failed", "unknown"))
        count = lambda t, rule: db.scalar(select(func.count()).select_from(t).where(rule))  # noqa: E731
        print(f"{len(found)} evidence files, {sum(e.size for e, _ in found) / 1048576:.1f} MB, {count(ModelCall, calls)} model calls and {count(Outbox, sent)} messages are older than {a.days} days")
        if not a.yes:
            print("Nothing was changed. Add --yes to remove them")
            return 0
        db.add_all(EvidenceRemoved(evidence_id=e.id) for e, _ in found)
        db.execute(delete(ModelCall).where(calls))
        db.execute(delete(Outbox).where(sent))
        db.add_all(Activity(actor="retention", action="evidence.removed", detail={"files": n, "older_than_days": a.days}, project_id=project) for project, n in Counter(x for _, x in found).items())
    # It is written down first, so a file is never missing without an explanation. A file left by a crash goes next time.
    with Session() as db:
        still = set(db.scalars(select(Evidence.path).where(Evidence.id.not_in(select(EvidenceRemoved.evidence_id)))))
        gone = [x for x in db.scalars(select(Evidence.path).join(EvidenceRemoved, EvidenceRemoved.evidence_id == Evidence.id)) if x not in still]
    root = settings.evidence_dir.resolve()
    for rel in gone:
        path = (root / rel).resolve()
        if path.is_relative_to(root):
            path.unlink(missing_ok=True)
    print("Removed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
