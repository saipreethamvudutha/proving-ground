"""Release gate. Evals and security are judged separately and both must pass."""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import stats
from .models import Baseline, Finding, Run, Target

OPEN = ("New", "Confirmed", "Assigned", "Fixed", "Retested")


def counts(run: Run) -> dict[str, tuple[int, int]]:
    """Trials per case. The hash keeps cases whose question or check changed apart."""
    return {f"{k}@{c.get('hash', '')}": (c["passed"], c["total"]) for k, c in run.summary.get("cases", {}).items()}


def comparison(base: Run, new: Run) -> dict:
    out = stats.compare(counts(base), counts(new))
    for c in out["cases"]:
        c["case_id"] = c["case_id"].split("@")[0]
    for side in ("only_before", "only_after"):
        out[side] = [c.split("@")[0] for c in out[side]]
    return out


def baseline_for(db: Session, run: Run) -> Run | None:
    return db.scalar(select(Run).join(Baseline, Baseline.run_id == Run.id)
                     .where(Run.tool == run.tool, Run.category == run.category, Run.project_id == run.project_id)
                     .order_by(Baseline.id.desc()).limit(1))


def latest(db: Session, target: Target, suite: str) -> Run | None:
    return db.scalar(select(Run).where(Run.target_id == target.id, Run.tool == "promptfoo", Run.params["suite"].astext == suite,
                                       Run.status.in_(("passed", "failed", "error"))).order_by(Run.id.desc()).limit(1))


def evaluate(db: Session, target: Target) -> dict:
    out = {"target": target.name, "target_id": target.id, "version": target.version}
    for part, suite in (("eval", "quality"), ("security", "security")):
        run, reasons = latest(db, target, suite), []
        if run is None:
            reasons.append(f"The {suite} suite has never run")
        else:
            if run.status == "error":
                reasons.append(f"The last {suite} run did not give a valid result")
            elif run.status == "failed":
                bad = [k for k, c in run.summary.get("cases", {}).items() if not c["ok"]]
                reasons.append(f"{len(bad)} {suite} cases are below their limit")
            base = baseline_for(db, run)
            if part == "eval" and run.status != "error" and base and base.id != run.id:
                c = comparison(base, run)
                worse = sum(x["change"] == "worse" and not x["could_be_random"] for x in c["cases"])
                if worse:
                    reasons.append(f"{worse} cases are clearly worse than the approved baseline")
        if part == "security":
            n = db.scalar(select(func.count()).select_from(Finding).where(
                Finding.target_id == target.id, Finding.severity.in_(("critical", "high")), Finding.status.in_(OPEN)))
            if n:
                reasons.append(f"{n} critical or high findings are open")
        out[part] = {"passed": not reasons, "reasons": reasons, "run_id": run.id if run else None}
    out["passed"] = out["eval"]["passed"] and out["security"]["passed"]
    return out
