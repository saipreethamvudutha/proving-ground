"""Release gate. Evals and security are judged separately and both must pass."""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import findings, stats
from .connectors.promptfoo import TRIES as MIN_TRIES, fits, suite_version
from .models import Baseline, Finding, Run, Target


def plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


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
    """The newest one for the same product. Another product answers other questions well, so it says nothing here."""
    target = db.get(Target, run.target_id)
    same = Target.product == target.product if target.product else Target.id == target.id
    return db.scalar(select(Run).join(Baseline, Baseline.run_id == Run.id).join(Target, Target.id == Run.target_id)
                     .where(same, Run.tool == run.tool, Run.params["suite"].astext == run.params.get("suite"), Run.project_id == run.project_id, Run.review != "rejected")
                     .order_by(Baseline.id.desc()).limit(1))


def latest(db: Session, target: Target, suite: str) -> Run | None:
    """The last run of the whole suite. A retest of one case says nothing about the rest."""
    return db.scalar(select(Run).where(Run.target_id == target.id, Run.tool == "promptfoo", Run.params["suite"].astext == suite,
                                       ~Run.params.has_key("case"), Run.trigger != "Tool UI", Run.status.in_(("passed", "failed", "error"))).order_by(Run.id.desc()).limit(1))


def counts_as_evidence(run: Run) -> tuple[bool, str]:
    if run.trigger == "Tool UI":
        return False, "Runs from a tool's own screen are exploration"
    if run.review == "rejected":
        return False, f"Rejected by {run.reviewed_by}"
    if run.status not in ("passed", "failed"):
        return False, "The run has no valid result"
    if run.tool in ("sarif-import", "traffic-import") and run.review != "accepted":
        return False, "Imported from a file and not reviewed yet"
    if run.trigger == "Dashboard" and run.review != "accepted":
        return False, "Started by hand and not reviewed yet"
    return True, f"Accepted by {run.reviewed_by}" if run.review else f"Started by {run.trigger}"


def evaluate(db: Session, target: Target) -> dict:
    out = {"target": target.name, "target_id": target.id, "version": target.version, "baseline": "none", "serious": 0}
    for part, suite in (("eval", "quality"), ("security", "security")):
        run, reasons = latest(db, target, suite), [] if target.approved else ["The target is not approved"]
        if not fits(db, suite, target.project_id, target.product):
            reasons.append(f"{target.product} has no {suite} tests of its own. Write them under Evals, Datasets")
        elif run is None:
            reasons.append(f"The {suite} suite has never run")
        if run:
            if target.changed_at and (run.started_at or run.created_at) < target.changed_at:
                reasons.append("The address or model of the target has changed since the last run")
            if run.status == "error":
                reasons.append(f"The last {suite} run did not give a valid result")
            elif run.status == "failed":
                bad = [k for k, c in run.summary.get("cases", {}).items() if not c["ok"]]
                reasons.append(f"{plural(len(bad), f'{suite} case is', f'{suite} cases are')} below the limit")
            if run.target_version != target.version:
                reasons.append(f"Version {target.version} has not been tested. The last run tested {run.target_version or 'an unknown version'}")
            # A run somebody started by hand is a draft until a reviewer accepts it.
            if run.review == "rejected":
                reasons.append(f"Run {run.id} was rejected by {run.reviewed_by}")
            elif run.trigger == "Dashboard" and run.review != "accepted":
                reasons.append(f"Run {run.id} was started by hand and has not been reviewed")
            if run.status != "error":
                if run.dataset_version != suite_version(suite, target.project_id, db, target.product):
                    reasons.append(f"The {suite} suite has changed since the last run")
                few = sum(c["total"] < MIN_TRIES[suite] for c in run.summary.get("cases", {}).values())
                if few or not run.summary.get("cases"):
                    reasons.append(f"{plural(few, 'case has', 'cases have')} fewer than {MIN_TRIES[suite]} tries")
            base = baseline_for(db, run)
            if part == "eval" and base:
                out["baseline"] = "current"
            if part == "eval" and run.status != "error" and base and base.id != run.id:
                c = comparison(base, run)
                if not c["cases"]:
                    out["baseline"] = "outdated"
                    reasons.append("Nothing can be compared with the approved baseline. Approve a baseline of the current suite")
                worse = sum(x["change"] == "worse" and not x["could_be_random"] for x in c["cases"])
                if worse:
                    reasons.append(f"{plural(worse, 'case is', 'cases are')} clearly worse than the approved baseline")
                elif c["net"] < 0 and not c["could_be_random"]:
                    reasons.append(f"Quality dropped overall against the approved baseline (p = {c['p']})")
        if part == "security":
            n = db.scalar(select(func.count()).select_from(Finding).where(
                Finding.target_id == target.id, Finding.severity.in_(("critical", "high")), findings.is_open()))
            out["serious"] = n
            if n:
                reasons.append(f"{plural(n, 'critical or high finding is', 'critical or high findings are')} open")
        out[part] = {"passed": not reasons, "reasons": reasons, "run_id": run.id if run else None, "status": run.status if run else "",
                     "cases_ok": run.summary.get("cases_ok") if run else None, "cases_total": run.summary.get("cases_total") if run else None,
                     "review": "" if run is None else run.review or ("waiting" if run.trigger == "Dashboard" else "automatic")}
    out["passed"] = out["eval"]["passed"] and out["security"]["passed"]
    return out
