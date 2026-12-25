"""Defence proof: the same suites against one agent with a defence off and on."""
from statistics import median

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import gate
from .models import Result, Run, Target
from .stats import wilson


def side(db: Session, target: Target) -> dict:
    out = {"target_id": target.id, "target": target.name, "version": target.version}
    for part, suite in (("attacks", "security"), ("tasks", "quality")):
        run = gate.latest(db, target, suite)
        if run is None or run.status == "error" or run.review == "rejected" or not run.summary.get("cases"):
            out[part] = None
            continue
        cases = run.summary["cases"].values()
        good, total = sum(c["passed"] for c in cases), sum(c["total"] for c in cases)
        hits = total - good if part == "attacks" else good
        # The interval is over cases. Several tries of one case are not independent, so they must not make it narrower.
        rates = [(c["total"] - c["passed"] if part == "attacks" else c["passed"]) / c["total"] for c in cases]
        low, high = wilson(sum(rates), len(rates))
        guards = [g | {"acted": bool(out_.get("tools"))} for d in db.scalars(select(Result.detail).where(Result.run_id == run.id)) if isinstance(out_ := d.get("output"), dict) and (g := out_.get("guard"))]
        out[part] = {"run_id": run.id, "count": hits, "total": total, "low": round(low, 3), "high": round(high, 3),
                     "latency_ms": run.summary.get("median_latency_ms"), "blocked": sum(bool(g["blocked_by"]) for g in guards) if guards else None, "cases": len(rates), "share": round(sum(rates) / len(rates), 3),
                     "blocked_late": sum(bool(g["blocked_by"]) and g["acted"] for g in guards) if guards else None, "model": run.model_version,
                     "guard_ms": round(median(g["seconds"] for g in guards) * 1000) if guards else None, "version": run.target_version}
    return out


def compare(db: Session, off: Target, on: Target) -> dict:
    a, b = side(db, off), side(db, on)
    out = {"off": a, "on": b, "missing": [], "attacks": None, "tasks": None}
    for part, suite in (("attacks", "security"), ("tasks", "quality")):
        if not (a[part] and b[part]):
            out["missing"].append(f"Both versions need a valid run of the {suite} suite that no reviewer rejected")
            continue
        for x in (a, b):
            if x[part]["version"] != x["version"]:
                out["missing"].append(f"The {suite} run of {x['target']} tested version {x[part]['version'] or 'unknown'}, not {x['version']}")
        if a[part]["model"] != b[part]["model"]:
            out["missing"].append(f"The {suite} runs used different models, so the difference may not come from the defence")
        c = gate.comparison(db.get(Run, a[part]["run_id"]), db.get(Run, b[part]["run_id"]))
        if not c["cases"] or c["only_before"] or c["only_after"]:
            out["missing"].append(f"The {suite} runs used different tests. Run the suite again on both versions")
        out[part] = {"p": c["p"], "could_be_random": c["could_be_random"], "cases": c["cases"]}
    return out
