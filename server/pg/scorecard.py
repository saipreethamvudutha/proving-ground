"""What each scanner found, missed and wrongly reported on code with known planted flaws.

The answer key is read only here. No scanner is ever pointed at its folder.
"""
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import ROOT
from .models import Result, Run, Target


def _match(entry: dict, d: dict) -> bool:
    if "package" in entry:
        return str(d.get("package", "")).lower() == entry["package"]
    if d.get("package") or d.get("file") != entry["file"]:
        return False
    if "rule" in entry:
        return d.get("rule") == entry["rule"]
    # Another rule on the same line is a different report, not a hit.
    return d.get("line") == entry["line"] and ("rules" not in entry or d.get("rule") in entry["rules"])


def build(db: Session) -> list[dict]:
    cards = []
    for path in sorted((ROOT / "answer-key").glob("*.json")):
        key = json.loads(path.read_text("utf-8"))
        target = db.scalar(select(Target).where(Target.name == key["target"]))
        if target is None:
            continue
        for tool in sorted({t for p in key["planted"] for t in p["expect"]}):
            run = db.scalar(select(Run).where(Run.target_id == target.id, Run.tool == tool, Run.status.in_(("passed", "failed")))
                            .order_by(Run.id.desc()).limit(1))
            if run is None:
                cards.append({"target": target.name, "tool": tool, "run_id": None, "key_version": key["version"]})
                continue
            results = db.scalars(select(Result).where(Result.run_id == run.id, Result.passed.is_(False))).all()
            expected = [p for p in key["planted"] if tool in p["expect"]]
            hits = {p["id"]: [r.id for r in results if _match(p, r.detail)] for p in key["planted"]}
            wrong = [{"id": s["id"], "result_id": r.id, "case_id": r.case_id} for s in key["safe"] for r in results if _match(s, r.detail)]
            known = {i for ids in hits.values() for i in ids} | {w["result_id"] for w in wrong}
            cards.append({
                "target": target.name, "tool": tool, "run_id": run.id, "key_version": key["version"], "tool_version": run.tool_version,
                "found": [p["id"] for p in expected if hits[p["id"]]], "missed": [p["id"] for p in expected if not hits[p["id"]]],
                "bonus": [p["id"] for p in key["planted"] if tool not in p["expect"] and hits[p["id"]]], "wrong": wrong,
                # Neither planted nor known safe: a person has to judge these, so they are not counted as wrong.
                "unlisted": [{"result_id": r.id, "case_id": r.case_id} for r in results if r.id not in known]})
    return cards
