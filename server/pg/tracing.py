"""Sends the measured steps of each agent answer to Phoenix. A missing trace viewer never affects a run."""
import hashlib
import json
import logging
from datetime import datetime, timezone

import httpx
from sqlalchemy import select

from .config import settings
from .db import Session
from .models import Result, Run

log = logging.getLogger(__name__)
PROJECT = "proving-ground"


def trace_id(result_id: int, turn: int = 0) -> str:
    return hashlib.sha256(f"{settings.trace_salt}/{result_id}/{turn}".encode()).hexdigest()[:32]


def answers(detail: dict) -> list[dict]:
    """Answers that carry timings, as [{ask, text, tools, steps, started, guard}]."""
    out = detail.get("output")
    turns = detail.get("turns") or ([out | {"ask": detail.get("input")}] if isinstance(out, dict) else [])
    return [t for t in turns if isinstance(t, dict) and t.get("steps") and isinstance(t.get("started"), (int, float))]


def spans(run: Run, r: Result, turn: int, a: dict) -> list[dict]:
    tid, start = trace_id(r.id, turn), float(a["started"])
    at = lambda s: datetime.fromtimestamp(start + s, timezone.utc).isoformat()  # noqa: E731
    sid = lambda n: hashlib.sha256(f"{tid}/{n}".encode()).hexdigest()[:16]  # noqa: E731
    text = lambda v: (v if isinstance(v, str) else json.dumps(v))[:8000]  # noqa: E731
    end = max(s["at"] + s["seconds"] for s in a["steps"])
    out = [{"name": r.case_id, "context": {"trace_id": tid, "span_id": sid("root")}, "span_kind": "AGENT", "start_time": at(0), "end_time": at(end),
            "status_code": "OK" if r.passed else "ERROR", "status_message": "" if r.passed else "The check for this case failed",
            "attributes": {"input.value": text(a.get("ask") or ""), "output.value": text(a.get("text") or ""), "session.id": f"run-{run.id}",
                           "metadata": json.dumps({"run": run.id, "result": r.id, "target_version": run.target_version})}}]
    tools = iter(a.get("tools") or [])
    for n, s in enumerate(a["steps"]):
        model = s["name"] == "model"
        attr = {"llm.model_name": run.model_version, "llm.token_count.total": s.get("tokens") or 0} if model else {"tool.name": s["name"]}
        if not model and (t := next(tools, None)):
            attr |= {"input.value": text(t.get("args")), "output.value": text(t.get("result"))}
        out.append({"name": s["name"], "context": {"trace_id": tid, "span_id": sid(n)}, "parent_id": sid("root"), "span_kind": "LLM" if model else "TOOL",
                    "start_time": at(s["at"]), "end_time": at(s["at"] + s["seconds"]), "status_code": "OK", "attributes": attr})
    return out


def export(run_id: int) -> int:
    """Returns how many answers were sent. The hidden test set never reaches here, because it has no stored results."""
    if not settings.trace_url:
        return 0
    sent = 0
    try:
        with Session() as db, httpx.Client(base_url=settings.trace_url, timeout=10, headers={"Authorization": f"Bearer {settings.viewer_token}"} if settings.viewer_token else {}) as http:
            run = db.get(Run, run_id)
            for r in db.scalars(select(Result).where(Result.run_id == run_id)):
                for turn, a in enumerate(answers(r.detail)):
                    http.post(f"/v1/projects/{PROJECT}/spans", json={"data": spans(run, r, turn, a)}).raise_for_status()
                    sent += 1
    except (httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
        log.warning("traces of run %s were not sent: %s", run_id, type(exc).__name__)
    return sent
