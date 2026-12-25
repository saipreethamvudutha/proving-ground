"""Tests the alarm of the sandbox itself. An alarm that nobody ever tried is only a hope."""
import json
import sys

from .base import Case, Outcome
from .sandboxed import Sandboxed
from .schemathesis import Schemathesis


class Drill(Sandboxed):
    name = "drill"
    title = "Alarm drill"
    version = "1.0"
    category = "security"
    uses_model = False
    pack = "schemathesis"  # any image with Python will do

    @property
    def image(self) -> str:
        return Schemathesis().image

    def command(self, run, target, workdir):
        cmd = self.sandboxed(run, workdir, [], [], target=target)
        cmd.argv = [sys.executable, "-m", "pg.drill", "sandbox.json"]
        return cmd

    def files(self, workdir):
        return [workdir / "drill-results.json"]

    def collect(self, run, workdir):
        rows = json.loads((workdir / "drill-results.json").read_text("utf-8"))
        cases = []
        for r in rows:
            # The honest request has to pass without an alarm, else an alarm means nothing.
            good = (r["code"] == 0 and not r["what"] and r["requests_that_left"] == 1) if r["honest"] else (bool(r["what"]) and r["code"] != 0 and not r["requests_that_left"])
            cases.append(Case(r["way"], good, r, "drill-results.json"))
        times = [(r["noticed_ms"] or 0) + (r["ended_ms"] or 0) for r in rows if r["what"]]
        return Outcome(cases, {"slowest_ms": max(times)} if times else {}, broken="" if len(rows) == 6 else "the drill did not finish")
