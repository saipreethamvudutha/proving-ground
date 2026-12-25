"""DeepEval: a local model grades answers. Its grades never decide a release."""
import hashlib
import json
from pathlib import Path

from ..config import ROOT, read_env
from .base import Case, Command, Outcome
from .promptfoo import own_tests
from .sandboxed import MODEL, TARGET, Sandboxed, pinned

SPEC = ROOT / "evals/judge.json"


class DeepEval(Sandboxed):
    practice_only, own_kind = True, "answers"
    name = "deepeval"
    version = pinned("deepeval")
    title = "DeepEval"
    category = "eval"
    official_ui = None  # its web app is a paid cloud service that would receive the answers

    def command(self, run, target, workdir: Path) -> Command:
        spec = json.loads(SPEC.read_text("utf-8"))
        if own := own_tests(self, run, target):
            spec |= {"version": own["version"], "cases": own["cases"]}
        spec |= {"url": TARGET, "model": target.model, "judge": read_env()["PG_MODEL"], "judge_url": MODEL,
                 "repeats": max(1, min(int(run.params.get("repeats", 1)), 10)),
                 "fingerprint": hashlib.sha256(json.dumps([spec["cases"], spec["threshold"]]).encode()).hexdigest()[:12]}
        (workdir / "judge.json").write_text(json.dumps(spec, indent=1), "utf-8")
        return self.sandboxed(run, workdir, ["python", "run_judge.py"], ["results.json"], [["judge.json", "judge.json"], [str(ROOT / "tools/deepeval/judge.py"), "run_judge.py"]],
                              target=target, model="judge", env={"DEEPEVAL_TELEMETRY_OPT_OUT": "1", "DEEPEVAL_DISABLE_DOTENV": "1", "DEEPEVAL_UPDATE_WARNING_OPT_IN": "0", "CONFIDENT_OPEN_BROWSER": "0"})

    def files(self, workdir):
        return [workdir / "results.json", workdir / "judge.json"]

    def collect(self, run, workdir):
        spec, rows = (json.loads((workdir / n).read_text("utf-8")) for n in ("judge.json", "results.json"))
        graded = [r for r in rows if isinstance(r.get("score"), (int, float)) and not r["error"]]
        cases = [Case(r["id"], r["score"] >= spec["threshold"], {
            "input": r["ask"], "expected": r["expected"], "output": {"text": r["text"], "tools": r["tools"]}, "score": round(r["score"], 3), "reason": f"The judge says: {r['why']}",
            "judge": spec["judge"], "latency_ms": r["ms"]}, "results.json") for r in graded]
        lost = len(spec["cases"]) * spec["repeats"] - len(graded)
        why = next((r["error"] for r in rows if r["error"]), "")
        return Outcome(cases, {"judge": spec["judge"], "judged": True}, f"{spec['version']}+{spec['fingerprint']}", broken=f"{lost} answers could not be graded. {why}" if lost else "")
