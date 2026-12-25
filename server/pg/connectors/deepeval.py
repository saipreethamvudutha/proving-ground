"""DeepEval: a local model grades answers. Its grades never decide a release."""
import hashlib
import json
import shutil
from pathlib import Path

from ..config import ROOT, read_env, settings
from .base import Case, Command, Connector, Health, Outcome, dist_version, venv_python

SPEC = ROOT / "evals/judge.json"


class DeepEval(Connector):
    practice_only = True
    name = "deepeval"
    title = "DeepEval"
    category = "eval"
    official_ui = None  # its web app is a paid cloud service that would receive the answers

    def health(self) -> Health:
        v = dist_version("deepeval", "deepeval")
        return Health(bool(v), v, "" if v else "Run scripts/install_tools.sh deepeval")

    def command(self, run, target, workdir: Path) -> Command:
        spec = json.loads(SPEC.read_text("utf-8"))
        spec |= {"url": target.base_url, "model": target.model, "judge": read_env()["PG_MODEL"], "judge_url": f"{settings.gateway_url}/judge/{run.id}",
                 "repeats": max(1, min(int(run.params.get("repeats", 1)), 10)),
                 "fingerprint": hashlib.sha256(json.dumps([spec["cases"], spec["threshold"]]).encode()).hexdigest()[:12]}
        (workdir / "judge.json").write_text(json.dumps(spec, indent=1), "utf-8")
        shutil.copy(ROOT / "tools/deepeval/judge.py", workdir / "run_judge.py")
        return Command([str(venv_python("deepeval")), "run_judge.py"], env={
            **{k: str(workdir) for k in ("USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA")}, "DEEPEVAL_TELEMETRY_OPT_OUT": "1", "DEEPEVAL_DISABLE_DOTENV": "1",
            "DEEPEVAL_UPDATE_WARNING_OPT_IN": "0", "CONFIDENT_OPEN_BROWSER": "0", "PYTHONUTF8": "1"})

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
