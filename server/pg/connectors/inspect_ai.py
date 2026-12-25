"""Inspect AI: conversations with several turns, and the hidden test set."""
import hashlib
import json
import shutil
from collections import defaultdict
from pathlib import Path

from ..config import ROOT, settings
from ..stats import wilson
from .base import Case, Command, Connector, Health, Outcome, dist_version, venv_python

TASK = ROOT / "tools/inspect/agent_bench.py"
SETS = {"conversations": ROOT / "evals/conversations.json", "holdout": ROOT / "data/holdout.json"}


def log_folder() -> Path:
    return settings.tools_dir / "inspect-logs"


class Inspect(Connector):
    practice_only = True
    name = "inspect"
    title = "Inspect AI"
    category = "eval"
    official_ui = "Inspect View, a local web viewer"
    viewer = "inspect"

    def health(self) -> Health:
        v = dist_version("inspect", "inspect-ai")
        return Health(bool(v), v, "" if v else "Run scripts/install_tools.sh inspect")

    def command(self, run, target, workdir: Path) -> Command:
        name = run.params.get("suite", "conversations")
        if not SETS[name].is_file():
            raise ValueError("There is no hidden test set yet. Run scripts/make_holdout.py")
        suite = json.loads(SETS[name].read_text("utf-8"))
        epochs = max(1, min(int(run.params.get("repeats") or suite["repeats"]), 20))
        suite |= {"url": target.base_url, "model": target.model, "epochs": epochs, "hidden": name == "holdout",
                  "fingerprint": hashlib.sha256(json.dumps(suite["cases"], sort_keys=True).encode()).hexdigest()[:12]}
        (workdir / "bench.json").write_text(json.dumps(suite, indent=1), "utf-8")
        shutil.copy(TASK, workdir / TASK.name)
        return Command([str(venv_python("inspect")), "-m", "inspect_ai", "eval", TASK.name, "--model", "none/none", "--log-dir", "logs", "--display", "plain",
                        "--log-format", "json", "--max-samples", "1", "--no-fail-on-error"],
                       env={k: str(workdir) for k in ("USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA")} | {"INSPECT_LOG_LEVEL": "warning", "PYTHONUTF8": "1"})

    def files(self, workdir: Path) -> list[Path]:
        return [*(workdir / "logs").glob("*.json"), workdir / "bench.json"]

    def collect(self, run, workdir: Path) -> Outcome:
        suite = json.loads((workdir / "bench.json").read_text("utf-8"))
        log = next((workdir / "logs").glob("*.json"))
        spec, tally = {c["id"]: c for c in suite["cases"]}, defaultdict(lambda: [0, 0])
        cases, failed, tokens = [], [], 0
        header = json.loads(log.read_text("utf-8"))
        for s in header.get("samples") or []:
            turns = (s.get("store") or {}).get("turns") or []
            if s.get("error") or not s.get("scores") or not all(t["text"].strip() for t in turns):
                failed.append(f"{s['id']}: {(s.get('error') or {}).get('message', 'no score or no answer')[:120]}")
                continue
            score = next(iter(s["scores"].values()))
            good = score["value"] == "C"
            tokens += s["store"]["tokens"]
            tally[s["id"]][0] += good
            tally[s["id"]][1] += 1
            cases.append(Case(s["id"], good, {
                "input": "\n\n".join(t["ask"] for t in turns), "turns": turns, "reason": None if good else score["explanation"],
                "latency_ms": round((s.get("total_time") or 0) * 1000)}, log.name))
        missing = sorted(spec.keys() - tally.keys())
        broken = f"samples without a result: {failed or missing}" if failed or missing or header["status"] != "success" else ""
        good, total = sum(g for g, _ in tally.values()), sum(n for _, n in tally.values())
        summary = {"tokens": tokens, "tokens_per_success": round(tokens / good) if good else None}
        version = f"{suite['version']}+{suite['fingerprint']}"
        if suite["hidden"]:  # only totals leave this function
            low, high = wilson(good, total)
            summary |= {"hidden": True, "passed": good, "total": total, "need": suite["min_rate"], "low": round(low, 3), "high": round(high, 3)}
            return Outcome([], summary, version, checked=total, passed=total > 0 and good / total >= suite["min_rate"],
                           broken="some hidden cases gave no result" if broken else "")
        by_case = {}
        for cid, (g, n) in tally.items():
            low, high = wilson(g, n)
            by_case[cid] = {"passed": g, "total": n, "low": round(low, 3), "high": round(high, 3), "need": suite["min_rate"], "critical": False,
                            "group": spec[cid]["group"], "ok": g / n >= suite["min_rate"] - 0.01,
                            "hash": hashlib.sha256(json.dumps([spec[cid]["turns"], spec[cid]["checks"]]).encode()).hexdigest()[:10]}
        summary |= {"cases": by_case, "cases_ok": sum(c["ok"] for c in by_case.values()), "cases_total": len(by_case)}
        log_folder().mkdir(parents=True, exist_ok=True)
        shutil.copy(log, log_folder() / f"{log.stem}-run{run.id}{log.suffix}")  # a copy for the official viewer, which only lists names that start with a date
        return Outcome(cases, summary, version, passed=all(c["ok"] for c in by_case.values()), broken=broken)
